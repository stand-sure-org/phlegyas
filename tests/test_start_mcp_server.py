"""start-mcp-server.sh: the server must run in the caller's folder, not in the checkout.

Tier 2 takes the project from the server's working directory. When the script left it in the
phlegyas checkout, writes in the caller's project went to Tier 3, and writes into the checkout
were approved from any project.

The server must also get only the environment it needs. A developer's shell, or fnox, may hold
every secret they have.
"""

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

from phlegyas import nudgehound, policy
from phlegyas.tier2_safe import SafeOperationDetector

SCRIPT = Path(__file__).parent.parent / "start-mcp-server.sh"
REAL_FNOX = 'FNOX="/opt/homebrew/bin/fnox"'

FAKE_SERVER = """#!/bin/bash
echo "cwd=$(pwd -P)"
echo "audit=${AUDIT_LOG_FILE-unset}"
echo "key=${ANTHROPIC_API_KEY-unset}"
echo "names=$(/usr/bin/env | sed -n 's/^\\([^=]*\\)=.*/\\1/p' | tr '\\n' ' ')"
"""

# Like the real one, it takes the config from the folder it is started in.
FAKE_FNOX = """#!/bin/bash
[ "$1" = exec ] || exit 90
shift
while [ "$1" != -- ]; do shift; done
shift
ANTHROPIC_API_KEY=$(cat fnox.toml) || exit 91
export ANTHROPIC_API_KEY FNOX_ONLY_TOKEN=hidden
if [ -n "${FAKE_FNOX_AUDIT-}" ]; then export AUDIT_LOG_FILE="$FAKE_FNOX_AUDIT"; fi
exec "$@"
"""


def _executable(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    path.chmod(0o755)


def _repo(path: Path) -> Path:
    (path / ".git").mkdir(parents=True)
    (path / ".git" / "HEAD").write_text("ref: refs/heads/main\n")
    return path


@pytest.fixture(params=["fnox", "no fnox"])
def checkout(tmp_path, request):
    """A stand-in phlegyas checkout, in a folder with a space, with a fake server."""
    root = _repo(tmp_path / "phlegyas checkout")
    text = SCRIPT.read_text()
    assert REAL_FNOX in text
    fnox = tmp_path / "bin" / "fnox"
    if request.param == "fnox":
        _executable(fnox, FAKE_FNOX)
        (root / "fnox.toml").write_text("key-from-the-checkout")
    _executable(root / SCRIPT.name, text.replace(REAL_FNOX, f'FNOX="{fnox}"'))
    _executable(root / ".venv" / "bin" / "phlegyas", FAKE_SERVER)
    return root


@pytest.fixture
def project(tmp_path):
    """The caller's project. Its own fnox.toml must not be the one that is read."""
    root = _repo(tmp_path / "my project")
    (root / "fnox.toml").write_text("key-from-the-project")
    return root


def _start(checkout: Path, cwd: Path, **env: str) -> dict[str, str]:
    base = {k: v for k, v in os.environ.items() if k not in ("AUDIT_LOG_FILE", "ANTHROPIC_API_KEY")}
    done = subprocess.run(
        [str(checkout / SCRIPT.name)],
        cwd=cwd,
        env={**base, **env},
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert done.returncode == 0, done.stderr
    return dict(line.split("=", 1) for line in done.stdout.splitlines())


def test_the_server_runs_in_the_callers_folder(checkout, project):
    assert _start(checkout, project)["cwd"] == str(project.resolve())


def test_tier_2_takes_the_callers_project_not_the_checkout(checkout, project, monkeypatch):
    # On Linux tmp_path is below /tmp, where every write is safe; leave only the project rule.
    monkeypatch.setattr(SafeOperationDetector, "_BUILTIN_SAFE_WRITE_DIRS", [])
    detector = SafeOperationDetector(project_root=_start(checkout, project)["cwd"])

    def safe(path: Path) -> bool:
        return detector.is_safe("Write", {"file_path": str(path.resolve()), "content": "x"})[0]

    assert safe(project / "notes.md") is True
    assert safe(checkout / "notes.md") is False


def test_the_key_comes_from_the_checkouts_fnox_config(checkout, project):
    uses_fnox = (checkout / "fnox.toml").exists()
    expected = "key-from-the-checkout" if uses_fnox else "unset"
    assert _start(checkout, project)["key"] == expected


@pytest.mark.parametrize("env", [{}, {"AUDIT_LOG_FILE": "audit.jsonl"}])
def test_the_audit_log_stays_in_the_checkout(checkout, project, env):
    assert _start(checkout, project, **env)["audit"] == str(checkout.resolve() / "audit.jsonl")


def test_a_relative_audit_log_from_fnox_stays_in_the_checkout(checkout, project):
    if not (checkout / "fnox.toml").exists():
        pytest.skip("needs fnox")
    started = _start(checkout, project, FAKE_FNOX_AUDIT="logs/a.jsonl")
    assert started["audit"] == str(checkout.resolve() / "logs" / "a.jsonl")


def test_an_absolute_audit_log_is_kept(checkout, project):
    assert _start(checkout, project, AUDIT_LOG_FILE="/x/a.jsonl")["audit"] == "/x/a.jsonl"


# Reads whose name isn't a literal, and the names they can stand for. A new one fails
# test_every_name_the_server_reads_reaches_it until it is added here.
COMPUTED_READS = {
    ("nudgehound.py", "ENV"): {nudgehound.ENV},
    ("policy.py", "name"): {*policy._NONINTERACTIVE_ENV, *policy._IGNORED_ENV},
    # Only asks which names in a .env file to warn about.
    ("approver_mcp.py", "k"): set(),
}
LIBRARY_READS = {"ANTHROPIC_BASE_URL", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "SSL_CERT_FILE"}


def _names_read(path: Path) -> set[str]:
    """Environment names a module reads, found in its source."""

    def is_env(node: ast.AST) -> bool:
        text = ast.unparse(node)
        return text in ("env", "os.environ") or text.startswith("(os.environ if ")

    nodes = list(ast.walk(ast.parse(path.read_text())))
    # Elsewhere `env` holds the variables of a command that is being checked.
    if not any(
        isinstance(n, ast.Attribute) and ast.unparse(n) in ("os.environ", "os.getenv")
        for n in nodes
    ):
        return set()
    names: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Call) and node.args:
            func = node.func
            env_method = isinstance(func, ast.Attribute) and is_env(func.value)
            if not env_method and ast.unparse(func) not in ("os.getenv", "getenv"):
                continue
            name = node.args[0]
        elif isinstance(node, ast.Subscript) and is_env(node.value):
            name = node.slice
        elif isinstance(node, ast.Compare) and any(is_env(c) for c in node.comparators):
            name = node.left
        else:
            continue
        if isinstance(name, ast.Constant) and isinstance(name.value, str):
            names.add(name.value)
        else:
            key = (path.name, ast.unparse(name))
            assert key in COMPUTED_READS, f"{path.name}:{node.lineno} reads a name not in this test"
            names |= COMPUTED_READS[key]
    return names


@pytest.fixture(scope="module")
def names_the_server_reads() -> set[str]:
    code = (
        "import sys, phlegyas.approver_mcp\n"
        "print(*[m.__file__ for n, m in sys.modules.items() if n.split('.')[0] == 'phlegyas'], "
        "sep='\\n')"
    )
    env = {**os.environ, "ENABLE_AUDIT_LOG": "false"}
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env)
    assert done.returncode == 0, done.stderr
    return set().union(*(_names_read(Path(f)) for f in done.stdout.splitlines()))


def test_every_name_the_server_reads_reaches_it(checkout, project, names_the_server_reads):
    assert {"ANTHROPIC_API_KEY", "SLACK_APP_TOKEN", "PROJECT_NAME"} <= names_the_server_reads
    needed = names_the_server_reads | LIBRARY_READS | {"PATH", "HOME"}
    given = dict.fromkeys(needed - {"PATH", "HOME"}, "1")
    assert needed - set(_start(checkout, project, **given)["names"].split()) == set()


def test_other_secrets_do_not_reach_the_server(checkout, project):
    others = [
        "VAULT_ROOT_TOKEN",
        "GITHUB_TOKEN",
        "PYPI_TOKEN",
        "ANTHROPIC_API_KEY_2",
        "MY_PHLEGYAS_X",
    ]
    started = _start(checkout, project, **dict.fromkeys(others, "hidden"))
    assert set(started["names"].split()) & set(others) == set()


def test_secrets_that_only_fnox_holds_do_not_reach_the_server(checkout, project):
    if not (checkout / "fnox.toml").exists():
        pytest.skip("needs fnox")
    names = _start(checkout, project)["names"].split()
    assert "FNOX_ONLY_TOKEN" not in names
    assert "ANTHROPIC_API_KEY" in names


def test_an_exported_shell_function_does_not_reach_the_server(checkout, project):
    started = _start(checkout, project, **{"BASH_FUNC_leak%%": "() { echo secret; }"})
    assert "leak" not in started["names"]
