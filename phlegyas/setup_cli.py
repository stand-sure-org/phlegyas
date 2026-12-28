"""
phlegyas-setup: install the root-owned guard on macOS, one step at a time.

    uvx --from phlegyas phlegyas-setup            # do what it can, print the sudo steps left
    uvx --from phlegyas phlegyas-setup --check    # inspect only; exit 1 if anything is wrong

Run it, run the sudo commands it prints, and run it again until it says the guard is on. Every
run looks at the machine afresh, so stopping halfway is fine, and nothing is done twice.

It never calls sudo and never writes outside ``~/.phlegyas`` and the runtime staging area
(``scripts/release-runtime.sh`` builds there). A person reads and runs each root command, so an
agent can't install, replace or weaken the guard that watches it.

The order matters. The settings hook blocks every tool call when the guard can't run, so its
command is printed only after the installed launcher has blocked a dangerous sample and passed a
safe one.

What setup prepares sits in a folder any of the person's processes can write until they run the
commands. So the commands first copy the files into a root-owned folder, check them there against
the hashes in the command itself, and only then put them in place.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from phlegyas.policy import (
    REQUIRED_UID,
    Policy,
    check_owner_and_mode,
    load_policy,
    parse_policy,
)

REPO_URL = "https://github.com/stand-sure-org/phlegyas.git"
HELPERS = (
    "deploy/install-runtime.sh",
    "scripts/runtime-manifest.sh",
    "deploy/phlegyas-guard.sh",
    "deploy/install-deny-patterns.sh",
)
STANZA = "deploy/managed-settings.example.json"
DROP_IN = "50-phlegyas.json"
MARKER = ".phlegyas-release-ok"
MANIFESTS = (".phlegyas-manifest.sha256", ".phlegyas-symlinks")
MDM_DOMAIN = "com.anthropic.claudecode.plist"
MIN_CLAUDE = (2, 1, 295)  # the first version that honours a hook's "onFailure": "block"

# policy.py's defaults, written out so the person installing them can see and change them.
POLICY = {
    "version": 1,
    "approval_mode": "advisory",
    "approval_mode_noninteractive": "blocking",
    "require_signed_decisions": "warn",
    "fail_open": False,
    "remote_ceiling": "moderate_risk",
    "supervisor_timeout_seconds": 60,
    "human_timeout_seconds": 120,
}

_DANGEROUS = {"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}
_SAFE = {"tool_name": "Bash", "tool_input": {"command": "pwd"}}


class SetupError(Exception):
    """Something the person has to sort out before setup can go on."""


@dataclass(frozen=True)
class Machine:
    """Where things live. Tests point it at a temporary tree."""

    home: Path = field(default_factory=Path.home)
    base: Path = Path("/Library/Application Support/Phlegyas")
    claude: Path = Path("/Library/Application Support/ClaudeCode")
    managed_prefs: Path = Path("/Library/Managed Preferences")
    owner_uid: int = REQUIRED_UID

    @property
    def runtime(self) -> Path:
        return self.base / "runtime" / "current"

    @property
    def libexec(self) -> Path:
        return self.base / "libexec"

    @property
    def incoming(self) -> Path:
        return self.base / "incoming"

    @property
    def launcher(self) -> Path:
        return self.libexec / "phlegyas-guard.sh"

    @property
    def policy(self) -> Path:
        return self.base / "policy.json"

    @property
    def drop_in(self) -> Path:
        return self.claude / "managed-settings.d" / DROP_IN

    @property
    def staged(self) -> Path:
        return self.home / "Library/Application Support/phlegyas/runtime/current"

    @property
    def work(self) -> Path:
        return self.home / ".phlegyas"


@dataclass(frozen=True)
class Finding:
    name: str
    ok: bool
    detail: str


# ---------------------------------------------------------------------------
# Inspection: read-only
# ---------------------------------------------------------------------------


def _unprotected(m: Machine, *paths: Path) -> str | None:
    """Why one of `paths` isn't safely root-owned, or None. A missing one counts."""
    for path in paths:
        try:
            problem = check_owner_and_mode(
                path, m.owner_uid, "file" if path.is_file() else "folder"
            )
        except OSError:
            return f"{path} is missing"
        if problem:
            return problem
    return None


def installed_commit(m: Machine) -> str | None:
    try:
        text = (m.runtime / MARKER).read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        return None
    return text if re.fullmatch(r"[0-9a-f]{40}", text) else None


def check_runtime(m: Machine) -> Finding:
    name = "guard runtime"
    if not os.path.lexists(m.runtime):
        return Finding(name, False, "not installed")
    release = m.runtime.resolve()
    releases = (m.base / "runtime" / "releases").resolve()
    if release.parent != releases:
        return Finding(name, False, f"{m.runtime} doesn't point at a release")
    problem = _unprotected(m, m.base, m.base / "runtime", releases, release, release / "bin")
    if problem:
        return Finding(name, False, problem)
    if installed_commit(m) is None:
        return Finding(name, False, f"{release.name} has no build marker")
    return Finding(name, True, release.name)


def check_helpers(m: Machine, wanted: dict[str, bytes] | None = None) -> Finding:
    """The scripts root runs. With `wanted`, they must also match that commit."""
    name = "installer and launcher"
    paths = [m.libexec / Path(h).name for h in HELPERS]
    problem = _unprotected(m, m.libexec, *paths)
    if problem:
        return Finding(name, False, problem)
    for helper, data in (wanted or {}).items():
        if (m.libexec / Path(helper).name).read_bytes() != data:
            return Finding(name, False, f"{Path(helper).name} differs from this release's")
    return Finding(name, True, str(m.libexec))


def check_policy(m: Machine) -> Finding:
    policy = load_policy(m.policy, required_uid=m.owner_uid)
    if not policy.protected:
        return Finding("policy", False, "; ".join(policy.notes))
    detail = f"interactive {policy.approval_mode}, unattended {policy.approval_mode_noninteractive}"
    if _unsigned_approvals(policy):
        detail += "; approvals aren't signed, so an agent could approve its own call"
    return Finding("policy", True, detail)


def _unsigned_approvals(policy: Policy) -> bool:
    """Whether a call can wait for an approval that any of the user's processes could write."""
    modes = (policy.approval_mode, policy.approval_mode_noninteractive)
    return "blocking" in modes and policy.require_signed_decisions != "enforce"


def _probe(command: list[str], call: dict[str, Any]) -> int:
    # An empty HOME, as install-runtime.sh uses: samples stay out of the decision log.
    env = {"HOME": "/var/empty", "PATH": "/usr/bin:/bin", "PHLEGYAS_NOTIFY_MACOS": "false"}
    try:
        return subprocess.run(
            command, input=json.dumps(call), text=True, capture_output=True, env=env, timeout=60
        ).returncode
    except (OSError, subprocess.TimeoutExpired):
        return -1


def check_guard_blocks(m: Machine) -> Finding:
    """Ask the installed guard about two samples. They are only judged, never run."""
    name = "guard blocks"
    command = ["/bin/dash", str(m.launcher)]
    dangerous, safe = (_probe(command, call) for call in (_DANGEROUS, _SAFE))
    if (dangerous, safe) != (2, 0):
        return Finding(
            name, False, f"dangerous sample exit {dangerous} (want 2), safe {safe} (want 0)"
        )
    return Finding(name, True, "dangerous sample blocked, safe one passed")


def claude_version() -> tuple[int, ...] | None:
    try:
        out = subprocess.run(["claude", "--version"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    found = re.search(r"(\d+)\.(\d+)\.(\d+) \(Claude Code\)", out.stdout)
    return tuple(map(int, found.groups())) if found else None


def check_claude() -> Finding:
    version = claude_version()
    shown = ".".join(map(str, version)) if version else "can't tell the version"
    if version is None or version < MIN_CLAUDE:
        need = ".".join(map(str, MIN_CLAUDE))
        return Finding("Claude Code", False, f"{shown}; the hook needs {need} or later")
    return Finding("Claude Code", True, shown)


def longest_wait(m: Machine) -> int:
    """How long the guard may wait for an answer. A hook that times out doesn't block."""
    policy = load_policy(m.policy, required_uid=m.owner_uid)
    return (
        policy.supervisor_timeout_seconds
        + policy.responder_timeout_seconds
        + policy.human_timeout_seconds
    )


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SetupError(f"{path} can't be read as JSON ({exc}). Fix it first.") from exc
    if not isinstance(data, dict):
        raise SetupError(f"{path} is not a JSON object. Fix it first.")
    return data


def managed_files(m: Machine) -> list[Path]:
    """In the order Claude Code merges them: the main file, then drop-ins by name."""
    main = m.claude / "managed-settings.json"
    folder = m.claude / "managed-settings.d"
    drop_ins = sorted(p for p in folder.glob("*.json") if not p.name.startswith("."))
    return [p for p in (main, *drop_ins) if os.path.lexists(p)]


def _hooks(settings: dict[str, Any]) -> Iterable[tuple[str, dict[str, Any], dict[str, Any]]]:
    events = settings.get("hooks")
    for event, entries in (events if isinstance(events, dict) else {}).items():
        for entry in entries if isinstance(entries, list) else ():
            hooks = entry.get("hooks") if isinstance(entry, dict) else None
            for hook in hooks if isinstance(hooks, list) else ():
                if isinstance(hook, dict):
                    yield event, entry, hook


def _is_guard_hook(m: Machine, event: str, entry: dict[str, Any], hook: dict[str, Any]) -> bool:
    return (
        event == "PreToolUse"
        and (entry.get("matcher") or "") in ("", "*")
        and str(m.launcher) in str(hook.get("command", ""))
    )


def _is_handback_hook(event: str, entry: dict[str, Any], hook: dict[str, Any]) -> bool:
    """The optional hand-back gate (deploy/README.md). It sees no other tool."""
    return (
        event == "PreToolUse"
        and entry.get("matcher") == "SubagentHandback"
        and "phlegyas.handback_gate" in str(hook.get("command", ""))
    )


def only_managed_hooks(m: Machine) -> bool:
    value = False
    for path in managed_files(m):
        value = _read_json(path).get("allowManagedHooksOnly", value)
    return value is True


def check_settings(m: Machine) -> Finding:
    name = "Claude Code hook"
    for plist in (m.managed_prefs / MDM_DOMAIN, *m.managed_prefs.glob(f"*/{MDM_DOMAIN}")):
        if plist.exists():
            return Finding(
                name,
                False,
                f"{plist} makes Claude Code ignore managed settings files; add the hook there",
            )
    remote = m.home / ".claude" / "remote-settings.json"
    if remote.exists() and _read_json(remote):
        return Finding(
            name,
            False,
            f"managed settings from a server ({remote}) make Claude Code ignore the files here; "
            "ask whoever runs them to add the hook",
        )
    guards = []
    for path in managed_files(m):
        for event, entry, hook in _hooks(_read_json(path)):
            if _is_guard_hook(m, event, entry, hook):
                guards.append((path, hook))
            elif _is_handback_hook(event, entry, hook):
                continue
            elif event == "PreToolUse" and "phlegyas" in str(hook.get("command", "")).lower():
                return Finding(
                    name,
                    False,
                    f"{path} has an older or partial guard entry; see 'Moving an existing install' "
                    "in deploy/README.md",
                )
    if not guards:
        return Finding(name, False, "not installed")
    for path, hook in guards:
        problem = _unprotected(m, m.claude, path.parent, path)
        if problem:
            return Finding(name, False, problem)
        if hook.get("onFailure") != "block":
            return Finding(name, False, f'{path}: the guard hook needs "onFailure": "block"')
        timeout = hook.get("timeout", 0)
        if type(timeout) is not int or timeout <= longest_wait(m):
            return Finding(
                name,
                False,
                f"{path}: the hook's timeout ({timeout} s) must be longer than the policy's waits "
                f"({longest_wait(m)} s), or a call goes ahead unanswered",
            )
    if not only_managed_hooks(m):
        return Finding(name, False, "allowManagedHooksOnly is off, so other hooks can alter calls")
    return Finding(name, True, str(guards[0][0]))


def inspect(m: Machine) -> list[Finding]:
    found = [check_runtime(m), check_helpers(m), check_policy(m)]
    found += [check_guard_blocks(m), check_claude()]
    try:
        found.append(check_settings(m))
    except SetupError as exc:
        found.append(Finding("Claude Code hook", False, str(exc)))
    return found


def hooks_turned_off(m: Machine, project: Path) -> list[str]:
    """What stops working once only managed hooks run: hooks and the status line."""
    if only_managed_hooks(m):
        return []
    user = m.home / ".claude"
    files = [
        user / "settings.json",
        user / "settings.local.json",
        project / ".claude" / "settings.json",
        project / ".claude" / "settings.local.json",
        *sorted((user / "plugins" / "cache").glob("*/*/*/hooks/hooks.json")),
    ]
    lost = []
    for path in dict.fromkeys(files):
        if not path.is_file():
            continue
        try:
            settings = _read_json(path)
        except SetupError:
            lost.append(f"{path}: couldn't be read; check it yourself")
            continue
        for event, _, hook in _hooks(settings):
            lost.append(f"{path}: {event}: {hook.get('command') or hook.get('type')}")
        if "statusLine" in settings:
            lost.append(f"{path}: the status line")
    return lost


# ---------------------------------------------------------------------------
# Unprivileged work: a private clone, the build, drafts
# ---------------------------------------------------------------------------


def _git_env() -> dict[str, str]:
    """No git settings or hooks from outside: they are code, and would run during the build."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return {
        **env,
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_COUNT": "2",
        "GIT_CONFIG_KEY_0": "core.hooksPath",
        "GIT_CONFIG_VALUE_0": "/dev/null",
        "GIT_CONFIG_KEY_1": "core.fsmonitor",
        "GIT_CONFIG_VALUE_1": "false",
        "GIT_TERMINAL_PROMPT": "0",
    }


def _git(repo: Path, *args: str) -> bytes:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, env=_git_env())
    if proc.returncode != 0:
        raise SetupError(f"git {args[0]} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def _version(tag: str) -> tuple[int, ...] | None:
    return tuple(map(int, tag.split("."))) if re.fullmatch(r"\d+\.\d+\.\d+", tag) else None


def fetch_source(repo: Path, ref: str | None, url: str = REPO_URL) -> tuple[Path, str, str]:
    """Fetch into `repo`, a new empty folder. Returns (repo, ref, commit).

    Only a commit on upstream `main` is returned: root will run files from it. Nothing is reused
    from an earlier run, so nothing planted there (hooks, config, tags) counts.
    """
    _git(repo, "init", "--quiet")
    specs = ("+refs/heads/main:refs/phlegyas/main", "+refs/tags/*:refs/phlegyas/tags/*")
    _git(repo, "fetch", "--quiet", "--no-tags", "--prune", url, *specs)
    if ref is None:
        tags = _git(repo, "for-each-ref", "--format=%(refname:lstrip=3)", "refs/phlegyas/tags/")
        releases = [t for t in tags.decode().split() if _version(t)]
        if not releases:
            raise SetupError("no releases found; pass --ref")
        ref = max(releases, key=lambda t: _version(t) or ())
    if ref == "main":
        name = "refs/phlegyas/main"
    elif re.fullmatch(r"[0-9a-f]{7,40}", ref):
        name = ref
    else:
        name = f"refs/phlegyas/tags/{ref}"
    try:
        commit = _git(repo, "rev-parse", "--verify", "--quiet", f"{name}^{{commit}}")
    except SetupError:
        raise SetupError(f"{ref} is not a release, main, or a commit on main") from None
    sha = commit.decode().strip()
    try:
        _git(repo, "merge-base", "--is-ancestor", sha, "refs/phlegyas/main")
    except SetupError:
        raise SetupError(f"{ref} ({sha[:8]}) is not on main at {url}; refusing it") from None
    return repo, ref, sha


def files_at(repo: Path, commit: str, paths: Iterable[str]) -> dict[str, bytes]:
    """Read from the commit itself, so edits in the clone's folder don't matter."""
    return {path: _git(repo, "show", f"{commit}:{path}") for path in paths}


def build(m: Machine, repo: Path, commit: str) -> Path:
    """Build the release and return its folder, not the `current` link that points at it."""
    if shutil.which("uv") is None:
        raise SetupError("uv is needed to build the runtime: https://docs.astral.sh/uv/")
    _git(repo, "checkout", "--quiet", "--force", "--detach", commit)
    script = str(repo / "scripts" / "release-runtime.sh")
    if subprocess.run([script, commit], env=_git_env()).returncode != 0:
        raise SetupError("the runtime build failed; see the messages above")
    release = m.staged.resolve()
    if not release.name.endswith(f"-{commit[:8]}"):
        raise SetupError(f"expected a build of {commit[:8]}, found {release.name}")
    return release


def write_drafts(m: Machine, files: dict[str, bytes]) -> Path:
    folder = m.work / "setup"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if stat.S_IMODE(folder.stat().st_mode) != 0o700:
        folder.chmod(0o700)
    for name, data in files.items():
        draft = folder / Path(name).name
        draft.unlink(missing_ok=True)  # always a new file, whatever was there
        with open(draft, "xb") as f:
            f.write(data)
    return folder


def _stanza(m: Machine, shipped: bytes) -> bytes:
    """The shipped settings, with the hook's timeout long enough for the installed policy."""
    data = json.loads(shipped)
    for _, _, hook in _hooks(data):
        hook["timeout"] = longest_wait(m) + 60
    return (json.dumps(data, indent=2) + "\n").encode()


def policy_draft(drafts: Path) -> tuple[Path, bytes]:
    """The draft policy and its content. One the person has edited is kept, and must be valid."""
    draft = drafts / "policy.json"
    if not os.path.lexists(draft):
        with open(draft, "xb") as f:
            f.write((json.dumps(POLICY, indent=2) + "\n").encode())
        draft.chmod(0o644)
    try:
        fd = os.open(draft, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with open(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("not a regular file")
            data = f.read()
    except OSError as exc:
        raise SetupError(f"can't read the draft policy {draft}: {exc}. Delete it.") from exc
    # No owner check: a draft is the person's. These bytes are hashed, and only they get installed.
    loaded = parse_policy(data, draft)
    if not loaded.protected:
        raise SetupError(f"the draft policy isn't valid: {'; '.join(loaded.notes)}")
    return draft, data


def _describe_policy(draft: Path, data: bytes) -> None:
    """Show the policy, and how it differs from the default: a draft may not be the person's."""
    print(f"The policy to install, {draft}:\n")
    print(data.decode("utf-8"))
    policy = json.loads(data)
    changed = [
        f"  {key}: {json.dumps(policy.get(key))} (default {json.dumps(POLICY.get(key))})"
        for key in sorted({*policy, *POLICY})
        if policy.get(key) != POLICY.get(key)
    ]
    if changed:
        print("This is NOT the default policy. If you didn't edit it, delete it and run")
        print("phlegyas-setup again. The differences:\n")
        print("\n".join(changed) + "\n")
    else:
        print(
            "Unattended sessions are `blocking`: a call the guard can't clear waits up to 3 minutes"
            "\nfor someone to approve it, then is denied. If you want otherwise, edit the file and"
            "\nrun phlegyas-setup again before the steps below.\n"
        )
    if _unsigned_approvals(parse_policy(data, draft)):
        print(
            "Approvals aren't signed. Any process running as you can approve a waiting call, the"
            "\nagent that is waiting included. This catches mistakes; it doesn't stop an agent that"
            "\ntries to get around it. The log marks these as `tier3_unsigned_approved`.\n"
        )


# ---------------------------------------------------------------------------
# The sudo commands a person runs
# ---------------------------------------------------------------------------


def _sudo(*words: object) -> str:
    return shlex.join(["sudo", *map(str, words)])


def _folder(path: Path) -> str:
    return _sudo("install", "-d", "-o", "root", "-g", "wheel", "-m", "755", path)


def _install(mode: str, *paths: object) -> str:
    return _sudo("install", "-o", "root", "-g", "wheel", "-m", mode, *paths)


def _backup(path: Path) -> list[str]:
    """Not *.json: Claude Code would load a backup left in managed-settings.d."""
    if not os.path.lexists(path):
        return []
    return [_sudo("cp", "-p", path, f"{path}.bak-{datetime.now():%Y%m%d-%H%M%S}")]


def _verify(sums: dict[Path, str]) -> str:
    lines = [f"{digest}  {path}" for path, digest in sums.items()]
    printed = shlex.join(["printf", "%s\\n", *lines])
    return f"{printed} | /usr/bin/shasum -a 256 -c -"


def file_commands(m: Machine, files: list[tuple[Path, bytes, str, object]]) -> list[str]:
    """Install (draft, content, mode, destination) files: copy as root, check, then place them.

    The hashes are of the content held in memory, never of a draft read back from disk. They are in
    the printed command and the copies belong to root, so a changed draft makes the check fail and
    nothing is installed.
    """
    sums = {
        m.incoming / draft.name: hashlib.sha256(data).hexdigest() for draft, data, _, _ in files
    }
    placed = [_install(mode, m.incoming / draft.name, dest) for draft, _, mode, dest in files]
    return [
        _folder(m.base),
        _folder(m.incoming),
        _install("644", *(draft for draft, _, _, _ in files), f"{m.incoming}/"),
        " && ".join([_verify(sums), *placed]),
    ]


def runtime_command(m: Machine, release: Path, *, expect: bool) -> str:
    """Install the release, and check that the root-owned copy is the one just built.

    With `expect` the installer checks that itself, before it puts anything in place. Releases
    before 0.13 have an installer without the option; there, only the check afterwards remains.
    """
    installed = m.base / "runtime" / "releases" / release.name
    sums = {
        installed / name: hashlib.sha256((release / name).read_bytes()).hexdigest()
        for name in MANIFESTS
    }
    options = ("--expect", *sums.values()) if expect else ()
    return f"{_sudo(m.libexec / 'install-runtime.sh', *options, release)} && {_verify(sums)}"


def settings_commands(m: Machine, drafts: Path, stanza: bytes) -> list[str]:
    return [
        *_backup(m.drop_in),
        _folder(m.claude),
        _folder(m.drop_in.parent),
        *file_commands(m, [(drafts / DROP_IN, stanza, "644", m.drop_in)]),
    ]


def _print_commands(commands: list[str]) -> None:
    print("\nRun these yourself, in order (inside Claude Code, start each with `! `):\n")
    for command in commands:
        print(f"  {command}")
    print(
        "\nThe steps that check hashes print OK for each file. If one prints FAILED, stop: something"
        "\nchanged the files after phlegyas-setup prepared them. Run phlegyas-setup again."
    )


# ---------------------------------------------------------------------------
# The two modes
# ---------------------------------------------------------------------------


def report(findings: list[Finding]) -> int:
    for f in findings:
        print(f"  {'ok     ' if f.ok else 'PROBLEM'}  {f.name}: {f.detail}")
    return 0 if all(f.ok for f in findings) else 1


def setup(m: Machine, ref: str | None, hooks_reviewed: bool, project: Path) -> int:
    policy = check_policy(m)
    check_settings(m)  # stops here if a settings file is broken, before any work
    found = [] if ref else inspect(m)
    if found and all(f.ok for f in found):
        report(found)
        print("\nThe guard is on. To move to another release, pass --ref.")
        return 0

    if os.path.lexists(m.policy) and not policy.ok:
        raise SetupError(f"the installed policy isn't used: {policy.detail}. Fix or remove it.")

    m.work.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="src-", dir=m.work) as clone:
        return _setup_from(m, Path(clone), ref, hooks_reviewed, project)


def _setup_from(
    m: Machine, clone: Path, ref: str | None, hooks_reviewed: bool, project: Path
) -> int:
    runtime, settings = check_runtime(m), check_settings(m)
    repo, ref, commit = fetch_source(clone, ref or installed_commit(m))
    files = files_at(repo, commit, (*HELPERS, STANZA))
    helpers = check_helpers(m, {h: files[h] for h in HELPERS})
    stanza = _stanza(m, files[STANZA])
    drafts = write_drafts(m, {**{h: files[h] for h in HELPERS}, DROP_IN: stanza})

    commands: list[str] = []
    to_install: list[tuple[Path, bytes, str, object]] = []
    if not helpers.ok:
        commands += [_folder(m.base), _folder(m.libexec)]
        names = {Path(h).name: files[h] for h in HELPERS}
        to_install += [(drafts / n, data, "755", m.libexec / n) for n, data in names.items()]
    if not os.path.lexists(m.policy):
        draft, data = policy_draft(drafts)
        to_install.append((draft, data, "644", m.policy))
        _describe_policy(draft, data)
    if to_install:
        commands += file_commands(m, to_install)
    if not runtime.ok or installed_commit(m) != commit:
        print(f"Building the guard from {ref} ({commit[:8]})...", flush=True)
        expect = b'if [ "${1:-}" = --expect ]; then' in files["deploy/install-runtime.sh"]
        commands.append(runtime_command(m, build(m, repo, commit), expect=expect))
    if commands:
        _print_commands(list(dict.fromkeys(commands)))
        print("\nThen run phlegyas-setup again. Nothing is guarded until the last step.")
        return 0

    blocks = check_guard_blocks(m)
    if not blocks.ok:
        raise SetupError(f"the installed guard doesn't work yet: {blocks.detail}")
    if settings.ok:
        report(inspect(m))
        print("\nThe guard is on.")
        return 0
    if settings.detail != "not installed":
        raise SetupError(f"Claude Code settings need a look: {settings.detail}")

    claude = check_claude()
    if not claude.ok:
        raise SetupError(f"Claude Code: {claude.detail}")

    lost = hooks_turned_off(m, project)
    if lost and not hooks_reviewed:
        print(
            "The guard works. Turning it on lets only managed hooks run, so these stop working:\n"
        )
        for line in lost:
            print(f"  {line}")
        print(
            "\nTo keep one, move it into managed settings first; see"
            "\n'What allowManagedHooksOnly turns off' in deploy/README.md."
            "\nWhen you're happy with that, run: phlegyas-setup --hooks-reviewed"
        )
        return 0
    print("The guard works. Last step: turn it on.")
    if not only_managed_hooks(m):
        print("Only managed hooks run after this. Other projects' hooks stop too.")
    _print_commands(settings_commands(m, drafts, stanza))
    print(
        "\nThen restart your Claude Code sessions and run phlegyas-setup --check. To be sure"
        "\nClaude Code uses the hook, look for it under PreToolUse in /hooks."
        f"\nTo turn it off again: {_sudo('rm', m.drop_in)}"
    )
    return 0


def main(argv: list[str] | None = None, machine: Machine | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="phlegyas-setup",
        description="Install the root-owned phlegyas guard on macOS. Prints the sudo commands; "
        "never runs them.",
    )
    parser.add_argument("--check", action="store_true", help="inspect only; exit 1 on a problem")
    parser.add_argument(
        "--ref", help="release, main, or a commit on main (default: latest release)"
    )
    parser.add_argument(
        "--hooks-reviewed",
        action="store_true",
        help="you have seen which existing hooks will stop working",
    )
    args = parser.parse_args(argv)
    if sys.platform != "darwin":
        print("phlegyas-setup: the root-owned guard runs only on macOS.", file=sys.stderr)
        print("Elsewhere, use the hook in the README's Quick Start.", file=sys.stderr)
        return 1
    if os.geteuid() == 0:
        print("phlegyas-setup: run it as yourself, without sudo.", file=sys.stderr)
        return 1
    m = machine or Machine()
    try:
        if args.check:
            return report(inspect(m))
        return setup(m, args.ref, args.hooks_reviewed, Path.cwd())
    except SetupError as exc:
        print(f"phlegyas-setup: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
