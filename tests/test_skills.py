"""Agent Skills under skills/: frontmatter, referenced repo paths and the ground rules."""

from __future__ import annotations

import re
import shlex
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILLS_DIR = REPO_ROOT / "skills"

if not SKILLS_DIR.is_dir():  # the sdist ships tests/ but not skills/
    pytest.skip("skills/ is not in this tree", allow_module_level=True)

EXPECTED_SKILLS = {
    "phlegyas-setup",
    "phlegyas-upgrade",
    "phlegyas-trust",
    "phlegyas-triage",
    "phlegyas-tune",
}
NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

# Every skill must carry these, word for word.
GROUND_RULES = (
    "A human runs every `sudo` command and every deploy or install step",
    "An agent should never run them.",
    "Never work around a Tier 1 block",
    "Never print secret values",
)

# Inline-code spans whose first token starts like this are repo paths that must exist.
_REPO_PREFIXES = ("deploy/", "scripts/", "phlegyas/", "tests/", "skills/", "protocol/", "docs/")
# Root-level repo files: README.md-style docs, *.example.json, *.sh, pyproject.toml.
_ROOT_FILES = re.compile(r"^(?:[A-Z][A-Z_]*\.md|[\w-]+\.example\.json|[\w-]+\.sh|pyproject\.toml)$")
_INLINE_CODE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
_FENCE = re.compile(r"^```.*?^```", re.DOTALL | re.MULTILINE)


def _skill_files() -> list[Path]:
    return sorted(SKILLS_DIR.glob("*/SKILL.md"))


def _split(text: str) -> tuple[dict[str, str], str]:
    """Minimal frontmatter parser: `---`, one `key: value` per line, `---`."""
    lines = text.splitlines()
    assert lines and lines[0] == "---", "SKILL.md must start with a --- frontmatter line"
    end = lines.index("---", 1)
    meta: dict[str, str] = {}
    for line in lines[1:end]:
        if not line.strip():
            continue
        key, sep, value = line.partition(":")
        assert sep and key and key == key.strip(), f"bad frontmatter line: {line!r}"
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        else:
            # Plain YAML scalars break on these; quote the value instead.
            assert ": " not in value and " #" not in value, f"quote this value: {line!r}"
        meta[key] = value
    return meta, "\n".join(lines[end + 1 :])


def _repo_paths(body: str) -> set[str]:
    body = _FENCE.sub("", body)
    paths = set()
    for span in _INLINE_CODE.findall(body):
        token = span.split()[0] if span.split() else ""
        if token.startswith(_REPO_PREFIXES) or _ROOT_FILES.match(token):
            paths.add(token.rstrip(".,;:"))
    return paths


def test_the_skills_exist():
    assert {p.parent.name for p in _skill_files()} == EXPECTED_SKILLS


@pytest.mark.parametrize("skill", _skill_files(), ids=lambda p: p.parent.name)
class TestSkill:
    def test_frontmatter(self, skill: Path):
        meta, body = _split(skill.read_text(encoding="utf-8"))
        assert set(meta) == {"name", "description"}
        assert meta["name"] == skill.parent.name
        assert NAME_RE.match(meta["name"]) and len(meta["name"]) <= 64
        assert meta["description"].strip()
        assert len(meta["description"]) < 1024
        assert body.strip()

    def test_short_enough(self, skill: Path):
        assert len(skill.read_text(encoding="utf-8").splitlines()) <= 160

    def test_ground_rules(self, skill: Path):
        text = skill.read_text(encoding="utf-8")
        for rule in GROUND_RULES:
            assert rule in text, f"missing ground rule: {rule!r}"

    def test_referenced_repo_paths_exist(self, skill: Path):
        _, body = _split(skill.read_text(encoding="utf-8"))
        paths = _repo_paths(body)
        assert paths, "expected at least one repo path reference"
        missing = sorted(p for p in paths if not (REPO_ROOT / p).exists())
        assert not missing, f"referenced paths not in the repo: {missing}"


def test_tune_commands_parse():
    """The tune skill's commands exist as written, and a draft needs the human's choice."""
    from phlegyas import tune

    text = (SKILLS_DIR / "phlegyas-tune" / "SKILL.md").read_text(encoding="utf-8")
    commands = re.findall(r'^"\$R/phlegyas-tune" ([^>#\n]+)', text, re.MULTILINE)
    assert {c.split()[0] for c in commands} == {"report", "draft"}
    for command in commands:
        tune.build_parser().parse_args(shlex.split(command))
    assert "Run `draft` only for a class or rule the human has named or agreed to" in text


def test_path_extraction():
    body = (
        "Run `scripts/release-runtime.sh 0.5.0`, read `CHANGELOG.md`, see `phlegyas/x.py`.\n"
        "Not paths: `~/.claude/x.json`, `/Library/y`, `phlegyas.guard`, `policy.json`.\n"
        "```\nscripts/ignored-in-fence.sh\n```\n"
    )
    assert _repo_paths(body) == {"scripts/release-runtime.sh", "CHANGELOG.md", "phlegyas/x.py"}


@pytest.mark.parametrize(
    "path",
    [
        *sorted(p.relative_to(REPO_ROOT) for p in (REPO_ROOT / "skills").glob("*/SKILL.md")),
        "CLAUDE.md",
        "deploy/README.md",
        "deploy/mac-health-query.md",
    ],
    ids=str,
)
def test_a_draft_is_never_installed_straight_from_where_an_agent_can_change_it(path):
    """It is copied to a root-owned folder, read there, and installed from there."""
    text = (REPO_ROOT / path).read_text().replace("\\\n", " ")
    for line in text.splitlines():
        for step in re.findall(r"sudo install -o root[^`]*", line):
            if re.search(r"(/tmp/|~/\.claude/safe|<draft>)", step):
                assert "/incoming/" in step, step
