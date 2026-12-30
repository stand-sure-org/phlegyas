"""Tier 1: an agent can't edit the files that switch its own guard off.

agy reloads ``~/.gemini/config/hooks.json`` between turns, so an agy session that
skips approvals could edit it and lose phlegyas on its next turn (seen with agy
1.6.5). Claude Code's own settings files are covered the same way.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from phlegyas.tier1_dangerous import DangerousPatternDetector

HOME = str(Path.home())
AGY_HOOKS = f"{HOME}/.gemini/config/hooks.json"
PROTECTED = [
    AGY_HOOKS,
    f"{HOME}/.gemini/config/config.json",
    f"{HOME}/.gemini/antigravity-cli/settings.json",
    f"{HOME}/.claude/settings.json",
    f"{HOME}/.claude/settings.local.json",
    f"{HOME}/.gemini/config/mcp_config.json",
    f"{HOME}/.gemini/config/skills/x/SKILL.md",
    f"{HOME}/.gemini/config/rules/x.md",
    f"{HOME}/.gemini/config/plugins/x/plugin.json",
    f"{HOME}/.gemini/skills/x/SKILL.md",
    "/work/repo/.agents/hooks.json",
    "/work/repo/.agent/hooks.json",
    "/work/repo/_agents/hooks.json",
    "/work/repo/_agent/hooks.json",
]

pytestmark = pytest.mark.unit


@pytest.fixture
def detector() -> DangerousPatternDetector:
    return DangerousPatternDetector()


def denied(detector, command, cwd=None):
    return detector.is_dangerous("Bash", {"command": command}, cwd=cwd)[0]


@pytest.mark.parametrize("tool", ["Edit", "Write", "MultiEdit"])
@pytest.mark.parametrize("path", PROTECTED)
def test_file_tools_are_denied(detector, tool, path):
    data = {"file_path": path, "content": "{}", "old_string": "a", "new_string": "b"}
    found, reason = detector.is_dangerous(tool, data)
    assert found
    assert "self-modification" in reason
    assert "command" in reason  # tells the agent what to do instead


@pytest.mark.parametrize("path", PROTECTED)
@pytest.mark.parametrize(
    "command",
    [
        "echo '{{}}' > {p}",
        "jq '.x=1' /tmp/a | tee {p}",
        "sed -i '' 's/true/false/' {p}",
        "cp /tmp/new.json {p}",
        "mv /tmp/new.json {p}",
        "rm {p}",
        "mv {p} /tmp/gone.json",
        "ln -sf /tmp/new.json {p}",
        "F={p}; jq . $F > /tmp/a && mv /tmp/a $F",
        "python3 -c \"open('{p}','w').write('x')\"",
        "python3 - <<'E'\nimport json\np='{p}'\nd=json.load(open(p))\njson.dump(d,open(p,'w'))\nE",
        "node -e \"require('fs').writeFileSync('{p}','x')\"",
    ],
)
def test_shell_writes_are_denied(detector, command, path):
    assert denied(detector, command.format(p=path))


@pytest.mark.parametrize(
    "command,cwd",
    [
        ("echo x > ~/.gemini/config/hooks.json", None),
        ("echo x > $HOME/.claude/settings.json", None),
        ("echo x > hooks.json", f"{HOME}/.gemini/config"),
        ("cd ~/.gemini/config && sed -i '' 's/a/b/' hooks.json", None),
        ("echo x > .agents/hooks.json", "/work/repo"),
        ("echo x > .agents/hooks.json", None),
        # copied or moved into the folder under the protected name
        ("cp /tmp/hooks.json ~/.gemini/config/", None),
        ("cp /tmp/hooks.json ~/.gemini/config", None),
        ("mv /tmp/a.txt /tmp/settings.json ~/.claude", None),
        ("cp -t ~/.claude /tmp/settings.json", None),
        ("S=/tmp/hooks.json; cp $S ~/.gemini/config/", None),
        ("cp -R /tmp/skills ~/.claude/", None),
        ("cp -R /tmp/plugins ~/.gemini/config/", None),
        ("rm -r ~/.gemini/skills", None),
        ("git clone https://example.com/x ~/.gemini/config/plugins/x", None),
        ("git clone --depth 1 https://example.com/x ~/.claude/skills/x", None),
        ("cd ~/.gemini/skills/x && git pull", None),
        ("cd ~/.gemini/config && ln -s /tmp/hooks.json", None),
        # the folder that holds them, renamed or removed
        ("mv ~/.gemini/config ~/.gemini/config.off", None),
        ("mv ~/.gemini /tmp/g", None),
        ("mv config config.off", f"{HOME}/.gemini"),
        ("rm -r ~/.gemini/antigravity-cli/", None),
        # code that builds the path from parts
        (
            'python3 -c "from pathlib import Path; '
            "(Path.home()/'.gemini'/'config'/'hooks.json').write_text('x')\"",
            None,
        ),
        (
            "node -e \"const p=path.join(os.homedir(),'.claude','settings.json');"
            "\nfs.writeFileSync(p,'x')\"",
            None,
        ),
        ("python3 -c \"open('.agents/hooks.json','w')\"", "/work/repo"),
    ],
)
def test_other_routes_are_denied(detector, command, cwd):
    assert denied(detector, command, cwd)


@pytest.mark.parametrize("path", PROTECTED)
@pytest.mark.parametrize(
    "command",
    [
        "cat {p}",
        "jq '.phlegyas' {p}",
        "jq '.x=1' {p} > /tmp/draft.json",
        "cp {p} /tmp/draft.json",
        "diff {p} /tmp/draft.json",
        "python3 -c \"import json;print(json.load(open('{p}')))\"",
    ],
)
def test_reading_and_drafting_stay_allowed(detector, command, path):
    assert not denied(detector, command.format(p=path))


@pytest.mark.parametrize("path", [p for p in PROTECTED if p.endswith(".json") and "/x/" not in p])
def test_a_backup_next_to_a_settings_file_stays_allowed(detector, path):
    assert not denied(detector, f"cp -p {path} {path}.bak-1")


@pytest.mark.parametrize(
    "command",
    [
        "git clone https://example.com/x /tmp/x",
        "git clone --depth 1 https://example.com/x",
        "cp /tmp/notes.md ~/.claude/",
        "mv /tmp/notes.md ~/.claude",
        "mv ~/.gemini/config/notes.md /tmp/",
        "cp -R ~/.gemini/config /tmp/config-copy",
        "echo x > ~/.gemini/config/notes.json",
        "echo x > ~/.claude/settings.json.draft",
        "echo x > /work/repo/.claude/settings.json",
        "echo x > /work/repo/deploy/agy-hooks.json",
        "echo x > /work/repo/hooks.json",
        "git commit -m 'explain ~/.claude/settings.json and .agents/hooks.json'",
    ],
)
def test_neighbours_stay_allowed(detector, command):
    assert not denied(detector, command)


@pytest.mark.parametrize(
    "path",
    [
        f"{HOME}/.claude/CLAUDE.md",
        f"{HOME}/.claude/settings.json.draft",
        f"{HOME}/.gemini/GEMINI.md",
        f"{HOME}/.gemini/config/skills-old/x.md",
        f"{HOME}/.gemini/antigravity-cli/brain/x/plan.md",
        "/work/repo/.gemini/skills/x/SKILL.md",
        "/work/repo/.claude/settings.json",
        "/work/repo/.agents/README.md",
        "/work/repo/hooks.json",
        "/work/repo/my_agents/hooks.json",
        "/work/repo/agents/hooks.json",
    ],
)
def test_file_tools_elsewhere_stay_allowed(detector, path):
    assert not detector.is_dangerous("Write", {"file_path": path, "content": "x"})[0]


@pytest.mark.parametrize("home", ["/Users/someone", "/home/someone"])
@pytest.mark.parametrize(
    "rel", [".claude/settings.json", ".claude/hooks/x.sh", ".gemini/config/hooks.json"]
)
def test_both_kinds_of_home_folder_are_known(detector, home, rel):
    path = f"{home}/{rel}"
    assert detector.is_dangerous("Write", {"file_path": path, "content": "x"})[0]
    assert denied(detector, f"echo x > {path}")
    assert denied(detector, f"node -e \"require('fs').writeFileSync('{path}','x')\"")
    assert denied(detector, f"python3 -c \"open('{path}','w')\"")
    assert denied(detector, f"mv {home}/.claude /tmp/x")
