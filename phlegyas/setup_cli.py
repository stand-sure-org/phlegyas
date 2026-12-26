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
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from phlegyas.policy import REQUIRED_UID, check_owner_and_mode, load_policy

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
MDM_DOMAIN = "com.anthropic.claudecode.plist"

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
    return Finding("policy", True, detail)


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
    guards = []
    for path in managed_files(m):
        for event, entry, hook in _hooks(_read_json(path)):
            if _is_guard_hook(m, event, entry, hook):
                guards.append((path, hook))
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
        problem = _unprotected(m, path.parent, path)
        if problem:
            return Finding(name, False, problem)
        if hook.get("onFailure") != "block":
            return Finding(name, False, f'{path}: the guard hook needs "onFailure": "block"')
    if not only_managed_hooks(m):
        return Finding(name, False, "allowManagedHooksOnly is off, so other hooks can alter calls")
    return Finding(name, True, str(guards[0][0]))


def inspect(m: Machine) -> list[Finding]:
    found = [check_runtime(m), check_helpers(m), check_policy(m)]
    found.append(check_guard_blocks(m))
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


def _git(repo: Path, *args: str) -> bytes:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True)
    if proc.returncode != 0:
        raise SetupError(f"git {args[0]} failed: {proc.stderr.decode(errors='replace').strip()}")
    return proc.stdout


def _version(tag: str) -> tuple[int, ...] | None:
    return tuple(map(int, tag.split("."))) if re.fullmatch(r"\d+\.\d+\.\d+", tag) else None


def fetch_source(m: Machine, ref: str | None, url: str = REPO_URL) -> tuple[Path, str, str]:
    """A clone of our own, never the user's checkout. Returns (repo, ref, commit)."""
    repo = m.work / "src"
    m.work.mkdir(mode=0o700, exist_ok=True)
    if not (repo / ".git").exists():
        proc = subprocess.run(["git", "clone", "--quiet", url, str(repo)])
        if proc.returncode != 0:
            raise SetupError(f"couldn't clone {url}")
    _git(repo, "fetch", "--quiet", "--tags", "--force", "origin")
    if ref is None:
        tags = [t for t in _git(repo, "tag", "--list").decode().split() if _version(t)]
        if not tags:
            raise SetupError("no release tags found; pass --ref")
        ref = max(tags, key=lambda t: _version(t) or ())
    for name in (f"refs/tags/{ref}", f"refs/remotes/origin/{ref}", ref):
        try:
            args = ("rev-parse", "--verify", "--quiet", "--end-of-options", f"{name}^{{commit}}")
            return repo, ref, _git(repo, *args).decode().strip()
        except SetupError:
            continue
    raise SetupError(f"{ref} is not a release, branch or commit of phlegyas")


def files_at(repo: Path, commit: str, paths: Iterable[str]) -> dict[str, bytes]:
    """Read from the commit itself, so edits in the clone's folder don't matter."""
    return {path: _git(repo, "show", f"{commit}:{path}") for path in paths}


def build(repo: Path, commit: str) -> None:
    if shutil.which("uv") is None:
        raise SetupError("uv is needed to build the runtime: https://docs.astral.sh/uv/")
    _git(repo, "checkout", "--quiet", "--force", "--detach", commit)
    if subprocess.run([str(repo / "scripts" / "release-runtime.sh"), commit]).returncode != 0:
        raise SetupError("the runtime build failed; see the messages above")


def write_drafts(m: Machine, files: dict[str, bytes]) -> Path:
    folder = m.work / "setup"
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if stat.S_IMODE(folder.stat().st_mode) != 0o700:
        folder.chmod(0o700)
    for name, data in files.items():
        (folder / Path(name).name).write_bytes(data)
    return folder


def policy_draft(m: Machine, drafts: Path) -> Path:
    """The draft policy. One the person has edited is kept, and must still be valid."""
    draft = drafts / "policy.json"
    if not draft.exists():
        draft.write_text(json.dumps(POLICY, indent=2) + "\n", encoding="utf-8")
        draft.chmod(0o644)
    loaded = load_policy(draft, required_uid=os.getuid())
    if not loaded.protected:
        raise SetupError(f"the draft policy isn't valid: {'; '.join(loaded.notes)}")
    return draft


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


def helper_commands(m: Machine, drafts: Path) -> list[str]:
    sources = [drafts / Path(h).name for h in HELPERS]
    return [_folder(m.base), _folder(m.libexec), _install("755", *sources, f"{m.libexec}/")]


def runtime_command(m: Machine) -> str:
    return _sudo(m.libexec / "install-runtime.sh", m.staged)


def settings_commands(m: Machine, drafts: Path) -> list[str]:
    return [
        *_backup(m.drop_in),
        _folder(m.claude),
        _folder(m.drop_in.parent),
        _install("644", drafts / DROP_IN, m.drop_in),
    ]


def _print_commands(commands: list[str]) -> None:
    print("\nRun these yourself, in order (inside Claude Code, start each with `! `):\n")
    for command in commands:
        print(f"  {command}")


# ---------------------------------------------------------------------------
# The two modes
# ---------------------------------------------------------------------------


def report(findings: list[Finding]) -> int:
    for f in findings:
        print(f"  {'ok     ' if f.ok else 'PROBLEM'}  {f.name}: {f.detail}")
    return 0 if all(f.ok for f in findings) else 1


def setup(m: Machine, ref: str | None, hooks_reviewed: bool, project: Path) -> int:
    runtime, policy, settings = check_runtime(m), check_policy(m), check_settings(m)
    if not ref and all(f.ok for f in inspect(m)):
        report(inspect(m))
        print("\nThe guard is on. To move to another release, pass --ref.")
        return 0

    if os.path.lexists(m.policy) and not policy.ok:
        raise SetupError(f"the installed policy isn't used: {policy.detail}. Fix or remove it.")

    repo, ref, commit = fetch_source(m, ref or installed_commit(m))
    files = files_at(repo, commit, (*HELPERS, STANZA))
    helpers = check_helpers(m, {h: files[h] for h in HELPERS})
    drafts = write_drafts(
        m,
        {
            **{h: files[h] for h in HELPERS},
            DROP_IN: files[STANZA],
        },
    )

    commands: list[str] = []
    if not helpers.ok:
        commands += helper_commands(m, drafts)
    if not runtime.ok or installed_commit(m) != commit:
        print(f"Building the guard from {ref} ({commit[:8]})...", flush=True)
        build(repo, commit)
        commands.append(runtime_command(m))
    if not os.path.lexists(m.policy):
        draft = policy_draft(m, drafts)
        commands.append(_install("644", draft, m.policy))
        print(f"\nThe policy to install, {draft}:\n")
        print(draft.read_text(encoding="utf-8"))
        print(
            "\nUnattended sessions are `blocking`: a call the guard can't clear waits up to 3 minutes"
            "\nfor someone to approve it, then is denied. Edit the file first if you want otherwise."
        )
    if commands:
        _print_commands(commands)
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

    lost = hooks_turned_off(m, project)
    if lost and not hooks_reviewed:
        print(
            "The guard works. Turning it on lets only managed hooks run, so these stop working:\n"
        )
        for line in lost:
            print(f"  {line}")
        print(
            "\nOther projects' hooks stop too. To keep one, move it into managed settings first; see"
            "\n'What allowManagedHooksOnly turns off' in deploy/README.md."
            "\nWhen you're happy with that, run: phlegyas-setup --hooks-reviewed"
        )
        return 0
    print("The guard works. Last step: turn it on.")
    _print_commands(settings_commands(m, drafts))
    print(
        "\nThen restart your Claude Code sessions, look for the PreToolUse hook in /hooks, and run"
        f"\nphlegyas-setup --check. To turn it off again: {_sudo('rm', m.drop_in)}"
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
        "--ref", help="release, branch or commit to install (default: latest release)"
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
