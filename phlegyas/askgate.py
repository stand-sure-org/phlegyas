"""Ask-gate: who a session is (role) and the standing rules that cover its questions.

Design: ``.specify/features/ask-gate/DESIGN.md`` sections 4 to 6.

Role
    Facts the guard checks itself: the project (the repository enclosing ``cwd``, Tier 2's
    resolver), its GitHub ``owner/name`` read from the repository's own config, and the session
    kind. An environment claim (``CYGNUS_*``, ``PHLEGYAS_NONINTERACTIVE``, an SDK entrypoint) can
    only narrow the kind to ``unattended``; nothing in the payload or env widens anything.
    ``resolve_role`` is the one function the guard, the SessionStart hook and the publish hook
    share, so injected rules can never promise what the gate refuses.

Standing rules
    A Rego policy compiled to Wasm, pinned by SHA-256 in the root-owned trust store's
    ``standing_rules`` section (``phlegyas-rules`` prints it; a human installs it). Loading is
    strict: any unknown key, a wrong version or a hash mismatch means no rules plus a
    ``standing_rules_invalid`` note. "No rules" never covers anything, so gated actions fail
    closed. Classes that must always reach a human (``NEVER_PROMOTED``) are never covered,
    whatever the policy says.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from phlegyas import policy as _policy
from phlegyas import tier2_5_trust, tier2_safe

logger = logging.getLogger(__name__)

SECTION_KEY = "standing_rules"
SECTION_VERSION = 1
COVERS = "phlegyas/askgate/covers"
RULES_FOR_ROLE = "phlegyas/askgate/rules_for_role"
ENTRYPOINTS = frozenset({COVERS, RULES_FOR_ROLE})
_REQUIRED_KEYS = frozenset({"version", "wasm_sha256", "wasm_b64", "entrypoints", "approved_at"})
_OPTIONAL_KEYS = frozenset({"note", "approved_by"})
MAX_WASM_BYTES = 512 * 1024
MAX_RULES_TEXT = 8_000  # SessionStart additionalContext is capped at 10,000 characters
MAX_RULE_ID = 128

PROMOTABLE = frozenset(
    {"continue_approved_plan", "merge_own_pr_green", "hand_off_to_session", "cleanup_local"}
)
NEVER_PROMOTED = frozenset(
    {"deploy_or_restart", "delete_data", "leaves_machine", "credentials_or_config", "other"}
)
QUESTION_CLASSES = PROMOTABLE | NEVER_PROMOTED

INTERACTIVE = "interactive"
UNATTENDED = "unattended"
# Claims that can only narrow the session to unattended (on top of policy.is_noninteractive).
_NARROWING_ENV = ("CYGNUS_ROLE",)


# ----------------------------------------------------------------------
# Role
# ----------------------------------------------------------------------


@dataclass(frozen=True)
class Role:
    kind: str
    repo: str | None
    github_repo: str | None

    def as_input(self) -> dict[str, Any]:
        return {"kind": self.kind, "repo": self.repo, "github_repo": self.github_repo}


def resolve_role(payload: Mapping[str, Any], env: Mapping[str, str]) -> Role:
    """The role of the session that sent this hook payload."""
    unattended = _policy.is_noninteractive(env) or any(env.get(n) for n in _NARROWING_ENV)
    kind = UNATTENDED if unattended else INTERACTIVE
    cwd = payload.get("cwd")
    if not isinstance(cwd, str) or not os.path.isabs(cwd):
        return Role(kind, None, None)
    try:
        repo = tier2_safe._project_dir(os.path.realpath(cwd))
    except (OSError, ValueError):
        repo = None
    return Role(kind, repo, _github_repo(repo) if repo else None)


_MAX_GIT_FILE = 64 * 1024
_NAME = r"[A-Za-z0-9_.-]+"
_GITHUB_URL = re.compile(
    rf"^(?:https://github\.com/|ssh://git@github\.com/|git@github\.com:)({_NAME})/({_NAME}?)(?:\.git)?/?$"
)
_REMOTE = re.compile(r'^\s*\[\s*remote\s+"origin"\s*\]\s*$')
_SECTION = re.compile(r"^\s*\[")
_URL = re.compile(r"^\s*url\s*=\s*(\S+)\s*$")
_ANY_URL = re.compile(r"(?i)\burl\s*=")  # git's own reading is looser than _URL


def _read_small(path: str) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return os.read(fd, _MAX_GIT_FILE).decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _git_common_dir(repo: str) -> str | None:
    dot_git = os.path.join(repo, ".git")
    if os.path.isdir(dot_git) and not os.path.islink(dot_git):
        return dot_git
    text = _read_small(dot_git)
    if not text or not text.startswith("gitdir:"):
        return None
    gitdir = text[len("gitdir:") :].strip()
    if not os.path.isabs(gitdir):
        gitdir = os.path.join(repo, gitdir)
    common = _read_small(os.path.join(gitdir, "commondir"))
    if common is None:
        return gitdir
    common = common.strip()
    return os.path.normpath(common if os.path.isabs(common) else os.path.join(gitdir, common))


def _github_repo(repo: str) -> str | None:
    """``owner/name`` (lowercase) of the ``origin`` remote, if it is on github.com.

    Trust assumption: the agent can edit ``.git/config``. A rewritten ``origin`` changes where
    ``gh`` (which reads the same config) sends a merge too, so the repo a rule is checked against
    is still the repo that would be changed. Any ``insteadOf`` rewrite means no repo.
    """
    common = _git_common_dir(repo)
    config = _read_small(os.path.join(common, "config")) if common else None
    if not config:
        return None
    in_origin = False
    found: str | None = None
    urls = 0
    for line in config.splitlines():
        if _REMOTE.match(line):
            in_origin = True
            continue
        if _SECTION.match(line):
            # A header may have a url on the same line; one of origin's counts too.
            in_origin = bool(re.search(r'(?i)\[\s*remote\s+"origin"', line))
        if not in_origin:
            continue
        urls += len(_ANY_URL.findall(line))
        url = _URL.match(line)
        if url:
            found = url.group(1)
    # git and gh fetch from the first url and push to every one, so several mean no one repo.
    if found is None or urls != 1 or re.search(r"(?mi)^\s*insteadof\s*=", config):
        return None  # url rewrites: the url above may not be where git goes
    m = _GITHUB_URL.match(found)
    if not m or not m.group(2):
        return None
    owner, name = m.group(1), m.group(2)
    if name.endswith(".git"):
        name = name[: -len(".git")]
    return f"{owner}/{name}".lower() if name else None


def implicit_target(role: Role, env: Mapping[str, str]) -> str | None:
    """Where ``gh`` sends a merge that names no repository, or None if we can't be sure.

    ``gh`` prefers ``GH_REPO``, then the default set with ``gh repo set-default``, then an
    ``upstream`` remote over ``origin``. (If ``origin`` is a fork it may offer the parent, but
    only by asking on a terminal, which an agent's shell doesn't have.) So it is the session's repo only when ``origin`` is the
    only remote and nothing else can add or choose one.
    """
    if role.repo is None or role.github_repo is None or env.get("GH_REPO"):
        return None
    common = _git_common_dir(role.repo)
    config = _read_small(os.path.join(common, "config")) if common else None
    if not config or len(config.encode("utf-8", "replace")) >= _MAX_GIT_FILE:
        return None  # may be cut
    if len(re.findall(r"(?i)\[\s*remote\b", config)) != 1:
        return None
    if re.search(r"(?i)\[\s*include|worktreeconfig", config):
        return None
    chosen = re.findall(r"(?i)gh-resolved\s*=\s*(\S*)", config)
    return role.github_repo if all(c == "base" for c in chosen) else None


# ----------------------------------------------------------------------
# Standing rules
# ----------------------------------------------------------------------


def _section_problem(section: Any) -> str | None:
    if not isinstance(section, dict):
        return "not an object"
    keys = set(section)
    if not _REQUIRED_KEYS <= keys:
        return f"missing {', '.join(sorted(_REQUIRED_KEYS - keys))}"
    if keys - _REQUIRED_KEYS - _OPTIONAL_KEYS:
        return f"unknown keys {', '.join(sorted(keys - _REQUIRED_KEYS - _OPTIONAL_KEYS))}"
    if type(section["version"]) is not int or section["version"] != SECTION_VERSION:
        return f"version must be {SECTION_VERSION}"
    if not isinstance(section["approved_at"], str):
        return "approved_at must be a string"
    for key in _OPTIONAL_KEYS & keys:
        if not isinstance(section[key], str):
            return f"{key} must be a string"
    eps = section["entrypoints"]
    if (
        not isinstance(eps, list)
        or not all(isinstance(e, str) for e in eps)
        or set(eps) != ENTRYPOINTS
        or len(eps) != len(ENTRYPOINTS)
    ):
        return f"entrypoints must be {sorted(ENTRYPOINTS)}"
    digest = section["wasm_sha256"]
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        return "wasm_sha256 must be sha256:<64 hex>"
    if not isinstance(section["wasm_b64"], str):
        return "wasm_b64 must be a string"
    return None


def decode_section(section: Any) -> bytes:
    """The pinned module bytes, or ValueError saying why the section is invalid."""
    problem = _section_problem(section)
    if problem:
        raise ValueError(problem)
    try:
        wasm = base64.b64decode(section["wasm_b64"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"wasm_b64 is not base64: {exc}") from exc
    if len(wasm) > MAX_WASM_BYTES:
        raise ValueError("module too large")
    if "sha256:" + hashlib.sha256(wasm).hexdigest() != section["wasm_sha256"]:
        raise ValueError("wasm_sha256 does not match the module")
    return wasm


class StandingRules:
    """The installed rules. Builds the Wasm instance on first use (about 25 ms)."""

    def __init__(self, wasm: bytes | None, *, present: bool, notes: tuple[str, ...] = ()):
        self._wasm = wasm
        self._policy: Any = None
        self.present = present
        self.notes = notes

    @property
    def valid(self) -> bool:
        return self._wasm is not None and self._ensure() is not None

    def _invalid(self, why: str) -> None:
        note = f"standing_rules_invalid: {why}"
        logger.warning("Standing rules ignored: %s", why)
        self._wasm = None
        self._policy = None
        if note not in self.notes:
            self.notes = (*self.notes, note)

    def _ensure(self) -> Any:
        if self._policy is None and self._wasm is not None:
            from phlegyas import opa_wasm

            try:
                pol = opa_wasm.Policy(self._wasm)
                if set(pol.entrypoints) != ENTRYPOINTS:
                    raise opa_wasm.PolicyError(f"module entrypoints {sorted(pol.entrypoints)}")
                self._policy = pol
            except opa_wasm.PolicyError as exc:
                self._invalid(str(exc))
        return self._policy

    def _evaluate(self, entrypoint: str, doc: dict[str, Any]) -> Any:
        pol = self._ensure()
        if pol is None:
            return None
        from phlegyas import opa_wasm

        try:
            return pol.evaluate(entrypoint, doc)
        except opa_wasm.PolicyError as exc:
            logger.warning("Standing rules evaluation failed: %s", exc)
            return None

    def covers(
        self, role: Role, question_class: str, action: Mapping[str, Any] | None = None
    ) -> str | None:
        """The id of a rule that covers this question or action, or None (ask a human)."""
        if question_class not in PROMOTABLE:
            return None
        doc: dict[str, Any] = {"role": role.as_input(), "question_class": question_class}
        if action is not None:
            doc["action"] = dict(action)
        ids = self._evaluate(COVERS, doc)
        if not isinstance(ids, list):
            return None
        ids = [i for i in ids if isinstance(i, str) and 0 < len(i) <= MAX_RULE_ID]
        return min(ids) if ids else None

    def rules_for_role(self, role: Role) -> list[str]:
        """The rule texts to show this role at session start (capped)."""
        texts = self._evaluate(RULES_FOR_ROLE, {"role": role.as_input()})
        if not isinstance(texts, list):
            return []
        out: list[str] = []
        total = 0
        for text in texts:
            if not isinstance(text, str) or not text.strip():
                continue
            if total + len(text) > MAX_RULES_TEXT:
                break
            out.append(text)
            total += len(text)
        return out


def load_standing_rules(store: tier2_5_trust.ScriptTrustStore | None = None) -> StandingRules:
    """The rules pinned in the installed (root-protected) trust store."""
    if store is None:
        store = tier2_5_trust.load_trust_store()
    notes = tuple(store.notes)
    section = store.section(SECTION_KEY)
    if section is None:
        return StandingRules(None, present=False, notes=notes)
    rules = StandingRules(None, present=True, notes=notes)
    try:
        rules._wasm = decode_section(section)
    except ValueError as exc:
        rules._invalid(str(exc))
    return rules
