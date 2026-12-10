"""
Tier 2: Safe Operation Auto-Approval

Automatically approves operations in known-safe categories.
No AI evaluation needed - these are always approved.
"""

import errno
import json
import logging
import os
import re
import shlex
import stat
import sys
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# The one substitution Tier 2 allows: "$(cat <<'EOF' ... EOF)", how commit and
# PR messages are passed. A quoted delimiter keeps the body literal, so the
# substitution only runs cat. The opener line must end right after the quoted
# delimiter, so a second heredoc or extra argument never matches.
_HEREDOC_OPENER = re.compile(r"\"\$\(cat\s+<<(-?)\s*(['\"])(\w+)\2\n")
_HEREDOC_CLOSER = re.compile(r"[ \t\n]*\)\"")


def _blank_quoted_heredoc_messages(command: str) -> str:
    """Replace each literal quoted-heredoc message with ``MESSAGE``.

    The body ends where bash ends it: at the first line exactly equal to the
    delimiter (``<<-`` strips leading tabs only). Lines are split on ``\\n``
    alone, as bash does. Only whitespace may follow before ``)"``. Anything else
    is left in place, so its ``$(`` makes the command unsafe.
    """
    out: list[str] = []
    pos = 0
    while match := _HEREDOC_OPENER.search(command, pos):
        strip_tabs, delimiter = match.group(1) == "-", match.group(3)
        line_start = match.end()
        body_end = None
        while (newline := command.find("\n", line_start)) != -1:
            line = command[line_start:newline]
            if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                body_end = newline + 1
                break
            line_start = newline + 1
        if body_end is None:
            break
        closer = _HEREDOC_CLOSER.match(command, body_end)
        if closer is None:
            out.append(command[pos:body_end])
            pos = body_end
            continue
        out.append(command[pos : match.start()])
        out.append("MESSAGE")
        pos = closer.end()
    out.append(command[pos:])
    return "".join(out)


# Default store location - matches the ~/.claude/ convention
DEFAULT_SAFE_PATTERNS_PATH = Path.home() / ".claude" / "safe-patterns.json"
# Only a store owned by this uid (and not group/world-writable, not a symlink)
# may loosen Tier 2. Read at call time; tests repoint it.
SAFE_PATTERNS_REQUIRED_UID = 0
MAX_SAFE_PATTERNS_BYTES = 1024 * 1024

# Valid regex flag names accepted in safe-patterns.json "flags" arrays
_VALID_RE_FLAGS = frozenset(
    {
        "IGNORECASE",
        "MULTILINE",
        "DOTALL",
        "VERBOSE",
        "ASCII",
        "UNICODE",
    }
)


class SafePatternStore:
    """
    Loads user-configurable safe patterns from ~/.claude/safe-patterns.json.

    An agent can write ~/.claude, so the file loosens Tier 2 (safe_bash,
    safe_tools, safe_write_dirs) only when it is a regular file owned by root
    and not writable by group or others. Otherwise only ``sensitive_files``,
    which can only tighten, is applied, and ``notes`` says why.

    JSON schema (version 1):
    {
        "version": 1,
        "patterns": {
            "safe_bash": [{"regex": "...", "category": "...", "description": "...", "flags": ["IGNORECASE"]}],
            "safe_tools": ["ToolName"],
            "safe_write_dirs": ["/path/"],
            "sensitive_files": ["pattern"]
        }
    }
    """

    def __init__(self, store_path: Path | None = None) -> None:
        self._path = Path(store_path) if store_path is not None else DEFAULT_SAFE_PATTERNS_PATH
        self.bash_patterns: list[tuple[re.Pattern, str]] = []
        self.tool_names: set[str] = set()
        self.write_dirs: list[str] = []
        self.sensitive_files: list[str] = []
        self.notes: tuple[str, ...] = ()
        self._load()

    def _read(self) -> tuple[bytes, bool] | None:
        """(contents, trusted) or None. Trusted means it may loosen Tier 2."""
        flags = os.O_RDONLY | os.O_NONBLOCK
        followed = False
        try:
            fd = os.open(self._path, flags | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        except OSError as exc:
            if exc.errno != errno.ELOOP:
                logger.warning(f"Could not read safe-patterns store at {self._path}: {exc}")
                return None
            # A symlink: readable for tightening only.
            try:
                fd = os.open(self._path, flags)
            except OSError:
                return None
            followed = True
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SAFE_PATTERNS_BYTES:
                logger.warning(f"Ignoring safe-patterns store at {self._path}: not a small file")
                return None
            trusted = (
                not followed
                and st.st_nlink == 1  # not a hard link to an old copy
                and st.st_uid == SAFE_PATTERNS_REQUIRED_UID
                and not st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            )
            return os.read(fd, MAX_SAFE_PATTERNS_BYTES + 1), trusted
        finally:
            os.close(fd)

    def _load(self) -> None:
        """Load and validate the safe-patterns.json file."""
        try:
            read = self._read()
        except OSError as exc:
            logger.warning(f"Could not read safe-patterns store at {self._path}: {exc}")
            return
        if read is None:
            return
        raw, trusted = read
        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            logger.warning(f"Could not read safe-patterns store at {self._path}: {exc}")
            return

        if not isinstance(data, dict) or data.get("version") != 1:
            logger.warning(f"Invalid safe-patterns schema at {self._path}: expected version 1")
            return

        patterns = data.get("patterns", {})
        if not isinstance(patterns, dict):
            return

        # Sensitive files only tighten, so they apply whoever owns the file.
        for f in patterns.get("sensitive_files", []):
            if isinstance(f, str):
                self.sensitive_files.append(f)

        if not trusted:
            self.notes = (
                f"safe-patterns {self._path} is not root-owned (or is a symlink, or writable "
                "by group or others); only its sensitive_files apply",
            )
            if any(patterns.get(k) for k in ("safe_bash", "safe_tools", "safe_write_dirs")):
                logger.warning(self.notes[0])
            return

        # Load bash patterns
        for entry in patterns.get("safe_bash", []):
            if not isinstance(entry, dict) or "regex" not in entry:
                continue
            try:
                flags = 0
                for flag_name in entry.get("flags", []):
                    if flag_name not in _VALID_RE_FLAGS:
                        logger.warning(
                            f"Skipping unrecognized regex flag in safe-patterns: {flag_name!r}"
                        )
                        continue
                    flags |= getattr(re, flag_name)
                compiled = re.compile(entry["regex"], flags)
                category = entry.get("category", "user-defined")
                self.bash_patterns.append((compiled, category))
            except (re.error, TypeError) as exc:
                logger.warning(
                    f"Skipping invalid regex in safe-patterns: {entry['regex']!r}: {exc}"
                )

        # Load tool names
        for tool in patterns.get("safe_tools", []):
            if isinstance(tool, str):
                self.tool_names.add(tool)

        # Load write dirs
        for d in patterns.get("safe_write_dirs", []):
            if isinstance(d, str):
                self.write_dirs.append(d)


# ---------------------------------------------------------------------------
# Credential locations. Anything that names one is never auto-approved by
# Tier 2, whether it is a read, a search, an edit or a shell command; it falls
# through to Tier 3 / ask instead. This is an allowlist exclusion, not a deny:
# Tier 1 is unchanged.
# ---------------------------------------------------------------------------

# Matched against a whole path-like token (lower-cased, "~" kept as-is).
_SECRET_PATH_PATTERNS = [
    re.compile(p)
    for p in (
        r"(^|/)\.ssh(/|$)",
        r"(^|/)\.aws(/|$)",
        r"(^|/)\.gnupg(/|$)",
        r"(^|/)\.password-store(/|$)",
        r"(^|/)\.config/(gh|fnox|sops)(/|$)",
        r"(^|/)\.kube/config$",
        r"(^|/)\.docker/config\.json$",
        r"(^|/)\.claude/\.credentials\.json$",
        r"(^|/)library/keychains(/|$)",
    )
]

# Matched against the last path component only.
_SECRET_NAME_PATTERNS = [
    re.compile(p)
    for p in (
        r"^\.env(\.(?!(example|sample|template|dist)$)[^/]+)?$",
        r"^\.(netrc|git-credentials|npmrc|pypirc|pgpass)$",
        r"^id_(rsa|dsa|ecdsa|ed25519)$",
        r"\.(pem|key|p12|pfx|jks|keystore)$",
        r"^(credentials|secrets?)$",
        r"(^|[._-])(o?auth|tokens?|credentials?|secrets?)([._-][^/]*)?"
        r"\.(json|ya?ml|toml|txt|ini|conf|cfg)$",
    )
]

# Splits a shell command (or a path value) into path-like tokens.
_TOKEN_SPLIT = re.compile(r"[\s'\"`=;|&<>()]+")

# Input keys that hold paths, per tool family. Grep's "pattern" is a content
# regex, so it is not a path; Glob's is.
_PATH_KEYS = (
    "file_path",
    "absolute_path",
    "notebook_path",
    "path",
    "paths",
    "dir_path",
    "pathInProject",
    "glob",
    "include",
)

# Tools whose inputs are URLs or queries, not local paths.
_NON_PATH_TOOL_PREFIXES = ("Web", "mcp__firecrawl__")


def _token_is_secret(token: str, extra_substrings: list[str]) -> bool:
    t = token.strip().lower()
    if not t:
        return False
    if any(p.search(t) for p in _SECRET_PATH_PATTERNS):
        return True
    name = t.rstrip("/").rsplit("/", 1)[-1]
    if any(p.search(name) for p in _SECRET_NAME_PATTERNS):
        return True
    return any(s and s.lower() in t for s in extra_substrings)


def text_names_secret(text: str, extra_substrings: list[str] | None = None) -> bool:
    """True if any path-like token in ``text`` names a credential location."""
    extra = extra_substrings or []
    return any(_token_is_secret(tok, extra) for tok in _TOKEN_SPLIT.split(text or ""))


# Environment variables whose names look like they hold a secret. Matched on
# whole `_`-separated segments, so TOKENIZER_DIR and KEYBOARD_LAYOUT are not.
_SECRET_VAR_SEGMENTS = frozenset(
    {
        "TOKEN",
        "TOKENS",
        "SECRET",
        "SECRETS",
        "PASSWORD",
        "PASSWORDS",
        "PASSWD",
        "PASSPHRASE",
        "CREDENTIAL",
        "CREDENTIALS",
        "APIKEY",
        "AUTH",
    }
)
_SECRET_VAR_PAIRS = frozenset({("API", "KEY"), ("ACCESS", "KEY"), ("PRIVATE", "KEY")})
_VAR_REF = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)")
_PRINTENV_ARGS = re.compile(r"\bprintenv\b([^;&|\n]*)")


def _secret_var_name(name: str) -> bool:
    parts = [p for p in name.upper().split("_") if p]
    if any(p in _SECRET_VAR_SEGMENTS for p in parts):
        return True
    return any(pair in _SECRET_VAR_PAIRS for pair in zip(parts, parts[1:], strict=False))


# A shell command (one segment between ; & | or newline) that prints every
# variable: bare env / printenv (any path, e.g. /usr/bin/env) or export -p.
_ENV_DUMP = re.compile(r"(?:^|[;&|\n])\s*(?:(?:\S*/)?(?:env|printenv)|export\s+-p)\s*(?=$|[;&|\n])")


def command_exposes_secret_env(command: str) -> bool:
    """True if a shell command dumps the environment or expands/prints a secret-looking variable."""
    if _ENV_DUMP.search(command or ""):
        return True
    names = _VAR_REF.findall(command or "")
    for args in _PRINTENV_ARGS.findall(command or ""):
        names.extend(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", args))
    return any(_secret_var_name(n) for n in names)


def input_names_secret(
    tool_name: str, input_data: dict[str, Any], extra_substrings: list[str] | None = None
) -> bool:
    """True if a tool call's path-bearing inputs name a credential location."""
    if tool_name.startswith(_NON_PATH_TOOL_PREFIXES):
        return False
    if tool_name == "Bash":
        command = str(input_data.get("command", ""))
        return text_names_secret(command, extra_substrings) or command_exposes_secret_env(command)
    keys = list(_PATH_KEYS)
    if tool_name != "Grep":
        keys.append("pattern")
    values: list[str] = []
    for key in keys:
        v = input_data.get(key)
        if isinstance(v, str):
            values.append(v)
        elif isinstance(v, list):
            values.extend(x for x in v if isinstance(x, str))
    return any(text_names_secret(v, extra_substrings) for v in values)


# Folders whose contents run at login or boot.
_LAUNCHD_PARTS = frozenset({"launchagents", "launchdaemons"})


# A session started at or below one of these has no project: their contents
# configure or run the system, so "inside the project" would mean "anywhere".
_SYSTEM_ROOTS = (
    "/Applications",
    "/Library",
    "/System",
    "/bin",
    "/etc",
    "/opt/homebrew",
    "/private/etc",
    "/private/var/at",
    "/private/var/db",
    "/private/var/root",
    "/private/var/run",
    "/private/var/tmp",
    "/sbin",
    "/usr",
)


# Directories directly in home that are never a project: login items, apps
# and executables live there.
_HOME_NEVER_PROJECT = frozenset({"library", "applications", "bin"})

# Never a project, nor any directory above them (their contents are below).
_NEVER_PROJECT_PARENTS = ("/private/var",)


def _fold(path: str) -> str:
    """macOS file systems are case-insensitive: compare paths case-folded."""
    return path.casefold() if sys.platform == "darwin" else path


def _working_dir(project_root: str | None) -> str | None:
    try:
        return os.path.realpath(project_root if project_root is not None else os.getcwd())
    except (OSError, ValueError):
        return None


_HEAD_RE = re.compile(r"(ref: refs/\S+|[0-9a-f]{40}|[0-9a-f]{64})\s*")


def _is_repo(path: str) -> bool:
    """True if `path` holds a real git repository: a ``.git`` directory with a
    valid ``HEAD``, or a ``.git`` file pointing elsewhere (``gitdir: …``), as a
    worktree or submodule has. Tier 2's own ``touch``/``mkdir`` can make an
    empty ``.git``, but not these, and Tier 2 never approves writes below it."""
    git = os.path.join(path, ".git")
    try:
        if os.path.isdir(git) and not os.path.islink(git):
            with open(os.path.join(git, "HEAD"), "rb") as f:
                head = f.read(200).decode("ascii", "replace")
            return bool(_HEAD_RE.fullmatch(head))
        if os.path.isfile(git) and not os.path.islink(git):
            with open(git, "rb") as f:
                return f.read(8) == b"gitdir: "
    except OSError:
        return False
    return False


def _repo_root(cwd: str) -> str | None:
    """The nearest directory at or above `cwd` that holds a real repository."""
    path = cwd
    while True:
        if os.path.lexists(os.path.join(path, ".git")):
            return path if _is_repo(path) else None
        parent = os.path.dirname(path)
        if parent == path:
            return None
        path = parent


def _plain_project_parts(parts: list[str]) -> bool:
    """No dot-directory or launchd folder in a project's path, except Claude
    Code's agent worktrees: ``<repo>/.claude/worktrees/<name>``."""
    i = 0
    while i < len(parts):
        part = parts[i]
        if part.lower() in _LAUNCHD_PARTS:
            return False
        if part.startswith("."):
            worktree = (
                i > 0
                and part.casefold() == ".claude"
                and i + 2 < len(parts)
                and parts[i + 1].casefold() == "worktrees"
                and not parts[i + 2].startswith(".")
                and parts[i + 2].lower() not in _LAUNCHD_PARTS
            )
            if not worktree:
                return False
            i += 3
            continue
        i += 1
    return True


def _project_dir(cwd: str | None) -> str | None:
    """The project for a session working in `cwd`, or None.

    The guard's working directory follows the agent's ``cd``, so it can be
    almost anywhere. The project is the enclosing git repository, and not one
    that is:

    - home, ``/`` or an ancestor of home;
    - in a dot-directory, at any depth (``.git/hooks``, ``~/.claude``), other
      than an agent worktree (``<repo>/.claude/worktrees/<name>``), or in a
      LaunchAgents/LaunchDaemons folder;
    - ``~/Library``, ``~/Applications`` or ``~/bin``, or below them;
    - a system location (``/opt/homebrew``, ``/usr``, ``/Library``…), below
      one, or above one (``/opt``, ``/private``, ``/var``).

    Paths are compared case-folded on macOS.
    """
    if cwd is None:
        return None
    root = _repo_root(cwd)
    if root is None:
        return None
    froot = _fold(root)
    fhome = _fold(os.path.realpath(os.path.expanduser("~")))
    if froot == os.sep or froot == fhome or fhome.startswith(froot.rstrip(os.sep) + os.sep):
        return None
    below_home = _parts_below(froot, fhome)
    parts = below_home if below_home is not None else froot.strip(os.sep).split(os.sep)
    if not _plain_project_parts(parts):
        return None
    # An agent worktree counts only below a real repository.
    marker = os.sep + ".claude" + os.sep + "worktrees" + os.sep
    at = froot.find(marker.casefold() if sys.platform == "darwin" else marker)
    if at != -1 and not _is_repo(root[:at]):
        return None
    if below_home and below_home[0].lower() in _HOME_NEVER_PROJECT:
        return None
    for system_root in _SYSTEM_ROOTS:
        fsys = _fold(os.path.realpath(system_root))
        if _parts_below(froot, fsys) is not None or _parts_below(fsys, froot) is not None:
            return None
    for parent in _NEVER_PROJECT_PARENTS:
        if _parts_below(_fold(os.path.realpath(parent)), froot) is not None:
            return None
    return root


def _parts_below(path: str, base: str) -> list[str] | None:
    """The components of `path` below `base`, or None if it is not below it."""
    try:
        if os.path.commonpath([path, base]) != base:
            return None
    except ValueError:
        return None
    rel = os.path.relpath(path, base)
    return [] if rel == os.curdir else rel.split(os.sep)


def _plain_parts(parts: list[str]) -> bool:
    """No dot-file or dot-directory, no launchd folder, and not the base itself."""
    return bool(parts) and not any(p.startswith(".") or p.lower() in _LAUNCHD_PARTS for p in parts)


class SafeOperationDetector:
    """Detects safe operations that can be auto-approved."""

    def __init__(
        self, user_store: SafePatternStore | None = None, project_root: str | None = None
    ) -> None:
        self._user_store = user_store
        self._cwd = _working_dir(project_root)
        self._project = _project_dir(self._cwd)
        # Merge user patterns on top of builtins (augment, never replace)
        self._merged_read_only_tools = set(self.READ_ONLY_TOOLS)
        self._merged_safe_write_dirs = list(self._BUILTIN_SAFE_WRITE_DIRS)
        self._merged_sensitive_files = list(self._BUILTIN_SENSITIVE_FILES)
        self._user_bash_patterns: list[tuple[re.Pattern, str]] = []

        if user_store:
            self._merged_read_only_tools |= user_store.tool_names
            self._merged_safe_write_dirs.extend(user_store.write_dirs)
            self._merged_sensitive_files.extend(user_store.sensitive_files)
            self._user_bash_patterns = list(user_store.bash_patterns)

    # Git operations that are read-only or safe
    SAFE_GIT_PATTERNS = [
        re.compile(r"^git\s+status", re.IGNORECASE),
        re.compile(r"^git\s+log(?!.*--output\b)", re.IGNORECASE),
        re.compile(r"^git\s+diff(?!.*--output\b)", re.IGNORECASE),
        re.compile(r"^git\s+branch(\s+-[av])?$", re.IGNORECASE),
        re.compile(r"^git\s+show(?!.*--output\b)", re.IGNORECASE),
        re.compile(r"^git\s+checkout\s+-b\s+feature/", re.IGNORECASE),
        re.compile(r"^git\s+checkout\s+-b\s+fix/", re.IGNORECASE),
        re.compile(r"^git\s+checkout\s+-b\s+feat/", re.IGNORECASE),
        re.compile(r"^git\s+add", re.IGNORECASE),
        re.compile(r"^git\s+commit", re.IGNORECASE),
        re.compile(r"^git\s+stash", re.IGNORECASE),
        re.compile(r"^git\s+fetch", re.IGNORECASE),
        re.compile(r"^git\s+pull\s+origin\s+(?!main|master)", re.IGNORECASE),
    ]

    # Test commands (always safe)
    SAFE_TEST_PATTERNS = [
        re.compile(r"^npm\s+test", re.IGNORECASE),
        re.compile(r"^npm\s+run\s+test", re.IGNORECASE),
        re.compile(r"^yarn\s+test", re.IGNORECASE),
        re.compile(r"^pnpm\s+test", re.IGNORECASE),
        re.compile(r"^dotnet\s+test", re.IGNORECASE),
        re.compile(r"^pytest", re.IGNORECASE),
        re.compile(r"^python\s+-m\s+pytest", re.IGNORECASE),
        re.compile(r"^cargo\s+test", re.IGNORECASE),
        re.compile(r"^go\s+test", re.IGNORECASE),
        re.compile(r"^mvn\s+test", re.IGNORECASE),
        re.compile(r"^gradle\s+test", re.IGNORECASE),
    ]

    # Linting and formatting (always safe)
    SAFE_LINT_PATTERNS = [
        re.compile(r"^npm\s+run\s+lint", re.IGNORECASE),
        re.compile(r"^eslint", re.IGNORECASE),
        re.compile(r"^dotnet\s+format", re.IGNORECASE),
        re.compile(r"^black\s+", re.IGNORECASE),
        re.compile(r"^ruff\s+", re.IGNORECASE),
        re.compile(r"^prettier\s+", re.IGNORECASE),
        re.compile(r"^rustfmt\s+", re.IGNORECASE),
    ]

    # Build commands (safe, no side effects)
    SAFE_BUILD_PATTERNS = [
        re.compile(r"^npm\s+(run\s+)?build", re.IGNORECASE),
        re.compile(r"^yarn\s+build", re.IGNORECASE),
        re.compile(r"^pnpm\s+build", re.IGNORECASE),
        re.compile(r"^dotnet\s+build", re.IGNORECASE),
        re.compile(r"^cargo\s+build", re.IGNORECASE),
        re.compile(r"^go\s+build", re.IGNORECASE),
        re.compile(r"^mvn\s+compile", re.IGNORECASE),
        re.compile(r"^gradle\s+build", re.IGNORECASE),
    ]

    # Info/list commands (read-only)
    SAFE_INFO_PATTERNS = [
        re.compile(r"^ls(\s+|$)", re.IGNORECASE),
        re.compile(r"^pwd$", re.IGNORECASE),
        re.compile(r"^echo\s+", re.IGNORECASE),
        re.compile(r"^cat\s+", re.IGNORECASE),
        re.compile(r"^head\s+", re.IGNORECASE),
        re.compile(r"^tail\s+", re.IGNORECASE),
        re.compile(r"^grep\s+", re.IGNORECASE),
        # find removed from auto-approve — dangerous variants (find -exec) fall through to Tier 3
        re.compile(r"^tree\s+", re.IGNORECASE),
        re.compile(r"^ps\s+", re.IGNORECASE),
        # Bare `env` / `printenv` dump every variable, secrets included: Tier 3.
        # Named variables are fine unless the name looks secret (see
        # _SECRET_VAR_NAME, checked before any allow rule).
        re.compile(r"^printenv(\s+[A-Za-z_][A-Za-z0-9_]*)+\s*$", re.IGNORECASE),
        re.compile(r"^which\s+", re.IGNORECASE),
        re.compile(r"^whereis\s+", re.IGNORECASE),
        re.compile(r"^file\s+", re.IGNORECASE),
        re.compile(r"^stat\s+", re.IGNORECASE),
        re.compile(r"^wc\s+", re.IGNORECASE),
        re.compile(r"^diff\s+", re.IGNORECASE),
        re.compile(r"^icalBuddy\s+", re.IGNORECASE),
        re.compile(r"^remindctl\s+", re.IGNORECASE),
        re.compile(r"^uname(\s+|$)", re.IGNORECASE),
        re.compile(r"^hostname$", re.IGNORECASE),
        re.compile(r"^whoami$", re.IGNORECASE),
        re.compile(r"^id(\s+|$)", re.IGNORECASE),
        re.compile(r"^date(\s+|$)", re.IGNORECASE),
        re.compile(r"^uptime$", re.IGNORECASE),
        re.compile(r"^df(\s+|$)", re.IGNORECASE),
        re.compile(r"^du\s+", re.IGNORECASE),
        re.compile(r"^free(\s+|$)", re.IGNORECASE),
        re.compile(r"^top\s+-[bl]", re.IGNORECASE),
        re.compile(r"^pip\s+list", re.IGNORECASE),
        re.compile(r"^pip\s+show\s+", re.IGNORECASE),
        re.compile(r"^pip\s+freeze", re.IGNORECASE),
        re.compile(r"^npm\s+list", re.IGNORECASE),
        re.compile(r"^npm\s+ls", re.IGNORECASE),
        re.compile(r"^npm\s+outdated", re.IGNORECASE),
        re.compile(r"^dotnet\s+--list-(sdks|runtimes)", re.IGNORECASE),
        re.compile(r"^dotnet\s+--version", re.IGNORECASE),
        re.compile(r"^dotnet\s+--info", re.IGNORECASE),
        re.compile(r"^python3?\s+--version", re.IGNORECASE),
        re.compile(r"^node\s+--version", re.IGNORECASE),
        re.compile(r"^ruby\s+--version", re.IGNORECASE),
        re.compile(r"^java\s+--version", re.IGNORECASE),
        re.compile(r"^sw_vers", re.IGNORECASE),
        re.compile(r"^xcodebuild\s+-version", re.IGNORECASE),
        re.compile(r"^brew\s+(list|info|search|outdated)", re.IGNORECASE),
        re.compile(r"^gh\s+(pr|issue|run|repo)\s+(list|view|status|checks)", re.IGNORECASE),
        re.compile(
            r"^gh\s+api\s+(?!.*(-X\s+(POST|PUT|PATCH|DELETE)|--method\s+(POST|PUT|PATCH|DELETE)))",
            re.IGNORECASE,
        ),
        re.compile(r"^jq\s+", re.IGNORECASE),
        re.compile(r"^sort(\s+|$)", re.IGNORECASE),
        re.compile(r"^uniq(\s+|$)", re.IGNORECASE),
        re.compile(r"^cut\s+", re.IGNORECASE),
        # awk is not here: awk 'BEGIN{system(...)}' runs any command.
        # sed only for print ranges: its w and e commands write files and run code.
        re.compile(r"""^sed\s+-n\s+(['"]?)\d+(,(\d+|\$))?p\1(\s+[^\s'"-][^\s'"]*)+$"""),
        re.compile(r"^basename\s+", re.IGNORECASE),
        re.compile(r"^dirname\s+", re.IGNORECASE),
        re.compile(r"^realpath\s+", re.IGNORECASE),
        re.compile(r"^readlink\s+", re.IGNORECASE),
        re.compile(r"^md5(sum)?\s+", re.IGNORECASE),
        re.compile(r"^sha256sum\s+", re.IGNORECASE),
        re.compile(r"^shasum\s+", re.IGNORECASE),
        # Shell builtins and misc
        re.compile(r"^(true|false|:)\s*$", re.IGNORECASE),
        re.compile(r"^sleep\s+", re.IGNORECASE),
        re.compile(r"^test\s+", re.IGNORECASE),
        re.compile(r"^\[\s+", re.IGNORECASE),  # [ -d /tmp ] but not [[ expressions
        re.compile(r"^type\s+", re.IGNORECASE),
        re.compile(r"^command\s+-v\s+", re.IGNORECASE),
        # `export -p` prints every exported variable: Tier 3.
        re.compile(r"^export\s+(?!-p\b)", re.IGNORECASE),
        # macOS utilities
        re.compile(r"^say\s+", re.IGNORECASE),
        # Only a URL: `open` also runs .app, .command and .terminal files.
        re.compile(r"^open\s+https?://\S+$", re.IGNORECASE),
        re.compile(r"^pbcopy", re.IGNORECASE),
        re.compile(r"^pbpaste", re.IGNORECASE),
        # VibeTunnel
        re.compile(r"^vt\s+", re.IGNORECASE),
        # Process management (read-only)
        re.compile(r"^lsof\s+", re.IGNORECASE),
        re.compile(r"^pgrep\s+", re.IGNORECASE),
        # OpenClaw CLI — broad allow is intentional. Used by AI agents to
        # manage openclaw upgrades (update/doctor/status/etc), which has
        # been flaky due to breaking changes. Tier 1 still blocks any
        # destructive shell wrappers around openclaw invocations.
        re.compile(r"^openclaw(\s+|$)", re.IGNORECASE),
    ]

    # Filesystem operations (non-destructive, no data exfiltration risk)
    # NOTE: cp, mv, chmod, ln deliberately excluded — all can expose sensitive
    # files (cp/mv exfiltrate, chmod makes world-readable, ln creates symlinks
    # to credentials). These fall through to Tier 3 for AI evaluation.
    SAFE_FILESYSTEM_PATTERNS = [
        # Never a `.git`: an empty one would mark a fake project root.
        re.compile(r"^mkdir\s+(?!.*(?:^|[\s/'\"])\.git(?:$|[\s/'\"]))", re.IGNORECASE),
        re.compile(r"^touch\s+(?!.*(?:^|[\s/'\"])\.git(?:$|[\s/'\"]))", re.IGNORECASE),
    ]

    # Safe kubectl reads (Tier 1 already blocks kubectl delete/apply/scale)
    # NOTE: use-context/set-context deliberately excluded — they mutate state
    # (switch active context), potentially widening blast radius. Fall to Tier 3.
    SAFE_KUBECTL_PATTERNS = [
        re.compile(r"^kubectl\s+(get|describe|logs|top|explain)\b", re.IGNORECASE),
        re.compile(
            r"^kubectl\s+(version|cluster-info|api-resources|api-versions)\b", re.IGNORECASE
        ),
        re.compile(r"^kubectl\s+config\s+(current-context|get-contexts|view)\b", re.IGNORECASE),
    ]

    # Package installation (generally safe in dev environments)
    SAFE_INSTALL_PATTERNS = [
        re.compile(r"^npm\s+install", re.IGNORECASE),
        re.compile(r"^yarn\s+(add|install)", re.IGNORECASE),
        re.compile(r"^pnpm\s+install", re.IGNORECASE),
        re.compile(r"^pip\s+install", re.IGNORECASE),
        re.compile(r"^dotnet\s+restore", re.IGNORECASE),
        re.compile(r"^cargo\s+build", re.IGNORECASE),  # Rust build includes deps
    ]

    # Web research: curl only as a plain read printed to stdout. Every option
    # must be on this list and every other word an http(s) URL; anything else
    # (data, uploads, output or trace files, configs, @file reads, variables)
    # goes to Tier 3. A denylist missed too much. wget is never Tier 2: it
    # saves to the working directory by default.
    _CURL_SHORT_FLAGS = frozenset("sSLIifv")
    _CURL_LONG_FLAGS = frozenset(
        {
            "--silent",
            "--show-error",
            "--location",
            "--head",
            "--include",
            "--fail",
            "--fail-with-body",
            "--verbose",
            "--compressed",
        }
    )
    _NUMBER = re.compile(r"^\d+(\.\d+)?$")
    _CURL_ARG_OPTIONS: dict[str, re.Pattern[str]] = {
        "-H": re.compile(r"^[^@]"),
        "--header": re.compile(r"^[^@]"),
        "-A": re.compile(r"^[^@]"),
        "--user-agent": re.compile(r"^[^@]"),
        # %output{file} in a write-out format writes a file.
        "-w": re.compile(r"^(?!@)(?!.*output\{)", re.IGNORECASE),
        "--write-out": re.compile(r"^(?!@)(?!.*output\{)", re.IGNORECASE),
        "-m": _NUMBER,
        "--max-time": _NUMBER,
        "--connect-timeout": _NUMBER,
        "--retry": _NUMBER,
    }
    _CURL_URL = re.compile(r"^https?://\S+$", re.IGNORECASE)

    # Text that chains, substitutes or redirects; none of it is auto-approved.
    # Pipes are handled separately (every stage must be safe on its own).
    _ALLOWED_REDIRECTS = re.compile(r"\s*(?:2>&1|[12]?>\s*/dev/null)(?=\s|$|\|)")
    _UNSAFE_SHELL = re.compile(r"[;&<>`\n\r]|\$\(|\|\|")

    # Built-in safe write directories
    # (Edit and Write are also safe anywhere inside the project.)
    _BUILTIN_SAFE_WRITE_DIRS = ["/tmp/"]

    # Built-in sensitive file patterns
    _BUILTIN_SENSITIVE_FILES = [".env", "secrets", "credentials", "package-lock.json", "yarn.lock"]

    # Read-only tool names (always safe)
    READ_ONLY_TOOLS = {
        "Read",
        "Glob",
        "Grep",
        "WebFetch",
        "WebSearch",
        # Claude Code harness: loads deferred tool schemas, runs nothing. Unattended
        # (blocking-mode) sessions need it before they can call any deferred tool.
        "ToolSearch",
        "mcp__firecrawl__firecrawl_search",
        "mcp__firecrawl__firecrawl_map",
        "mcp__jetbrains__get_file_text_by_path",
        "mcp__jetbrains__find_files_by_name_keyword",
        "mcp__jetbrains__search_in_files_by_text",
        "mcp__jetbrains__find_files_by_glob",
        "mcp__jetbrains__list_directory_tree",
        "mcp__jetbrains__get_all_open_file_paths",
    }

    def is_safe(self, tool_name: str, input_data: dict[str, Any]) -> tuple[bool, str | None]:
        """
        Check if an operation is in a known-safe category.

        Args:
            tool_name: The tool being used (e.g., "Bash", "Read", "WebFetch")
            input_data: The parameters for the tool

        Returns:
            Tuple of (is_safe, category)
            - is_safe: True if operation can be auto-approved
            - category: Description of safe category (or None if not safe)
        """

        # Never auto-approve anything that names a credential location. User
        # sensitive_files also apply here; the builtin write-only list (which
        # includes lockfiles) does not.
        user_sensitive = self._user_store.sensitive_files if self._user_store else []
        if input_names_secret(tool_name, input_data or {}, user_sensitive):
            return False, None
        if self._resolved_path_names_secret(tool_name, input_data or {}, user_sensitive):
            return False, None

        # Check read-only tools (builtin + user-defined)
        if tool_name in self._merged_read_only_tools:
            return True, f"read-only tool: {tool_name}"

        # Check Firecrawl scraping (safe for research)
        if tool_name == "mcp__firecrawl__firecrawl_scrape":
            return True, "web research: Firecrawl scrape"

        if tool_name == "mcp__firecrawl__firecrawl_extract":
            return True, "web research: Firecrawl extract"

        # Check Bash commands
        if tool_name == "Bash":
            command = input_data.get("command", "")
            return self._check_bash_command(command)

        # Check Write operations to specific directories
        if tool_name == "Write":
            file_path = input_data.get("file_path", "")
            return self._check_write_operation(file_path)

        # Check Edit operations
        if tool_name == "Edit":
            file_path = input_data.get("file_path", "")
            return self._check_edit_operation(file_path)

        return False, None

    # Prefixes that are safe setup boilerplate and can be stripped for matching.
    # The cd target is a plain path only: no $, backtick, quote or other shell
    # text, which would run before the rest of the command is checked.
    _SAFE_PREFIXES = re.compile(
        r"^(?:source\s+(?:\.\.?/)?\.?venv/bin/activate\s*&&\s*|cd\s+[\w./~+-]+\s*&&\s*)+",
        re.IGNORECASE,
    )

    def _check_bash_command(self, command: str) -> tuple[bool, str | None]:
        """Check if bash command is in a safe category."""

        # Strip safe prefixes (venv activation, cd) before pattern matching
        command = self._SAFE_PREFIXES.sub("", command).strip()

        # A safe prefix says nothing about what follows it: `ls ; anything`.
        # Refuse chaining, substitution and redirects (other than to /dev/null),
        # and require every stage of a pipeline to be safe by itself.
        bare = _blank_quoted_heredoc_messages(command)
        bare = self._ALLOWED_REDIRECTS.sub(" ", bare)
        if self._UNSAFE_SHELL.search(bare):
            return False, None
        stages = [stage.strip() for stage in bare.split("|")]
        if not all(stages):
            return False, None
        results = [self._check_simple_command(stage) for stage in stages]
        if not all(ok for ok, _ in results):
            return False, None
        return results[0]

    def _check_simple_command(self, command: str) -> tuple[bool, str | None]:
        """Check one command with no chaining, substitution or redirect."""
        # Check git operations
        for pattern in self.SAFE_GIT_PATTERNS:
            if pattern.search(command):
                return True, "safe git operation"

        # Check test commands
        for pattern in self.SAFE_TEST_PATTERNS:
            if pattern.search(command):
                return True, "test command"

        # Check linting/formatting
        for pattern in self.SAFE_LINT_PATTERNS:
            if pattern.search(command):
                return True, "linting/formatting"

        # Check build commands
        for pattern in self.SAFE_BUILD_PATTERNS:
            if pattern.search(command):
                return True, "build command"

        # Check info/list commands
        for pattern in self.SAFE_INFO_PATTERNS:
            if pattern.search(command):
                return True, "read-only info command"

        # Check filesystem operations (mkdir, touch, chmod, ln — NOT cp/mv)
        for pattern in self.SAFE_FILESYSTEM_PATTERNS:
            if pattern.search(command):
                return True, "safe filesystem operation"

        # Check safe kubectl reads (Tier 1 already blocks destructive kubectl)
        for pattern in self.SAFE_KUBECTL_PATTERNS:
            if pattern.search(command):
                return True, "kubectl read-only command"

        # Check package installation
        for pattern in self.SAFE_INSTALL_PATTERNS:
            if pattern.search(command):
                return True, "package installation"

        # Check web research
        if self._is_plain_curl_read(command):
            return True, "web research"

        # Check user-defined bash patterns
        for compiled, category in self._user_bash_patterns:
            if compiled.search(command):
                return True, category

        return False, None

    def _is_plain_curl_read(self, command: str) -> bool:
        """True for curl with only allow-listed options and http(s) URLs."""
        try:
            words = shlex.split(command)
        except ValueError:
            return False
        if len(words) < 2 or words[0] != "curl" or "$" in command:
            return False
        urls = 0
        i = 1
        while i < len(words):
            word = words[i]
            name, eq, value = word.partition("=") if word.startswith("--") else (word, "", "")
            if name in self._CURL_ARG_OPTIONS:
                if not eq:
                    i += 1
                    if i == len(words):
                        return False
                    value = words[i]
                if not self._CURL_ARG_OPTIONS[name].search(value):
                    return False
            elif word in self._CURL_LONG_FLAGS:
                pass
            elif word.startswith("-") and not word.startswith("--"):
                if len(word) < 2 or not set(word[1:]) <= self._CURL_SHORT_FLAGS:
                    return False
            elif self._CURL_URL.match(word):
                urls += 1
            else:
                return False
            i += 1
        return urls > 0

    def _resolved_path_names_secret(
        self, tool_name: str, input_data: dict[str, Any], extra: list[str]
    ) -> bool:
        """The same check on each path input after following symlinks, so
        ``alias.txt -> id_rsa`` is caught. Relative paths resolve against the
        working directory."""
        if tool_name == "Bash" or tool_name.startswith(_NON_PATH_TOOL_PREFIXES):
            return False
        for key in _PATH_KEYS:
            value = input_data.get(key)
            if not isinstance(value, str) or not value or "\x00" in value:
                continue
            if value.startswith("~"):
                value = os.path.expanduser(value)
            if not os.path.isabs(value):
                if self._cwd is None:
                    continue
                value = os.path.join(self._cwd, value)
            try:
                resolved = os.path.realpath(value)
            except (OSError, ValueError):
                return True
            if resolved != value and text_names_secret(resolved, extra):
                return True
        return False

    def _check_write_operation(self, file_path: str) -> tuple[bool, str | None]:
        return self._check_file_operation(file_path, "project-relative write")

    def _check_edit_operation(self, file_path: str) -> tuple[bool, str | None]:
        return self._check_file_operation(file_path, "project file edit")

    def _check_file_operation(self, file_path: object, category: str) -> tuple[bool, str | None]:
        """Safe only inside the project or a safe write directory, below no
        dot-directory or launchd folder. Symlinks and ``..`` are resolved first."""
        if not isinstance(file_path, str) or not file_path or "\x00" in file_path:
            return False, None
        if file_path.startswith("~"):
            return False, None  # the tool doesn't expand it; don't guess
        if self._sensitive(file_path):
            return False, None

        if os.path.isabs(file_path):
            target = file_path
        elif self._project is not None and self._cwd is not None:
            target = os.path.join(self._cwd, file_path)
        else:
            return False, None
        resolved = os.path.realpath(target)
        if self._sensitive(resolved) or text_names_secret(resolved, self._merged_sensitive_files):
            return False, None

        if self._project is not None:
            parts = _parts_below(resolved, self._project)
            if parts is not None:
                return (True, category) if _plain_parts(parts) else (False, None)

        for safe_dir in self._merged_safe_write_dirs:
            if os.path.isabs(safe_dir):
                base = os.path.realpath(safe_dir)
            elif self._project is not None:
                base = os.path.realpath(os.path.join(self._project, safe_dir))
            else:
                continue
            parts = _parts_below(resolved, base)
            if parts and _plain_parts(parts):
                return True, f"write to safe directory: {safe_dir}"

        return False, None

    def _sensitive(self, path: str) -> bool:
        lowered = path.lower()
        return any(pattern in lowered for pattern in self._merged_sensitive_files)
