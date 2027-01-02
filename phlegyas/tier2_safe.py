"""
Tier 2: Safe Operation Auto-Approval

Automatically approves operations in known-safe categories.
No AI evaluation needed - these are always approved.
"""

import errno
import glob as pyglob
import itertools
import json
import logging
import os
import re
import shlex
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

from phlegyas import argv, tier2_bash

logger = logging.getLogger(__name__)

# The store sits beside policy.json and the trust store, root-owned. Read at
# call time; tests repoint them.
DEFAULT_SAFE_PATTERNS_PATH = Path("/Library/Application Support/Phlegyas/safe-patterns.json")
SAFE_PATTERNS_PATH = DEFAULT_SAFE_PATTERNS_PATH
# The pre-0.7 location. An agent can write ~/.claude, so this copy only ever
# tightens (sensitive_files), whoever owns it.
DEFAULT_LEGACY_SAFE_PATTERNS_PATH = Path.home() / ".claude" / "safe-patterns.json"
LEGACY_SAFE_PATTERNS_PATH = DEFAULT_LEGACY_SAFE_PATTERNS_PATH
# Only a store owned by this uid (and not group/world-writable, not a symlink,
# in a directory with the same properties) may loosen Tier 2.
SAFE_PATTERNS_REQUIRED_UID = 0
_LOOSENING_KEYS = ("safe_bash", "safe_tools", "safe_write_dirs")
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
    Loads user-configurable safe patterns.

    ``/Library/Application Support/Phlegyas/safe-patterns.json`` loosens Tier 2
    (safe_bash, safe_tools, safe_write_dirs) only when it is a regular file with
    one link, owned by root and not writable by group or others, in a directory
    with the same ownership and mode. Otherwise only ``sensitive_files``, which
    can only tighten, is applied, and ``notes`` says why.

    The legacy ``~/.claude/safe-patterns.json`` is read for ``sensitive_files``
    only, even when root-owned: an agent can write ``~/.claude``. When it still
    has loosening keys, ``notes`` says they no longer apply.

    An explicit ``store_path`` reads only that file unless ``legacy_path`` is
    also given.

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

    def __init__(self, store_path: Path | None = None, legacy_path: Path | None = None) -> None:
        if store_path is None:
            self._path = SAFE_PATTERNS_PATH
            legacy = LEGACY_SAFE_PATTERNS_PATH if legacy_path is None else Path(legacy_path)
        else:
            self._path = Path(store_path)
            legacy = None if legacy_path is None else Path(legacy_path)
        self._clear(self._path)
        for path, legacy_file in ((self._path, False), (legacy, True)):
            if path is None or (legacy_file and path == self._path):
                continue
            # One broken file must never cost the other file's rules.
            try:
                self._load(path, legacy=legacy_file)
            except Exception as exc:  # noqa: BLE001
                self._note(f"safe_patterns_invalid: {path}: {type(exc).__name__}")
                logger.warning(f"Ignoring safe-patterns store at {path}: {exc}")

    @staticmethod
    def _directory_problem(st: os.stat_result, directory: Path) -> str | None:
        if st.st_uid != SAFE_PATTERNS_REQUIRED_UID:
            return f"directory {directory} owner uid {st.st_uid} != {SAFE_PATTERNS_REQUIRED_UID}"
        if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return f"directory {directory} is group- or world-writable"
        return None

    @staticmethod
    def _read(path: Path) -> tuple[bytes, str | None] | None:
        """(contents, problem) or None if absent. A problem means tighten only.

        The directory is opened first (never through a symlink), checked, and the
        file is opened relative to it, so the directory checked is the one read.
        """
        flags = os.O_RDONLY | os.O_NONBLOCK
        dir_fd = None
        problem: str | None = None
        try:
            dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        except OSError as exc:
            problem = f"directory {path.parent}: {exc.strerror or exc}"
        try:
            if dir_fd is not None:
                problem = SafePatternStore._directory_problem(os.fstat(dir_fd), path.parent)
            opener = {"dir_fd": dir_fd} if dir_fd is not None else {}
            name = path.name if dir_fd is not None else path
            try:
                fd = os.open(name, flags | os.O_NOFOLLOW, **opener)
            except FileNotFoundError:
                return None
            except OSError as exc:
                if exc.errno != errno.ELOOP:
                    logger.warning(f"Could not read safe-patterns store at {path}: {exc}")
                    return None
                # A symlink: readable for tightening only.
                try:
                    fd = os.open(name, flags, **opener)
                except OSError:
                    return None
                problem = f"{path} is a symlink"
        finally:
            if dir_fd is not None:
                os.close(dir_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_SAFE_PATTERNS_BYTES:
                logger.warning(f"Ignoring safe-patterns store at {path}: not a small file")
                return None
            if problem is None:
                if st.st_nlink != 1:  # a hard link to an old copy
                    problem = f"{path} is a hard link"
                elif st.st_uid != SAFE_PATTERNS_REQUIRED_UID:
                    problem = f"{path} owner uid {st.st_uid} != {SAFE_PATTERNS_REQUIRED_UID}"
                elif st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                    problem = f"{path} is group- or world-writable"
            raw = os.read(fd, MAX_SAFE_PATTERNS_BYTES + 1)
            if len(raw) > MAX_SAFE_PATTERNS_BYTES:
                logger.warning(f"Ignoring safe-patterns store at {path}: grew past the limit")
                return None
            return raw, problem
        finally:
            os.close(fd)

    def _note(self, note: str) -> None:
        self.notes = (*self.notes, note)

    @staticmethod
    def _list(patterns: dict, key: str) -> list:
        """The key's value if it is a list; anything else counts as empty."""
        value = patterns.get(key, [])
        return value if isinstance(value, list) else []

    def _load(self, path: Path, *, legacy: bool) -> None:
        """Load and validate one safe-patterns.json file."""
        read = self._read(path)
        if read is None:
            return
        raw, problem = read
        self._apply(raw, problem, path, legacy=legacy)

    @classmethod
    def parse(cls, raw: bytes, path: Path) -> "SafePatternStore | None":
        """The rules Tier 2 would use if ``path`` held ``raw`` and was properly installed.
        None if it would ignore the file."""
        store = cls.__new__(cls)
        store._clear(path)
        if len(raw) > MAX_SAFE_PATTERNS_BYTES or not store._apply(raw, None, path, legacy=False):
            return None
        return store

    def _clear(self, path: Path) -> None:
        self._path = path
        self.bash_patterns: list[tuple[re.Pattern, str]] = []
        self.tool_names: set[str] = set()
        self.write_dirs: list[str] = []
        self.sensitive_files: list[str] = []
        self.notes: tuple[str, ...] = ()

    def _apply(self, raw: bytes, problem: str | None, path: Path, *, legacy: bool) -> bool:
        """Add the file's rules. False if the file as a whole is invalid."""
        try:
            data = json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            logger.warning(f"Could not read safe-patterns store at {path}: {exc}")
            return False

        if not isinstance(data, dict) or data.get("version") != 1:
            logger.warning(f"Invalid safe-patterns schema at {path}: expected version 1")
            return False

        patterns = data.get("patterns", {})
        if not isinstance(patterns, dict):
            return False

        # Sensitive files only tighten, so they apply whoever owns the file.
        # A blank entry would match every path, so it is skipped.
        for f in self._list(patterns, "sensitive_files"):
            if isinstance(f, str) and f.strip() and f not in self.sensitive_files:
                self.sensitive_files.append(f)

        loosens = any(self._list(patterns, k) for k in _LOOSENING_KEYS)
        if legacy:
            if loosens:
                self._note(
                    f"safe_patterns_legacy: {path} has safe_bash/safe_tools/safe_write_dirs, "
                    f"which no longer apply; install it root-owned at {SAFE_PATTERNS_PATH}"
                )
            return True

        if problem:
            note = f"safe_patterns_unprotected: {problem}; only its sensitive_files apply"
            self._note(note)
            if loosens:
                logger.warning(note)
            return True

        # Load bash patterns
        for entry in self._list(patterns, "safe_bash"):
            if not isinstance(entry, dict) or not isinstance(entry.get("regex"), str):
                continue
            try:
                flags = 0
                for flag_name in self._list(entry, "flags"):
                    if flag_name not in _VALID_RE_FLAGS:
                        logger.warning(
                            f"Skipping unrecognized regex flag in safe-patterns: {flag_name!r}"
                        )
                        continue
                    flags |= getattr(re, flag_name)
                compiled = re.compile(entry["regex"], flags)
                category = entry.get("category", "user-defined")
                self.bash_patterns.append(
                    (compiled, category if isinstance(category, str) else "user-defined")
                )
            except (re.error, TypeError) as exc:
                logger.warning(
                    f"Skipping invalid regex in safe-patterns: {entry['regex']!r}: {exc}"
                )

        # Load tool names
        for tool in self._list(patterns, "safe_tools"):
            if isinstance(tool, str) and tool:
                self.tool_names.add(tool)

        # Load write dirs
        for d in self._list(patterns, "safe_write_dirs"):
            if isinstance(d, str) and d.strip():
                self.write_dirs.append(d)
        return True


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
    "directoryPath",
    "directoryToSearch",
    "subDirectoryRelativePath",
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
        keys.extend(("pattern", "globPattern"))
    values: list[str] = []
    for key in keys:
        v = input_data.get(key)
        if isinstance(v, str):
            values.append(v)
        elif isinstance(v, list):
            values.extend(x for x in v if isinstance(x, str))
    return any(text_names_secret(v, extra_substrings) for v in values)


# Search and listing tools that work in the working directory when no path is
# given. Other path-less tools (WebSearch, ToolSearch) touch no files.
_CWD_SEARCH_TOOLS = frozenset(
    {
        "Grep",
        "Glob",
        "mcp__jetbrains__find_files_by_name_keyword",
        "mcp__jetbrains__search_in_files_by_text",
        "mcp__jetbrains__find_files_by_glob",
        "mcp__jetbrains__list_directory_tree",
    }
)
# Tools that read file contents below a root: walked like `grep -r`.
_CONTENT_SEARCH_TOOLS = frozenset({"Grep", "mcp__jetbrains__search_in_files_by_text"})
# Filename filters, not paths: never resolved against a directory.
_FILTER_KEYS = frozenset({"glob", "include"})
# The key holding a glob pattern, for tools whose pattern is a path.
_GLOB_PATTERN_KEYS = {"Glob": "pattern", "mcp__jetbrains__find_files_by_glob": "globPattern"}
# Keys naming the directory a search or glob runs in.
_BASE_DIR_KEYS = ("path", "directoryPath", "directoryToSearch", "subDirectoryRelativePath")
_GLOB_META = frozenset("*?[{")
# Directory entries one glob component may match before we stop and say no.
_GLOB_MATCH_CAP = 2000
# Alternatives one brace expansion may produce before we stop and say no.
_BRACE_CAP = 64


def _expand_braces(pattern: str) -> list[str] | None:
    """``a{b,c}d`` -> ``[abd, acd]``, repeatedly; None if nested, unbalanced
    or too many. Backslash escapes are kept as they are."""
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if c == "}":
            return None
        if c == "{":
            j = i + 1
            alts: list[str] = []
            start = j
            while j < len(pattern):
                d = pattern[j]
                if d == "\\":
                    j += 2
                    continue
                if d == "{":
                    return None
                if d == ",":
                    alts.append(pattern[start:j])
                    start = j + 1
                elif d == "}":
                    alts.append(pattern[start:j])
                    break
                j += 1
            else:
                return None
            out: list[str] = []
            for alt in alts:
                rest = _expand_braces(pattern[:i] + alt + pattern[j + 1 :])
                if rest is None:
                    return None
                out.extend(rest)
                if len(out) > _BRACE_CAP:
                    return None
            return out
        i += 1
    return [pattern]


def _glob_component_regex(part: str) -> re.Pattern | None:
    """A regex for one glob component (``\\x`` escapes, ``*``, ``?``,
    ``[...]`` with ``!``/``^`` and a leading ``]``), or None if it has no
    unescaped wildcard. Raises ValueError for one that can't be compiled."""
    out: list[str] = []
    wild = False
    i = 0
    while i < len(part):
        c = part[i]
        if c == "\\" and i + 1 < len(part):
            out.append(re.escape(part[i + 1]))
            i += 2
            continue
        if c == "*":
            out.append(".*")
            wild = True
        elif c == "?":
            out.append(".")
            wild = True
        elif c == "[":
            j = i + 1
            negate = j < len(part) and part[j] in "!^"
            if negate:
                j += 1
            if j < len(part) and part[j] == "]":
                j += 1
            end = part.find("]", j)
            if end == -1:
                out.append(re.escape(c))
            else:
                body = part[i + 1 + (1 if negate else 0) : end]
                body = body.replace("\\", "\\\\").replace("[", "\\[")
                if body.startswith("]"):
                    body = "\\]" + body[1:]
                out.append("[" + ("^" if negate else "") + body + "]")
                wild = True
                i = end
        else:
            out.append(re.escape(c))
        i += 1
    if not wild:
        return None
    flags = re.IGNORECASE if sys.platform == "darwin" else 0
    try:
        return re.compile("".join(out), flags | re.DOTALL)
    except re.error as exc:
        raise ValueError(str(exc)) from exc


def _unescape(part: str) -> str:
    return re.sub(r"\\(.)", r"\1", part)


def _secret_location(path: str) -> bool:
    """A credential *location* (``.ssh``, ``.aws``…), by path, lower-cased."""
    lowered = path.lower()
    return any(p.search(lowered) for p in _SECRET_PATH_PATTERNS)


def _double_star_hits(cur: str, extra: list[str] | None = None) -> list[str] | None:
    """What ``**`` below `cur` reaches that matters: credential directories,
    and symlinks that resolve to a secret. Names of plain files don't (Glob
    lists names). None past _WALK_CAP or on an unreadable directory."""
    hits: list[str] = []
    seen = 0
    stack = [cur]
    while stack:
        try:
            entries = os.scandir(stack.pop())
        except OSError:
            return None
        with entries:
            for entry in entries:
                seen += 1
                if seen > _WALK_CAP:
                    return None
                try:
                    if entry.is_symlink():
                        if _token_is_secret(os.path.realpath(entry.path), extra or []):
                            hits.append(entry.path)
                    elif entry.is_dir(follow_symlinks=False):
                        if _secret_location(entry.path):
                            hits.append(entry.path)
                        stack.append(entry.path)
                except (OSError, ValueError):
                    return None
    return hits


def _glob_targets(
    cur: str, parts: list[str], budget: list[int], extra: list[str] | None = None
) -> list[str] | None:
    """Paths a glob reaches from `cur`, to be checked as written and after
    symlinks: the directories it enters, literal components, and the
    directories and symlinks a wildcard matches (plain files a wildcard
    matches are only listed, so not included). None: can't tell."""
    out = [cur]
    for idx, part in enumerate(parts):
        last = idx == len(parts) - 1
        if part in ("", "."):
            continue
        if part == "**":
            hits = _double_star_hits(cur, extra)
            return None if hits is None else out + hits
        try:
            rx = _glob_component_regex(part)
        except ValueError:
            return None
        if rx is None:
            cur = os.path.join(cur, _unescape(part))
            out.append(cur)
            continue
        try:
            entries = os.listdir(cur)
        except OSError:
            return out
        for entry in entries:
            if not rx.fullmatch(entry):
                continue
            budget[0] -= 1
            if budget[0] < 0:
                return None
            full = os.path.join(cur, entry)
            is_link = os.path.islink(full)
            if last:
                if is_link or os.path.isdir(full):
                    out.append(full)
                continue
            if not os.path.isdir(full):
                continue
            below = _glob_targets(full, parts[idx + 1 :], budget, extra)
            if below is None:
                return None
            out.extend(below)
        return out
    return out


def _glob_reaches(start: str, pattern: str, extra: list[str] | None = None) -> list[str] | None:
    """Every path any brace alternative of `pattern` reaches from `start`.
    None for ``..`` anywhere (``**`` may match zero levels, so ``**/..``
    climbs out) or anything else that can't be told."""
    alternatives = _expand_braces(pattern)
    if alternatives is None:
        return None
    budget = [_GLOB_MATCH_CAP]
    reached: list[str] = []
    for alt in alternatives:
        parts = alt.split("/")
        if ".." in parts:
            return None
        base = os.sep if alt.startswith("/") else start
        targets = _glob_targets(base, parts, budget, extra)
        if targets is None:
            return None
        reached.extend(targets)
    return reached


def _absolute_input(value: str, against: str | None) -> str | None:
    value = os.path.expanduser(value) if value.startswith("~") else value
    if os.path.isabs(value):
        return value
    return None if against is None else os.path.join(against, value)


def _reached_paths(
    tool_name: str, input_data: dict[str, Any], cwd: str | None, extra: list[str] | None = None
) -> tuple[list[str], list[str], bool]:
    """(paths reached, roots searched for contents, unknown). `unknown` is
    True when some path can't be placed (relative with no cwd, odd glob)."""
    reached: list[str] = []
    roots: list[str] = []
    unknown = False
    given = False
    base = cwd
    for key in _PATH_KEYS:
        if key in _FILTER_KEYS:
            continue
        raw = input_data.get(key)
        values = raw if isinstance(raw, list) else [raw]
        for value in values:
            if not isinstance(value, str) or not value:
                continue
            given = True
            full = _absolute_input(value, cwd)
            if full is None:
                unknown = True
                continue
            reached.append(full)
            roots.append(full)
            if key in _BASE_DIR_KEYS:
                base = full
    pattern_key = _GLOB_PATTERN_KEYS.get(tool_name)
    pattern = input_data.get(pattern_key) if pattern_key else None
    if isinstance(pattern, str) and pattern:
        given = True
        pattern = os.path.expanduser(pattern) if pattern.startswith("~") else pattern
        if base is None and not os.path.isabs(pattern):
            unknown = True
        else:
            targets = _glob_reaches(base or os.sep, pattern, extra)
            if targets is None:
                unknown = True
            else:
                reached.extend(targets)
    if not given and tool_name in _CWD_SEARCH_TOOLS:
        if cwd is None:
            unknown = True
        else:
            reached.append(cwd)
            roots.append(cwd)
    return reached, roots, unknown


def _path_names_secret(path: str, extra: list[str] | None) -> bool:
    """`path` names a secret as written or after following symlinks."""
    if "\x00" in path or text_names_secret(path, extra):
        return True
    try:
        return text_names_secret(os.path.realpath(path), extra)
    except (OSError, ValueError):
        return True


# Words of a shell command checked against the file system, at most.
_BASH_WORD_CAP = 2000


# Matches one shell glob may expand to before we stop looking.
_BASH_GLOB_CAP = 1000


def _word_reaches_secret(word: str, at: str | None, extra: list[str] | None) -> bool:
    """`word`, or each ``=``-separated piece of it (``--file=x``,
    ``-o=go-template-file=x``), after brace expansion, names an existing
    path (or glob matches) that resolves to a secret. Too many glob matches
    or an odd brace counts as yes."""
    pieces = []
    for piece in word.split("="):
        if piece[:1] == "-" and piece[1:2] != "-" and len(piece) > 2:
            piece = piece[2:]  # attached short-option value: -falias.txt
        pieces.append(piece)
        if piece.startswith("@") and len(piece) > 1:
            # `@file` is a response file to pytest, ruff, curl (-d@f) and others.
            pieces.append(piece[1:])
    for piece in pieces:
        if not piece or piece.startswith("-") or "\x00" in piece:
            continue
        alternatives = _expand_braces(piece) if "{" in piece or "}" in piece else [piece]
        if alternatives is None:
            # Whitespace means the word was quoted, and bash expands no
            # braces in quotes (inline code: nested dicts, f-strings).
            if piece.count("{") == piece.count("}") and not any(c.isspace() for c in piece):
                return True  # balanced but nested: bash expands it; we don't
            # Unbalanced (a fragment of code or PromQL): bash leaves it literal.
            alternatives = [piece]
        for alt in alternatives:
            full = _absolute_input(alt, at)
            if full is None:
                continue
            try:
                if any(c in "*?[" for c in alt):
                    found = pyglob.iglob(full, recursive=True)
                    matches = list(itertools.islice(found, _BASH_GLOB_CAP + 1))
                    if len(matches) > _BASH_GLOB_CAP:
                        return True
                else:
                    matches = [full] if os.path.lexists(full) else []
            except (OSError, ValueError, re.error):
                continue
            if any(_path_names_secret(m, extra) for m in matches):
                return True
    return False


_CD_CANDIDATE_CAP = 32


def _unquoted_nested_brace(command: str) -> bool:
    """An unquoted ``{`` inside another unquoted ``{`` in one word.

    Bash brace-expands such a word even when an alternative is quoted
    (``{x,{f,'a b'}}``) or holds an escaped space, and we can't model it:
    say it may reach a secret. Quoted braces (inline code) and ``${...}``
    parameter expansion don't count."""
    depth = 0
    quote = None
    i = 0
    while i < len(command):
        c = command[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = None
        elif c == "\\":
            i += 2
            continue
        elif c in "'\"":
            quote = c
        elif c == "{" and not (i and command[i - 1] == "$"):
            depth += 1
            if depth > 1:
                return True
        elif c == "}" and depth:
            depth -= 1
        elif c.isspace() or c in ";&|()<>":
            depth = 0
        i += 1
    return False


def _shell_words(command: str) -> list[str]:
    """Words of a command the parser refused: quote-aware (``'a'lias``
    is ``alias``) with operators split off, plus the coarse punctuation
    split, so neither reading hides a path."""
    words = [w for w in _TOKEN_SPLIT.split(command or "") if w]
    try:
        lex = shlex.shlex(command or "", posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        lex.commenters = ""
        words.extend(lex)
    except ValueError:
        pass
    return words


def bash_reaches_secret(command: str, cwd: str | None, extra: list[str] | None = None) -> bool:
    """A command that runs in, or names an existing path (or glob match) that
    resolves to, a secret location (``cat alias.txt``, ``cd link && cat x``,
    ``grep --file=alias.txt``).

    Coarse: every word is tried as a path, grep patterns included; a command
    the parser refuses is split on shell punctuation instead. For the agy
    adapter, where a false positive is only a prompt; Tier 2 Bash uses the
    allow-list's exact path facts instead."""
    if cwd is not None and _path_names_secret(cwd, extra):
        return True
    parsed = argv.parse(command)
    if parsed is not None and parsed.pipelines > 1:
        # Lists keep the conservative scan below: `builtin cd x && cat y`,
        # `eval "cd x"; cat y` and `bash -c "cat y" && true` move or hide
        # what a later part reads (DESIGN §19.1).
        parsed = None
    if parsed is None:
        at = cwd
        words = _shell_words(command)
        if _unquoted_nested_brace(command):
            return True
        # `cd x; cd y; cat z`: z may be below any directory the `cd`s reach,
        # each resolved against every directory reachable before it (a `cd`
        # can fail or sit behind `||`, so earlier ones stay candidates).
        dirs: list[str | None] = [cwd]
        for i, word in enumerate(words[:-1]):
            if word not in ("cd", "pushd"):
                continue
            j = i + 1
            while j < len(words) - 1 and words[j].startswith("-") and words[j] != "-":
                j += 1  # -L, -P, -e, -@, --
            for base in list(dirs):
                target = _absolute_input(words[j], base)
                if target is None or target in dirs:
                    continue
                if _path_names_secret(target, extra):
                    return True
                if any(_word_reaches_secret(w, target, extra) for w in words[:_BASH_WORD_CAP]):
                    return True
                dirs.append(target)
                if len(dirs) > _CD_CANDIDATE_CAP:
                    return True
    else:
        at = argv.effective_cwd(cwd, parsed.cd_targets)
        if at is not None and _path_names_secret(at, extra):
            return True
        words = [w for stage in parsed.stages for w in stage.argv[1:]]
    if any(_word_reaches_secret(w, at, extra) for w in words[:_BASH_WORD_CAP]):
        return True
    return len(words) > _BASH_WORD_CAP


def names_secret(
    tool_name: str,
    input_data: dict[str, Any],
    cwd: str | None,
    extra_substrings: list[str] | None = None,
) -> bool:
    """True if a tool call names or reaches a credential location, or if
    where it reaches can't be told.

    Beyond ``input_names_secret``: relative paths are joined to `cwd`, a
    search with no path means `cwd`, glob patterns are expanded against the
    real directories they pass through (escapes and wildcards included),
    every path is checked again after following symlinks, and content
    searches (Grep) refuse a root holding a secret-named file."""
    if input_names_secret(tool_name, input_data, extra_substrings):
        return True
    if tool_name.startswith(_NON_PATH_TOOL_PREFIXES):
        return False
    if tool_name == "Bash":
        return False  # Tier 2 has exact path facts; agy adds bash_reaches_secret
    reached, roots, unknown = _reached_paths(tool_name, input_data, cwd, extra_substrings)
    if any(_path_names_secret(p, extra_substrings) for p in reached):
        return True
    if unknown:
        return True
    if tool_name in _CONTENT_SEARCH_TOOLS:
        # Grep follows ripgrep's rules; JetBrains search reads ignored files.
        rg = tool_name == "Grep"
        flt = search_filter(input_data.get("glob"), input_data.get("include")) if rg else True
        if input_data.get("type"):
            flt = True  # rg file types can name dotfiles (`-t sh` matches .env)
        return any(
            tree_holds_secret(r, extra_substrings, skip_ignored=rg, name_filter=flt) for r in roots
        )
    return False


# A recursive grep reads hidden and ignored files too. Its root may hold no
# secret-named file; past this many entries we stop looking and say no.
_WALK_CAP = 20000


# Secret-named candidates asked of git per walk, at most; past it, say no.
_IGNORE_CHECK_CAP = 32


def _git_ignores(path: str) -> bool:
    """True only if git positively says `path` is ignored, as ripgrep would
    skip it. ``--no-index`` and fsmonitor off: no index read, no repo code
    run. ``core.excludesFile`` is emptied: a repo's own config could name any
    file, and ripgrep reads only the global one."""
    try:
        done = subprocess.run(
            [
                "git",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.excludesFile=",
                "-C",
                os.path.dirname(path),
                "check-ignore",
                "-q",
                "--no-index",
                "--",
                path,
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            check=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


# ripgrep's own ignore files: they can un-ignore what .gitignore ignores.
_RG_IGNORE_FILES = frozenset({".rgignore", ".ignore"})


_IGNORE_FILE_NAMES = frozenset({".gitignore", ".ignore", ".rgignore"})


def _has_negation(path: str) -> bool:
    """An ignore file with a ``!`` line (which can un-hide or un-ignore a
    file). Unreadable counts as yes."""
    try:
        with open(path, "rb") as f:
            data = f.read(256 * 1024 + 1)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    if len(data) > 256 * 1024:
        return True
    return any(line.lstrip().startswith(b"!") for line in data.splitlines())


def _info_excludes(git: str) -> list[str] | None:
    """The ``info/exclude`` files for a ``.git`` entry: the directory's own,
    or for a ``.git`` file (worktree, submodule) its ``gitdir:`` and that
    gitdir's ``commondir``. None if a ``.git`` file can't be read."""
    if os.path.isdir(git) and not os.path.islink(git):
        return [os.path.join(git, "info", "exclude")]
    try:
        with open(git, "rb") as f:
            line = f.read(4096).decode("utf-8", "replace").splitlines()[0]
    except (OSError, IndexError):
        return None
    if not line.startswith("gitdir: "):
        return None
    gitdir = os.path.join(os.path.dirname(git), line[len("gitdir: ") :].strip())
    out = [os.path.join(gitdir, "info", "exclude")]
    try:
        with open(os.path.join(gitdir, "commondir"), "rb") as f:
            common = f.read(4096).decode("utf-8", "replace").strip()
        out.append(os.path.join(gitdir, common, "info", "exclude"))
    except FileNotFoundError:
        pass
    except OSError:
        return None
    return out


def _git_negation(git: str) -> bool:
    """A ``!`` rule in the info/exclude a ``.git`` entry points to."""
    excludes = _info_excludes(git)
    return excludes is None or any(_has_negation(p) for p in excludes)


_GLOBAL_EXCLUDES: list[str] | None = None


def _global_excludes() -> list[str]:
    """ripgrep reads the global git excludes file; so do we, once."""
    global _GLOBAL_EXCLUDES
    if _GLOBAL_EXCLUDES is None:
        paths = [os.path.expanduser("~/.config/git/ignore")]
        try:
            done = subprocess.run(
                ["git", "config", "--global", "--get", "core.excludesFile"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=2,
                check=False,
            )
            value = done.stdout.decode("utf-8", "replace").strip()
            if value:
                paths.append(os.path.expanduser(value))
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        _GLOBAL_EXCLUDES = paths
    return _GLOBAL_EXCLUDES


def _negation_outside(top: str) -> bool:
    """A ``!`` rule that applies to `top` from outside it. ripgrep reads
    ``.ignore``/``.rgignore`` in every ancestor, but ``.gitignore``,
    ``info/exclude`` and the global excludes only inside a git repository,
    and stops at its root (measured: a parent repo's rules don't reach a
    nested one)."""
    path = top
    in_repo = True
    while True:
        if any(_has_negation(os.path.join(path, n)) for n in _RG_IGNORE_FILES):
            return True
        if in_repo and _has_negation(os.path.join(path, ".gitignore")):
            return True
        if in_repo and os.path.lexists(os.path.join(path, ".git")):
            if _git_negation(os.path.join(path, ".git")):
                return True
            if any(_has_negation(p) for p in _global_excludes()):
                return True
            in_repo = False
        parent = os.path.dirname(path)
        if parent == path:
            return False
        path = parent


def _rg_ignore_file_above(top: str) -> bool:
    path = top
    while True:
        if any(os.path.lexists(os.path.join(path, n)) for n in _RG_IGNORE_FILES):
            return True
        parent = os.path.dirname(path)
        if parent == path:
            return False
        path = parent


# The filter shapes we read: ``*.ext``, ``*.{a,b}``, optionally after
# ``**/``. Anything else (paths, negations, dot-names, classes) counts every
# file: ripgrep's glob rules are not modelled beyond this.
_EXT = r"[A-Za-z0-9_+-]+"
_SIMPLE_FILTER = re.compile(rf"(?:\*\*/)*\*\.(?:{_EXT}|\{{{_EXT}(?:,{_EXT})*\}})")


def search_filter(*globs: object) -> re.Pattern | bool | None:
    """How a content search's file filters (Grep ``glob`` and ``include``,
    each split on whitespace as Claude Code does) limit what it reads.
    None: no filter, ripgrep's ignore rules apply. A regex: only files whose
    name matches are read, and ignore rules don't apply (any ``-g`` overrides
    them). True: a shape we don't read, so every file counts."""
    tokens: list[str] = []
    for glob in globs:
        if glob is None or glob == "":
            continue
        if not isinstance(glob, str):
            return True
        tokens.extend(glob.split())
    if not tokens:
        return None
    pieces: list[str] = []
    for token in tokens:
        if not _SIMPLE_FILTER.fullmatch(token):
            return True
        alternatives = _expand_braces(token.rsplit("/", 1)[-1])
        if alternatives is None:
            return True
        pieces.extend(re.escape(alt[1:]) for alt in alternatives)
    return re.compile(".*(?:" + "|".join(pieces) + ")", re.IGNORECASE | re.DOTALL)


def tree_holds_secret(
    root: str,
    extra_substrings: list[str] | None = None,
    skip_ignored: bool = False,
    name_filter: re.Pattern | bool | None = None,
) -> bool:
    """True if `root` (not following symlinks below it) holds a secret that a
    search would read, or is too big or unreadable to tell.

    - Default (``grep -r``): every entry, hidden and ignored ones included.
    - `skip_ignored` (ripgrep with no filter): hidden entries are not
      entered, and a secret-named entry git reports as ignored is skipped,
      unless a ``.rgignore``/``.ignore`` is in or above the tree.
    - `name_filter` (a regex: ripgrep ``-g``): every entry is walked, but a
      secret file counts only if its name matches. Credential directories
      always count."""
    extra = extra_substrings or []
    try:
        top = os.path.realpath(root)
    except (OSError, ValueError):
        return True
    if not os.path.isdir(top):
        return _token_is_secret(top, extra)
    pattern = name_filter if isinstance(name_filter, re.Pattern) else None
    rg_rules = skip_ignored and name_filter is None
    if rg_rules and _negation_outside(top):
        rg_rules = False  # a `!` rule may un-hide anything: read it all
    ignore_file_seen = rg_rules and _rg_ignore_file_above(top)
    skipped: list[str] = []
    seen = 0
    asked = 0
    stack = [top]
    while stack:
        try:
            entries = os.scandir(stack.pop())
        except OSError:
            return True
        with entries:
            for entry in entries:
                seen += 1
                if seen > _WALK_CAP:
                    return True
                if rg_rules and entry.name in _IGNORE_FILE_NAMES and _has_negation(entry.path):
                    return tree_holds_secret(root, extra, False, name_filter)
                if rg_rules and entry.name == ".git" and _git_negation(entry.path):
                    return tree_holds_secret(root, extra, False, name_filter)
                if rg_rules and entry.name in _RG_IGNORE_FILES:
                    ignore_file_seen = True
                if rg_rules and entry.name.startswith("."):
                    continue
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError:
                    return True
                if is_dir:
                    if _secret_location(entry.path) or (
                        pattern is None and _token_is_secret(entry.path, extra)
                    ):
                        if rg_rules and _git_ignores(entry.path):
                            skipped.append(entry.path)
                            continue
                        return True
                    stack.append(entry.path)
                    continue
                if not _token_is_secret(entry.path, extra):
                    continue
                if pattern is not None and not pattern.fullmatch(entry.name):
                    continue
                if not rg_rules:
                    return True
                asked += 1
                if asked > _IGNORE_CHECK_CAP or not _git_ignores(entry.path):
                    return True
                skipped.append(entry.path)
    return bool(skipped) and ignore_file_seen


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


def _read_start(path: str, size: int) -> bytes:
    """The first bytes of a regular file, else OSError. Opening a pipe doesn't wait."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    with open(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        return f.read(size)


def _is_repo(path: str) -> bool:
    """True if `path` holds a real git repository: a ``.git`` directory with a
    valid ``HEAD``, or a ``.git`` file pointing elsewhere (``gitdir: …``), as a
    worktree or submodule has. Tier 2's own ``touch``/``mkdir`` can make an
    empty ``.git``, but not these, and Tier 2 never approves writes below it."""
    git = os.path.join(path, ".git")
    try:
        if os.path.isdir(git) and not os.path.islink(git):
            head = _read_start(os.path.join(git, "HEAD"), 200)
            return bool(_HEAD_RE.fullmatch(head.decode("ascii", "replace")))
        if not os.path.islink(git):
            return _read_start(git, 8) == b"gitdir: "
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


def _worktrees_below_repos(root: str) -> bool:
    """Each agent worktree (``.claude/worktrees/<name>``) in `root`'s path,
    nested ones included, must sit directly in a real repository."""
    parts = root.split(os.sep)
    for i in range(1, len(parts) - 2):
        if parts[i].casefold() == ".claude" and parts[i + 1].casefold() == "worktrees":
            if not _is_repo(os.sep.join(parts[:i]) or os.sep):
                return False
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
    if not _worktrees_below_repos(root):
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
    _CURL_TEXT = re.compile(r"[^@\n\r][^\n\r]*")
    _CURL_WRITE_OUT = re.compile(r"(?:%\{[a-z_]+\}|\\[nrt]|[^%@\\\n\r])*")
    _CURL_ARG_OPTIONS: dict[str, re.Pattern[str]] = {
        "-H": _CURL_TEXT,
        "--header": _CURL_TEXT,
        "-A": _CURL_TEXT,
        "--user-agent": _CURL_TEXT,
        # Variables and text only: %output{file} writes a file, %header{} etc.
        # are not needed, and @ reads one.
        "-w": _CURL_WRITE_OUT,
        "--write-out": _CURL_WRITE_OUT,
        "-m": _NUMBER,
        "--max-time": _NUMBER,
        "--connect-timeout": _NUMBER,
        "--retry": _NUMBER,
    }
    _CURL_URL = re.compile(r"^https?://\S+$", re.IGNORECASE)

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
        if names_secret(tool_name, input_data or {}, self._cwd, user_sensitive):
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

    def _check_bash_command(self, command: str) -> tuple[bool, str | None]:
        """Allow-only: every pipeline stage must be a listed argv shape.

        See phlegyas/argv.py for the parse and phlegyas/tier2_bash.py for the
        allow-list. Anything unlisted goes to the next layer.
        """
        parsed = argv.parse(command)
        if parsed is None or not parsed.stages:
            return False, None
        user_sensitive = self._user_store.sensitive_files if self._user_store else []
        cwd = argv.effective_cwd(self._cwd, parsed.cd_targets)
        if cwd is not None and text_names_secret(cwd, user_sensitive):
            return False, None
        for cds, script in parsed.sources:
            # A venv activate script is code: the project's own only.
            at = argv.effective_cwd(self._cwd, parsed.cd_targets[:cds])
            full = None if at is None else os.path.join(at, script)
            if full is None or not self._confined(full, project_only=True):
                return False, None
        categories = []
        last = parsed.pipelines - 1
        for stage in parsed.stages:
            category = self._check_stage(stage.argv, cwd, user_sensitive)
            if category is None:
                return False, None
            # Every part is checked before the first runs: only a part that
            # changes nothing on disk may come before another (DESIGN §19.1).
            if stage.pipeline < last and not tier2_bash.leaves_files_alone(stage.argv):
                return False, None
            categories.append(category)
        return True, categories[0]

    def _check_stage(
        self, words: tuple[str, ...], cwd: str | None, user_sensitive: list[str]
    ) -> str | None:
        """The stage's category if it is allow-listed, else None."""
        if words[0] in tier2_bash.PYTHON_PYTEST and words[1:3] == ("-m", "pytest"):
            words = ("pytest", *words[3:])
        match = tier2_bash.match_stage(words)
        if match is None:
            if self._is_plain_curl_read(words):
                return "web research"
            return self._user_bash_category(words)
        for path in match.paths:
            if not self._readable(path, cwd, user_sensitive):
                return None
        for path in match.write_paths:
            # Where Write would be safe: project or /tmp, no dot-directories.
            full = self._absolute(path, cwd)
            if (
                path.startswith("-")
                or full is None
                or not self._readable(path, cwd, user_sensitive)
            ):
                return None
            if not self._check_file_operation(full, "")[0]:
                return None
        for path in match.confined:
            full = self._absolute(path, cwd)
            if full is None:
                return None
            if match.confine_existing_only and not (os.path.isabs(path) or os.path.lexists(full)):
                continue  # a revision, not a path
            if not self._readable(path, cwd, user_sensitive):
                return None
            if not self._confined(full, project_only=match.project_only):
                return None
        if match.confine_cwd and (
            cwd is None or not self._confined(cwd, project_only=match.project_only)
        ):
            return None
        if match.walk_secrets:
            roots = [self._absolute(p, cwd) for p in match.confined] or [cwd]
            if any(r is None or tree_holds_secret(r, user_sensitive) for r in roots):
                return None
        return match.category

    def _confined(self, path: str, project_only: bool = False) -> bool:
        """Inside the project (or /tmp, unless project_only), after following symlinks."""
        try:
            resolved = _fold(os.path.realpath(path))
            bases = [] if project_only else [os.path.realpath("/tmp")]
        except (OSError, ValueError):
            return False
        if self._project:
            bases.append(self._project)
        return any(_parts_below(resolved, _fold(base)) is not None for base in bases)

    def _user_bash_category(self, words: tuple[str, ...]) -> str | None:
        """User safe_bash patterns match the canonical (dequoted) argv."""
        canonical = shlex.join(words)
        for compiled, category in self._user_bash_patterns:
            if compiled.search(canonical):
                return category
        return None

    def _absolute(self, path: str, cwd: str | None) -> str | None:
        if os.path.isabs(path):
            return path
        return None if cwd is None else os.path.join(cwd, path)

    def _readable(self, path: str, cwd: str | None, user_sensitive: list[str]) -> bool:
        """A path a read head may open: not a secret, before or after symlinks."""
        full = self._absolute(path, cwd)
        if full is None or text_names_secret(path, user_sensitive):
            return False
        try:
            resolved = os.path.realpath(full)
        except (OSError, ValueError):
            return False
        return not text_names_secret(resolved, user_sensitive)

    def _is_plain_curl_read(self, words: tuple[str, ...]) -> bool:
        """True for curl with only allow-listed options and http(s) URLs."""
        if len(words) < 2 or words[0] != "curl":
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
                if not self._CURL_ARG_OPTIONS[name].fullmatch(value):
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
