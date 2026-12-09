"""
Tier 2: Safe Operation Auto-Approval

Automatically approves operations in known-safe categories.
No AI evaluation needed - these are always approved.
"""

import json
import logging
import re
import shlex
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
        self._load()

    def _load(self) -> None:
        """Load and validate the safe-patterns.json file."""
        if not self._path.exists():
            return

        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning(f"Could not read safe-patterns store at {self._path}: {exc}")
            return

        if not isinstance(data, dict) or data.get("version") != 1:
            logger.warning(f"Invalid safe-patterns schema at {self._path}: expected version 1")
            return

        patterns = data.get("patterns", {})
        if not isinstance(patterns, dict):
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

        # Load sensitive files
        for f in patterns.get("sensitive_files", []):
            if isinstance(f, str):
                self.sensitive_files.append(f)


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


class SafeOperationDetector:
    """Detects safe operations that can be auto-approved."""

    def __init__(self, user_store: SafePatternStore | None = None) -> None:
        self._user_store = user_store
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
        re.compile(r"^open\s+", re.IGNORECASE),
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
        re.compile(r"^mkdir\s+", re.IGNORECASE),
        re.compile(r"^touch\s+", re.IGNORECASE),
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
    _BUILTIN_SAFE_WRITE_DIRS = [
        "/tmp/",
        "docs/research/",
        "tests/",
        "scripts/",
    ]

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

    def _check_write_operation(self, file_path: str) -> tuple[bool, str | None]:
        """Check if write operation is to a safe directory."""

        # Relative paths are generally safe in project context
        if not file_path.startswith("/"):
            # Check against full merged sensitive list (builtins + user-defined)
            if any(pattern in file_path.lower() for pattern in self._merged_sensitive_files):
                return False, None
            return True, "project-relative write"

        # Check absolute paths against safe directories (builtin + user-defined)
        for safe_dir in self._merged_safe_write_dirs:
            if file_path.startswith(safe_dir):
                return True, f"write to safe directory: {safe_dir}"

        return False, None

    def _check_edit_operation(self, file_path: str) -> tuple[bool, str | None]:
        """Check if edit operation is to a safe file."""

        # Sensitive files that shouldn't be auto-edited (builtin + user-defined)
        if any(pattern in file_path.lower() for pattern in self._merged_sensitive_files):
            return False, None

        # Project files are generally safe to edit
        return True, "project file edit"
