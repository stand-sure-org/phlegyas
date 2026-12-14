"""Tier 2 Bash allow-list: the heads, subcommands, flags and arguments approved.

Each pipeline stage (from ``phlegyas.argv.parse``) is matched against a Spec.
Only what is listed is approved; an unknown flag, an extra positional, or an
unlisted subcommand means "not Tier 2" and the next layer judges it. There are
no negative lookaheads and, apart from jq's ``env`` builtins, no deny-lists.

Flags match exactly: git and GNU getopt accept abbreviations of long options
(``--out`` for ``--output``), so an abbreviation is simply unknown here.

See .specify/features/tier2-allowlist/DESIGN.md.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field

_ANY = re.compile(r".*", re.DOTALL)
_INT = re.compile(r"\d+")
_CHAR = re.compile(r".", re.DOTALL)
_LIST = re.compile(r"[0-9,-]+")


@dataclass(frozen=True)
class Spec:
    """What one command (or subcommand) may be called with."""

    category: str = "read-only info command"
    flags: frozenset[str] = frozenset()
    valued: dict[str, re.Pattern[str]] = field(default_factory=dict)
    min_pos: int = 0
    max_pos: int | None = None
    numeric: bool = False  # `head -30`, `git log -5`
    # Index of the first positional that names a file to read (None: none do).
    paths_from: int | None = None
    # Extra check on (flags seen, positionals); False refuses.
    check: Callable[[set[str], list[str]], bool] | None = None
    any_args: bool = False  # echo: every argument is literal text
    subcommands: dict[str, Spec] | None = None


@dataclass
class Match:
    category: str
    paths: list[str]
    write_paths: list[str]
    # Paths (or the cwd, when none) that must lie inside the project or /tmp:
    # recursive reads, git diff operands (git falls back to --no-index outside
    # the work tree) and test/lint/build runs (project code is trusted only in
    # the project).
    confined: list[str] = field(default_factory=list)
    confine_cwd: bool = False
    # git: only operands that are absolute or name an existing path count.
    confine_existing_only: bool = False
    # Code runs (tests, lint, builds, git hooks/config): the project only, never
    # /tmp, which anyone can write.
    project_only: bool = False
    # grep -r: refuse if a root holds a secret-named file (it reads hidden
    # and ignored files too).
    walk_secrets: bool = False


def _fs(*names: str) -> frozenset[str]:
    return frozenset(names)


def _match_args(spec: Spec, args: list[str]) -> tuple[set[str], list[str]] | None:
    """Flags seen and positionals, or None if any argument isn't allowed."""
    seen: set[str] = set()
    pos: list[str] = []
    end_of_options = False
    i = 0
    while i < len(args):
        a = args[i]
        if end_of_options or a == "-" or not a.startswith("-"):
            pos.append(a)
        elif a == "--":
            end_of_options = True
        elif a.startswith("--"):
            name, eq, value = a.partition("=")
            if name in spec.flags and not eq:
                seen.add(name)
            elif name in spec.valued:
                if not eq:
                    i += 1
                    if i >= len(args):
                        return None
                    value = args[i]
                if not spec.valued[name].fullmatch(value):
                    return None
                seen.add(name)
            else:
                return None
        elif spec.numeric and re.fullmatch(r"-\d+", a):
            seen.add("-N")
        elif a in spec.flags:
            seen.add(a)
        else:
            j = 1
            while j < len(a):
                flag = "-" + a[j]
                if flag in spec.flags:
                    seen.add(flag)
                    j += 1
                    continue
                if flag in spec.valued:
                    value = a[j + 1 :]
                    if not value:
                        i += 1
                        if i >= len(args):
                            return None
                        value = args[i]
                    if not spec.valued[flag].fullmatch(value):
                        return None
                    seen.add(flag)
                    break
                return None
        i += 1
    if len(pos) < spec.min_pos or (spec.max_pos is not None and len(pos) > spec.max_pos):
        return None
    if spec.check and not spec.check(seen, pos):
        return None
    return seen, pos


def match_stage(argv: tuple[str, ...]) -> Match | None:
    """The stage's category and the paths it reads or writes; None if not allowed."""
    spec = HEADS.get(argv[0])
    rest = list(argv[1:])
    if spec is None:
        exact = EXACT.get(tuple(argv))
        if not exact:
            return None
        code = exact in _PROJECT_CODE
        return Match(exact, [], [], confine_cwd=code, project_only=code)
    while spec.subcommands is not None:
        if not rest or rest[0] not in spec.subcommands:
            return None
        spec = spec.subcommands[rest[0]]
        rest = rest[1:]
    if spec.any_args:
        # Every word is literal; the check (if any) sees them all as positionals.
        if spec.check and not spec.check(set(), list(rest)):
            return None
        return Match(spec.category, [], [])
    matched = _match_args(spec, rest)
    if matched is None:
        return None
    seen, pos = matched
    paths: list[str] = []
    writes: list[str] = []
    if spec.paths_from is not None:
        start = spec.paths_from
        if argv[0] in _GREPS and ("-e" in seen):
            start = 0
        paths = [p for p in pos[start:] if p != "-"]
    if argv[0] in ("mkdir", "touch"):
        writes = list(pos)
    match = Match(spec.category, paths, writes)
    if argv[0] in _GREPS and "-r" in seen:
        match.confined = list(paths)
        match.confine_cwd = not paths
        match.walk_secrets = True
    if argv[0] == "git":
        # Repo config and hooks (core.fsmonitor, post-checkout) are code.
        match.confine_cwd = match.project_only = True
        if len(argv) > 1 and argv[1] in ("diff", "show", "log"):
            match.confined = list(pos)
            match.confine_existing_only = True
        elif len(argv) > 1 and argv[1] == "add":
            # Paths are checked here, not left to git's work-tree rule.
            match.confined = list(pos)
    if spec.category in _PROJECT_CODE:
        # pytest and ruff expand any `@file` word into arguments (flag values
        # too), and pytest reads `-p MODULE` even after `--`: no `@` word at
        # all, and no dash-shaped positionals.
        if any(a.startswith("@") for a in argv[1:]) or any(p.startswith("-") for p in pos):
            return None
        # `path::test` is pytest syntax; other tools open `a::b` as a file.
        match.confined = [p.split("::", 1)[0] if argv[0] == "pytest" else p for p in pos]
        match.confine_cwd = match.project_only = True
    return match


_PROJECT_CODE = ("test command", "linting/formatting", "build command")


# ---- checks ---------------------------------------------------------------

_SED_PRINT = re.compile(r"\d+(,(\d+|\$))?p")
_JQ_ENV = re.compile(
    r"(?<![\w$])(?:env|import|include)(?!\w)|\$ENV(?!\w)|\$__prog_args|input_filename"
)
_VAR_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_REF_NAME = re.compile(r"[\w][\w./-]*")
# A feature branch: never main/master (in any ref spelling) or HEAD.
_NOT_MAIN = re.compile(r"(?!refs/)(?![\w./-]*(?:^|/)(?:main|master|HEAD)$)[\w./-]+", re.IGNORECASE)
_BRANCH_PREFIXES = re.compile(r"(?:feature|feat|fix)/[\w./-]+")
_URL = re.compile(r"https?://\S+", re.IGNORECASE)
_HEADER = re.compile(r"[^@\n\r][^\n\r]*")
# A jq filter for gh --jq: the same env/import refusal as the jq head.
_GH_JQ = re.compile(r"(?s)(?!.*?(?:" + _JQ_ENV.pattern + r")).*")


def _sed_check(seen: set[str], pos: list[str]) -> bool:
    return "-n" in seen and bool(_SED_PRINT.fullmatch(pos[0]))


def _jq_check(seen: set[str], pos: list[str]) -> bool:
    return not (pos and _JQ_ENV.search(pos[0]))


def _printenv_check(seen: set[str], pos: list[str]) -> bool:
    from phlegyas.tier2_safe import _secret_var_name  # noqa: PLC0415 (cycle)

    return all(_VAR_NAME.fullmatch(p) and not _secret_var_name(p) for p in pos)


def _icalbuddy_check(seen: set[str], pos: list[str]) -> bool:
    # editConfig/editConfigCLI create a config file and open an editor.
    return not any(p.casefold().startswith("editconfig") for p in pos)


def _pull_check(seen: set[str], pos: list[str]) -> bool:
    return pos[0] == "origin" and bool(_NOT_MAIN.fullmatch(pos[1]))


def _open_check(seen: set[str], pos: list[str]) -> bool:
    return bool(_URL.fullmatch(pos[0]))


def _no_dash_positional(seen: set[str], pos: list[str]) -> bool:
    return all(not p.startswith("-") for p in pos)


# ---- heads ----------------------------------------------------------------

_GREPS = ("grep", "egrep", "fgrep")
_GREP = Spec(
    # No -R: it follows symlinks met while recursing.
    flags=_fs(*(f"-{c}" for c in "nrlLciveFwxohHsqIE")),
    valued={
        "-A": _INT,
        "-B": _INT,
        "-C": _INT,
        "-m": _INT,
        "-e": _ANY,
        "--include": _ANY,
        "--exclude": _ANY,
        "--exclude-dir": _ANY,
        "--color": re.compile(r"never|auto"),
    },
    min_pos=1,
    paths_from=1,
)
_HEAD_TAIL = Spec(flags=_fs("-q"), valued={"-n": _INT, "-c": _INT}, numeric=True, paths_from=0)
_READ = "read-only info command"

_GIT_REV_OK = _no_dash_positional
_GIT = Spec(
    subcommands={
        "status": Spec(
            "safe git operation",
            flags=_fs(
                "-s",
                "--short",
                "-b",
                "--branch",
                "-sb",
                "--porcelain",
                "--ignored",
                "-uno",
                "-unormal",
                "-uall",
            ),
            check=_GIT_REV_OK,
        ),
        "log": Spec(
            "safe git operation",
            flags=_fs(
                "--oneline",
                "--graph",
                "--decorate",
                "--first-parent",
                "--all",
                "--stat",
                "--name-only",
                "--name-status",
                "-p",
                "-i",
                "--no-merges",
                "--reverse",
            ),
            valued={
                "-n": _INT,
                "--max-count": _INT,
                "--format": _ANY,
                "--pretty": _ANY,
                "--grep": _ANY,
                "--since": _ANY,
                "--until": _ANY,
                "--author": _ANY,
            },
            numeric=True,
        ),
        "diff": Spec(
            "safe git operation",
            flags=_fs(
                "--stat",
                "--cached",
                "--staged",
                "--name-only",
                "--name-status",
                "--no-ext-diff",
                "--check",
            ),
            valued={"--diff-filter": re.compile(r"[ACDMRTUXBacdmrtuxb*]+"), "-U": _INT},
        ),
        "show": Spec(
            "safe git operation",
            flags=_fs(
                "--stat",
                "--oneline",
                "--name-only",
                "--name-status",
                "-s",
                "--no-patch",
            ),
            valued={"--format": _ANY, "--pretty": _ANY},
        ),
        "branch": Spec(
            "safe git operation",
            flags=_fs("-a", "-v", "-vv", "-r", "--list", "--show-current", "--all"),
            max_pos=0,
        ),
        "add": Spec("safe git operation", flags=_fs("-A", "-u", "--all"), paths_from=0),
        "fetch": Spec(
            "safe git operation",
            flags=_fs("-q", "--quiet", "--prune", "--all", "--tags"),
            # Remote and branch names only: a refspec (`+a:main`) moves local refs.
            check=lambda seen, pos: all(_REF_NAME.fullmatch(p) for p in pos),
        ),
        "checkout": Spec(
            "safe git operation",
            valued={"-b": _BRANCH_PREFIXES},
            max_pos=0,
            check=lambda seen, pos: "-b" in seen,
        ),
        "pull": Spec(
            "safe git operation",
            flags=_fs("-q", "--ff-only", "--rebase"),
            min_pos=2,
            max_pos=2,
            check=_pull_check,
        ),
        "stash": Spec(
            subcommands={
                # `stash list` eats `--` and passes the rest to `git log` as
                # options (`-- --output=PATH` writes any file): no positionals.
                "list": Spec(
                    "safe git operation",
                    valued={"--format": _ANY, "--pretty": _ANY},
                    max_pos=0,
                ),
                "show": Spec(
                    "safe git operation",
                    flags=_fs("-p", "--stat"),
                    max_pos=1,
                    check=_no_dash_positional,
                ),
            }
        ),
    }
)

_GH_VIEW_FLAGS = _fs("--watch", "--fail-fast", "--log", "--log-failed", "--comments")
_GH_VALUED = {
    "--json": _ANY,
    "--jq": _GH_JQ,
    "-q": _GH_JQ,
    "--state": _ANY,
    "--limit": _INT,
    "-L": _INT,
    "--repo": _ANY,
    "-R": _ANY,
    "--head": _ANY,
    "--base": _ANY,
    "--author": _ANY,
    "--label": _ANY,
    "--search": _ANY,
    "--interval": _INT,
    "--workflow": _ANY,
    "-w": _ANY,
    "--branch": _ANY,
    "-b": _ANY,
    "--status": _ANY,
    "-s": _ANY,
}
_GH_READ = Spec(_READ, flags=_GH_VIEW_FLAGS, valued=_GH_VALUED, max_pos=1)
_GH_GROUP = Spec(subcommands=dict.fromkeys(("list", "view", "status", "checks"), _GH_READ))
_GH = Spec(
    subcommands={
        **dict.fromkeys(("pr", "issue", "run", "repo"), _GH_GROUP),
        # gh api switches to POST when given fields; none of those flags are here.
        "api": Spec(
            _READ,
            flags=_fs("--paginate", "-i", "--include"),
            valued={"--jq": _GH_JQ, "-q": _GH_JQ, "-H": _HEADER, "--header": _HEADER},
            min_pos=1,
            max_pos=1,
            check=_no_dash_positional,
        ),
    }
)

# No *-file= formats: go-template-file/jsonpath-file/template-file read a file.
_KUBECTL_OUTPUT = re.compile(
    r"(?:json|yaml|wide|name"
    r"|(?:jsonpath|jsonpath-as-json|go-template|template|custom-columns)=.*)",
    re.DOTALL,
)
_KUBECTL_VALUED = {
    "-n": _ANY,
    "--namespace": _ANY,
    "-o": _KUBECTL_OUTPUT,
    "--output": _KUBECTL_OUTPUT,
    "-l": _ANY,
    "--selector": _ANY,
    "-c": _ANY,
    "--container": _ANY,
    "--context": _ANY,
    "--tail": _INT,
    "--since": _ANY,
    "--sort-by": _ANY,
}
_KUBECTL_FLAGS = _fs("-A", "--all-namespaces", "--previous", "--show-labels", "-p")
_KUBECTL_READ = Spec("kubectl read-only command", flags=_KUBECTL_FLAGS, valued=_KUBECTL_VALUED)
# -f is --follow only on logs; on get/describe it is --filename (reads a file).
_KUBECTL_LOGS = Spec(
    "kubectl read-only command",
    flags=_KUBECTL_FLAGS | _fs("-f", "--follow"),
    valued=_KUBECTL_VALUED,
)
_KUBECTL = Spec(
    subcommands={
        **dict.fromkeys(
            (
                "get",
                "describe",
                "top",
                "explain",
                "version",
                "cluster-info",
                "api-resources",
                "api-versions",
            ),
            _KUBECTL_READ,
        ),
        "logs": _KUBECTL_LOGS,
        "config": Spec(
            subcommands={
                "current-context": Spec("kubectl read-only command", max_pos=0),
                "get-contexts": Spec("kubectl read-only command", max_pos=1),
                "view": Spec(
                    "kubectl read-only command",
                    flags=_fs("--minify"),
                    valued={"-o": _KUBECTL_OUTPUT, "--output": _KUBECTL_OUTPUT},
                    max_pos=0,
                ),
            }
        ),
    }
)

_PYTEST = Spec(
    "test command",
    flags=_fs(
        "-q",
        "-v",
        "-vv",
        "-x",
        "-s",
        "--lf",
        "--ff",
        "--co",
        "--collect-only",
        "--no-header",
        "-rA",
        "--exitfirst",
        "--quiet",
        "--verbose",
    ),
    valued={
        "-k": _ANY,
        "-m": _ANY,
        "--tb": _ANY,
        "--maxfail": _INT,
        "--durations": _INT,
        "-n": re.compile(r"\d+|auto"),
        # A source path; never the next option (pytest --cov takes an optional value).
        "--cov": re.compile(r"[^-].*"),
        # Terminal reports only: xml/html/json/lcov/annotate write files.
        "--cov-report": re.compile(r"term(?:-missing)?(?::skip-covered)?"),
        "-W": _ANY,
    },
)
_RUFF = Spec(
    "linting/formatting",
    subcommands={
        "check": Spec("linting/formatting", flags=_fs("--fix", "--diff", "-q", "--quiet")),
        "format": Spec("linting/formatting", flags=_fs("--check", "--diff", "-q", "--quiet")),
    },
)

HEADS: dict[str, Spec] = {
    **dict.fromkeys(_GREPS, _GREP),
    "head": _HEAD_TAIL,
    # -f only follows the file: still a read.
    "tail": Spec(
        flags=_fs("-q", "-f", "-F"),
        valued={"-n": _INT, "-c": _INT},
        numeric=True,
        paths_from=0,
    ),
    "sed": Spec(flags=_fs("-n"), min_pos=2, paths_from=1, check=_sed_check),
    "cat": Spec(flags=_fs("-n"), paths_from=0),
    "cut": Spec(
        flags=_fs("-s"),
        valued={"-c": _LIST, "-f": _LIST, "-b": _LIST, "-d": _CHAR},
        paths_from=0,
    ),
    "wc": Spec(flags=_fs("-l", "-w", "-c", "-m"), paths_from=0),
    "ls": Spec(flags=_fs(*(f"-{c}" for c in "laAdhRrtSF1G")), paths_from=0),
    # No -o/--output (writes), -T (temp dir), --compress-program (runs a program).
    "sort": Spec(
        flags=_fs(*(f"-{c}" for c in "unrfhVb")),
        valued={"-k": re.compile(r"[0-9.,a-zA-Z]+"), "-t": _CHAR},
        paths_from=0,
    ),
    # `uniq IN OUT` writes OUT: one positional at most.
    "uniq": Spec(flags=_fs("-c", "-d", "-u", "-i"), max_pos=1, paths_from=0),
    "echo": Spec(any_args=True),
    "pwd": Spec(max_pos=0),
    "git": _GIT,
    "gh": _GH,
    "jq": Spec(
        flags=_fs("-r", "-c", "-e", "-s", "-S", "-n", "-M", "--raw-output", "--compact-output"),
        paths_from=1,
        check=_jq_check,
    ),
    "say": Spec(valued={"-v": _ANY, "-r": _INT}, check=_no_dash_positional),
    "vt": Spec(subcommands={"title": Spec(any_args=True)}),
    # Never a `.git`: an empty one would mark a fake project root (checked by caller).
    "mkdir": Spec("safe filesystem operation", flags=_fs("-p"), min_pos=1),
    "touch": Spec("safe filesystem operation", min_pos=1),
    "tree": Spec(
        flags=_fs("-a", "-d", "-f", "--noreport"),
        valued={"-L": _INT, "-I": _ANY},
        paths_from=0,
    ),
    "file": Spec(flags=_fs("-b", "-I", "-L", "--mime"), min_pos=1, paths_from=0),
    "stat": Spec(flags=_fs("-L"), min_pos=1, paths_from=0),
    "du": Spec(flags=_fs("-s", "-h", "-k", "-c"), valued={"-d": _INT}, paths_from=0),
    "df": Spec(flags=_fs("-h", "-k")),
    "diff": Spec(flags=_fs("-u", "-q", "--brief"), min_pos=2, max_pos=2, paths_from=0),
    "md5": Spec(min_pos=1, paths_from=0),
    "shasum": Spec(valued={"-a": _INT}, min_pos=1, paths_from=0),
    "sha256sum": Spec(min_pos=1, paths_from=0),
    "basename": Spec(min_pos=1, max_pos=2),
    "dirname": Spec(min_pos=1),
    "realpath": Spec(min_pos=1),
    "readlink": Spec(flags=_fs("-f"), min_pos=1),
    "which": Spec(flags=_fs("-a"), min_pos=1),
    "type": Spec(flags=_fs("-a"), min_pos=1),
    "uname": Spec(flags=_fs("-a", "-m", "-r", "-s"), max_pos=0),
    "date": Spec(check=lambda seen, pos: all(p.startswith("+") for p in pos), max_pos=1),
    "sleep": Spec(
        min_pos=1,
        max_pos=1,
        check=lambda s, p: bool(re.fullmatch(r"\d+(\.\d+)?", p[0])),
    ),
    "test": Spec(any_args=True),
    "ps": Spec(
        flags=_fs("-e", "-f", "-a", "-x", "-ef"),
        valued={"-p": _ANY, "-o": _ANY},
        max_pos=1,
        check=lambda seen, pos: all(p in ("aux", "ax") for p in pos),
    ),
    "lsof": Spec(flags=_fs("-n", "-P"), valued={"-i": _ANY, "-p": _INT}, max_pos=0),
    "pgrep": Spec(flags=_fs("-f", "-l", "-a", "-x", "-i"), min_pos=1, max_pos=1),
    "printenv": Spec(min_pos=1, check=_printenv_check),
    "open": Spec(min_pos=1, max_pos=1, check=_open_check),
    "pbcopy": Spec(max_pos=0),
    "pbpaste": Spec(max_pos=0),
    "true": Spec(max_pos=0),
    "false": Spec(max_pos=0),
    ":": Spec(max_pos=0),
    "hostname": Spec(max_pos=0),
    "whoami": Spec(max_pos=0),
    "uptime": Spec(max_pos=0),
    "sw_vers": Spec(max_pos=0),
    "kubectl": _KUBECTL,
    "pip": Spec(
        subcommands={
            "list": Spec(max_pos=0),
            "freeze": Spec(max_pos=0),
            "show": Spec(min_pos=1, check=_no_dash_positional),
        }
    ),
    "brew": Spec(
        subcommands={
            "list": Spec(check=_no_dash_positional),
            "outdated": Spec(max_pos=0),
            "info": Spec(min_pos=1, check=_no_dash_positional),
            "search": Spec(min_pos=1, max_pos=1, check=_no_dash_positional),
        }
    ),
    "pytest": _PYTEST,
    "ruff": _RUFF,
    "black": Spec("linting/formatting", flags=_fs("--check", "--diff", "-q")),
    # Project code (configs and plugins are JS), so confined like ruff. No
    # -o/--output-file, -c/--config, --rulesdir or --plugin: writes or loads code.
    "eslint": Spec(
        "linting/formatting",
        flags=_fs("--fix", "--quiet"),
        valued={"--max-warnings": _INT, "--ext": re.compile(r"[\w.,]+")},
        paths_from=0,
    ),
    "prettier": Spec(
        "linting/formatting",
        flags=_fs("--check", "-c", "--write", "-w", "--list-different", "-l"),
        paths_from=0,
    ),
    # Maintainer decision 2026-12-11: Reminders and Calendar CLIs are safe.
    # icalBuddy only reads; remindctl edits reminders but writes no files.
    "icalBuddy": Spec(any_args=True, check=_icalbuddy_check),
    "remindctl": Spec("reminders", any_args=True),
    "whereis": Spec(min_pos=1, check=_no_dash_positional),
    "id": Spec(flags=_fs(*(f"-{c}" for c in "ugGnrpP")), max_pos=1, check=_no_dash_positional),
    # Lookup only: `command -p X` and bare `command X` run X.
    "command": Spec(
        flags=_fs("-v", "-V"),
        min_pos=1,
        check=lambda seen, pos: bool(seen & {"-v", "-V"}) and _no_dash_positional(seen, pos),
    ),
    # OpenClaw: a deliberate broad allow (agent-managed upgrades; maintainer
    # decision 2026-12-10). Still subject to the parse: no chaining or expansion.
    "openclaw": Spec(any_args=True),
}

# Whole commands approved exactly as written.
_VERSION = "read-only info command"
EXACT: dict[tuple[str, ...], str] = {
    **{(p, "--version"): _VERSION for p in ("python", "python3", "node", "ruby", "java")},
    **{("dotnet", f): _VERSION for f in ("--version", "--info", "--list-sdks", "--list-runtimes")},
    ("xcodebuild", "-version"): _VERSION,
    ("npm", "list"): _VERSION,
    ("npm", "ls"): _VERSION,
    ("npm", "outdated"): _VERSION,
    ("npm", "test"): "test command",
    ("npm", "run", "test"): "test command",
    ("npm", "run", "lint"): "linting/formatting",
    ("npm", "run", "build"): "build command",
    ("npm", "build"): "build command",
    ("dotnet", "test"): "test command",
    ("dotnet", "build"): "build command",
    ("dotnet", "format"): "linting/formatting",
    ("cargo", "test"): "test command",
    ("cargo", "build"): "build command",
    ("go", "test", "./..."): "test command",
    ("go", "build", "./..."): "build command",
    ("go", "test"): "test command",
    ("go", "build"): "build command",
}

# `python -m pytest ...` is pytest.
PYTHON_PYTEST = ("python", "python3")


# Heads that change nothing on disk when they match (DESIGN §19.1). In an
# `&&` / `;` list every part is checked before the first runs, so only these
# may come before another part. Allow-only: a head not listed may still be
# safe on its own, but it can only be the last part.
_LEAVES_FILES_ALONE = frozenset(
    {
        "grep", "head", "tail", "sed", "cat", "cut", "wc", "ls", "sort", "uniq",
        "echo", "pwd", "jq", "say", "vt", "file", "stat", "du", "df", "diff",
        "shasum", "basename", "dirname", "realpath", "readlink", "which", "type",
        "uname", "date", "sleep", "test", "ps", "lsof", "pgrep", "printenv",
        "true", "false", "hostname", "whoami", "uptime", "id", "whereis",
    }
)  # fmt: skip
# git subcommands that leave the work tree and index alone. `fetch` writes
# refs under .git (remote-tracking, and tags with --tags), never the work tree.
_GIT_LEAVES_FILES_ALONE = frozenset({"status", "log", "diff", "show", "branch", "fetch"})
_GIT_STASH_LEAVES_FILES_ALONE = frozenset({"list", "show"})


def leaves_files_alone(argv: tuple[str, ...]) -> bool:
    """True if this matched stage writes nothing: no files, index or work tree."""
    match = match_stage(argv)
    if match is None or match.write_paths:
        return False  # `sort -o`, `tree -o`, `uniq IN OUT`
    if argv[0] == "git":
        if argv[1:2] == ("stash",):
            return argv[2:3] != () and argv[2] in _GIT_STASH_LEAVES_FILES_ALONE
        return argv[1:2] != () and argv[1] in _GIT_LEAVES_FILES_ALONE
    return argv[0] in _LEAVES_FILES_ALONE
