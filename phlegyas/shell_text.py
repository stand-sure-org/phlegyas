"""
Separate text a Bash command *mentions* from text it *runs*.

Tier 1 matches regexes against the raw command string, so a heredoc written
to a file, or a commit message that says "rm -rf", used to be denied as if it
were executed. ``inert_skeleton()`` blanks the parts of a command that only
feed a non-executing sink -- a file, a commit message, a PR body -- so the
patterns see just the commands that actually run.

The stripping is deliberately conservative and fails closed:

* Only text that feeds a known sink is blanked: heredoc bodies read by
  ``cat``/``tee``/``git commit|tag|notes``/``gh``, quoted ``-m``/``--body``
  style arguments of ``git``/``gh``, and the quoted arguments of
  ``echo``/``printf`` when redirected into a file.
* If anything left over could execute text -- a shell, ``eval``, ``source``,
  an interpreter, ``ssh``, ``xargs``, a database client, a build tool, a path
  in command position -- the original command is returned unchanged.
* Anything we cannot parse (an unterminated heredoc, an unbalanced quote, two
  heredocs on one line) also returns the original command unchanged.

The worst case of a parsing mistake is therefore the old behaviour: matching
against the full text.
"""

from __future__ import annotations

import re
import shlex


class TooComplex(Exception):
    """A command whose variables or loops expand past what Tier 1 will work through."""


class Budget:
    """Bounds the text Tier 1 expands for one command, so a short one can't stall it."""

    LIMIT = 5_000_000  # characters; well under a second or two of work

    def __init__(self) -> None:
        self.left = self.LIMIT

    def spend(self, chars: int) -> None:
        self.left -= chars
        if self.left < 0:
            raise TooComplex


class _Unparseable(Exception):
    """The command is too unusual to strip safely."""


# --- heredocs -------------------------------------------------------------

# `<<EOF`, `<<-EOF`, `<<'EOF'`, `<< "EOF"`; not the here-string `<<<`.
_HEREDOC_RE = re.compile(r"""(?<!<)<<(?!<)(-?)\s*(['"]?)([A-Za-z_][\w-]*)\2""")

# Characters that start a new simple command on the opener line.
_SEGMENT_START_RE = re.compile(r"""(?:\$\(|[;&|(`{\n])""")

# Commands whose heredoc stdin is stored or sent as text, never run.
_HEREDOC_SINK_RE = re.compile(
    r"""^(?:\w+=\S*\s+)*(?:
        (?:cat|tee)\b
      | git\b.*\s(?:commit|tag|notes)\b
      | gh\s+(?:pr|issue|release)\s+(?:create|comment|edit|review)\b
    )""",
    re.VERBOSE,
)


def _heredoc_command(prefix: str) -> str:
    """Return the simple command that owns a heredoc, given the opener text."""
    starts = [m.end() for m in _SEGMENT_START_RE.finditer(prefix)]
    return prefix[starts[-1] if starts else 0 :].strip()


def _strip_sink_heredocs(text: str) -> str:
    lines = text.split("\n")
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        out.append(line)
        i += 1
        matches = list(_HEREDOC_RE.finditer(line))
        if not matches:
            continue
        if len(matches) > 1:
            raise _Unparseable("several heredocs on one line")
        m = matches[0]
        strip_tabs, delimiter = m.group(1) == "-", m.group(3)

        end = i
        while end < len(lines):
            candidate = lines[end].lstrip("\t") if strip_tabs else lines[end]
            if candidate == delimiter:
                break
            end += 1
        else:
            raise _Unparseable("unterminated heredoc")

        owner = _heredoc_command(line[: m.start()])
        piped = "|" in line[m.end() :]
        # With an unquoted delimiter the shell expands the body, and $(...) or
        # `...` in it runs, whatever command reads the text. Keep such a body.
        quoted = m.group(2) != ""
        body = "\n".join(lines[i:end])
        expands = not quoted and ("$(" in body or "`" in body)
        if _HEREDOC_SINK_RE.match(owner) and not piped and not expands:
            i = end  # drop the body; the terminator line is kept
    return "\n".join(out)


# --- quoted message arguments --------------------------------------------

_SEPARATORS = ";&|()`\n"


def _tokenize(text: str) -> list[tuple[str, str]]:
    """Split into ('ws'|'sep'|'word', text) tokens; ''.join(texts) == text.

    A word keeps its quotes, so `--body="x y"` is one word. Raises
    _Unparseable on an unbalanced quote.
    """
    tokens: list[tuple[str, str]] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t":
            j = i
            while j < n and text[j] in " \t":
                j += 1
            tokens.append(("ws", text[i:j]))
            i = j
        elif c == "$" and text[i + 1 : i + 2] == "(":
            tokens.append(("sep", "$("))
            i += 2
        elif c in _SEPARATORS:
            tokens.append(("sep", c))
            i += 1
        else:
            j = i
            while j < n and text[j] not in " \t" and text[j] not in _SEPARATORS:
                if text[j] == "$" and text[j + 1 : j + 2] == "(":
                    break
                if text[j] == "\\":
                    j += 2
                elif text[j] == "'":
                    close = text.find("'", j + 1)
                    if close < 0:
                        raise _Unparseable("unbalanced single quote")
                    j = close + 1
                elif text[j] == '"':
                    j = _end_of_double_quote(text, j)
                else:
                    j += 1
            tokens.append(("word", text[i:j]))
            i = j
    return tokens


def _end_of_double_quote(text: str, start: int) -> int:
    j = start + 1
    while j < len(text):
        if text[j] == "\\":
            j += 2
        elif text[j] == '"':
            return j + 1
        else:
            j += 1
    raise _Unparseable("unbalanced double quote")


# `"$(cat <<'EOF'` + newline + `EOF` + newline + `)"` once the body is gone:
# the standard way to pass a multi-line commit message or PR body.
_CAT_HEREDOC_VALUE_RE = re.compile(
    r"""^"\$\(cat\s+<<-?\s*(['"]?)([A-Za-z_][\w-]*)\1\s*\n\t*\2\s*\n?\s*\)"$"""
)


def _inert_quoted(value: str) -> bool:
    """A whole-word quoted string whose contents cannot run anything."""
    if len(value) >= 2 and value[0] == value[-1] == "'":
        return "'" not in value[1:-1]
    if len(value) >= 2 and value[0] == value[-1] == '"':
        try:
            if _end_of_double_quote(value, 0) != len(value):
                return False
        except _Unparseable:
            return False
        if "$(" not in value and "`" not in value:
            return True
        return bool(_CAT_HEREDOC_VALUE_RE.match(value))
    return False


_GIT_MESSAGE_FLAGS = {"-m", "--message"}
_GH_MESSAGE_FLAGS = {"-b", "--body", "-t", "--title", "--notes"}
_REDIRECT_RE = re.compile(r"^\d*>>?")


def _blank_segment(words: list[list[str]], piped_out: bool) -> None:
    """Blank inert message arguments of one simple command, in place.

    Each item of `words` is a mutable ``["word", text]`` token.
    """
    if piped_out:
        return
    texts = [w[1] for w in words]
    k = 0
    while k < len(texts) and re.match(r"^\w+=", texts[k]):
        k += 1
    if k >= len(texts):
        return
    command = texts[k]

    if command in ("git", "gh"):
        flags = _GIT_MESSAGE_FLAGS if command == "git" else _GH_MESSAGE_FLAGS
        for idx in range(k + 1, len(texts)):
            word = texts[idx]
            name, eq, value = word.partition("=")
            if eq and name in flags and _inert_quoted(value):
                words[idx][1] = name + '=""'
                continue
            takes_value = word in flags or (
                command == "git" and re.match(r"^-[a-zA-Z]*m$", word) is not None
            )
            if takes_value and idx + 1 < len(texts) and _inert_quoted(texts[idx + 1]):
                words[idx + 1][1] = '""'
        return

    if command in ("echo", "printf") and any(_REDIRECT_RE.match(t) for t in texts):
        for idx in range(k + 1, len(texts)):
            if _inert_quoted(texts[idx]):
                words[idx][1] = '""'


# Read-only search tools: their quoted arguments are patterns or queries, never
# commands. Blanked only when every command in the pipeline is read-only, so a
# pattern piped into something that can run it (`| sh`, `| awk '{system($0)}'`,
# `| sed e`, `| xargs`) is still matched in full.
_SEARCH_COMMANDS = frozenset({"grep", "egrep", "fgrep", "rg", "ag", "jq", "logcli"})
_READ_ONLY_FILTERS = _SEARCH_COMMANDS | frozenset(
    {"sort", "uniq", "head", "tail", "wc", "cut", "column", "tr", "nl", "cat"}
)
# Options that make a search tool run a command (rg --pre, ag --pager).
_SEARCH_EXEC_OPTION_RE = re.compile(r"^--(?:pre|pager)(?:=|$)")


def _command_index(texts: list[str]) -> int | None:
    k = 0
    while k < len(texts) and re.match(r"^\w+=", texts[k]):
        k += 1
    return k if k < len(texts) else None


def _blank_search_pipeline(pipeline: list[list[list[str]]]) -> None:
    """Blank quoted patterns of search tools in an all-read-only pipeline, in place."""
    commands = []
    for words in pipeline:
        texts = [w[1] for w in words]
        k = _command_index(texts)
        if k is None or texts[k] not in _READ_ONLY_FILTERS:
            return
        if any(_SEARCH_EXEC_OPTION_RE.match(t) for t in texts[k + 1 :]):
            return
        commands.append((words, texts, k))
    for words, texts, k in commands:
        if texts[k] not in _SEARCH_COMMANDS:
            continue
        for idx in range(k + 1, len(texts)):
            if _inert_quoted(texts[idx]):
                words[idx][1] = '""'


def _strip_quoted_messages(text: str) -> str:
    tokens = [[kind, value] for kind, value in _tokenize(text)]
    segment: list[list[str]] = []
    pipeline: list[list[list[str]]] = []
    for idx, (kind, value) in enumerate(tokens):
        if kind == "word":
            segment.append(tokens[idx])
        elif kind == "sep":
            prev_pipe = idx > 0 and tokens[idx - 1][1] == "|"
            next_pipe = idx + 1 < len(tokens) and tokens[idx + 1][1] == "|"
            single_pipe = value == "|" and not (prev_pipe or next_pipe)
            _blank_segment(segment, piped_out=single_pipe)
            pipeline.append(segment)
            if not single_pipe:
                _blank_search_pipeline(pipeline)
                pipeline = []
            segment = []
    _blank_segment(segment, piped_out=False)
    pipeline.append(segment)
    _blank_search_pipeline(pipeline)
    return "".join(value for _, value in tokens)


# --- what could run the text ----------------------------------------------

_EXECUTOR_RE = re.compile(
    r"""
    (?<![\w./-])(?:
        sh|bash|zsh|dash|ksh|fish|csh|tcsh|
        eval|source|exec|
        python\d*(?:\.\d+)?|node|deno|bun|perl|ruby|php|lua|osascript|
        ssh|xargs|parallel|watch|su|at|crontab|launchctl|
        psql|mysql|sqlite3|mongosh|mongo|redis-cli|sqlcmd|
        make|just|npm|npx|pnpm|yarn|docker|kubectl|chmod
    )(?![\w.-])
    | (?:^|[;&|(\s])\.\s+[^\s;&|)]                   # dot-source: . ./x (not `. |`)
    | (?:^|[;&|(`\n]|\$\()\s*(?:\w+=\S*\s+)*(?:\.{1,2}/|/|~/)  # ./x or /p/x run
    | \.git/hooks/ | \.(?:bash|zsh)rc\b | \.(?:bash_)?profile\b | \.envrc\b
    """,
    re.VERBOSE | re.MULTILINE,
)


def inert_skeleton(command: str) -> str:
    """Return `command` with sink-only text blanked, or `command` unchanged.

    The result is meant for pattern matching only, never for execution.
    """
    try:
        skeleton = _strip_quoted_messages(_strip_sink_heredocs(command))
    except _Unparseable:
        return command
    if skeleton == command:
        return command
    if _EXECUTOR_RE.search(skeleton):
        return command
    return skeleton


# --- quote-split words -----------------------------------------------------

_WORD_OPS = set(";&|()<>\n")
# Operators after which the next word is a command.
_COMMAND_OPS = set(";&|(\n")
# Words after which the next word is still the command being run.
_RUNS_NEXT = {
    "sudo",
    "env",
    "command",
    "exec",
    "nice",
    "nohup",
    "time",
    "timeout",
    "builtin",
    "xargs",
}
# Reserved words that start a command list; the word after them is a command.
_KEYWORDS = {"{", "!", "if", "then", "do", "else", "elif", "while", "until"}
# Options of those wrappers that take the next word as their value.
_WRAPPER_ARG_OPTIONS = {
    "sudo": {"-u", "-g", "-C", "-h", "-p", "-r", "-t", "-U", "-D", "-T"},
    "env": {"-u", "-C", "-S", "--unset", "--chdir", "--split-string"},
    "nice": {"-n", "--adjustment"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
    "xargs": {"-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a", "-J", "-R", "-S"},
    "exec": {"-a"},
}


def _raw_words(command: str) -> list[str] | None:
    """Split like the shell, keeping each word's quotes; operators are words too."""
    words: list[str] = []
    cur = ""
    quote = None
    i = 0
    while i < len(command):
        c = command[i]
        if quote:
            cur += c
            if c == quote:
                quote = None
            elif c == "\\" and quote == '"' and i + 1 < len(command):
                cur += command[i + 1]
                i += 1
        elif c in "'\"":
            quote = c
            cur += c
        elif c == "\\" and i + 1 < len(command):
            cur += c + command[i + 1]
            i += 1
        elif c.isspace() or c in _WORD_OPS:
            if cur:
                words.append(cur)
                cur = ""
            if c in _WORD_OPS:
                words.append(c)
        else:
            cur += c
        i += 1
    if quote:
        return None
    if cur:
        words.append(cur)
    return words


def _unquote(word: str) -> str | None:
    """The word as the shell sees it, or None when it isn't one plain word."""
    try:
        parts = shlex.split(word)
    except ValueError:
        return None
    return parts[0] if len(parts) == 1 else None


def _dequote_argument(word: str) -> str:
    """Undo quoting that splits an argument, but keep quoted data as written.

    ``-r''f``, ``p''ush`` and ``m''ain`` are one plain word to the shell, so they
    are dequoted. A word that is wholly one quoted string (``'needle'``) is data
    and keeps its quotes, unless it is a flag (``'--force'``). Anything whose
    value holds whitespace (``--body='a message'``) keeps its quotes too.
    """
    if not any(c in word for c in "'\"\\"):
        return word
    value = _unquote(word)
    if value is None or any(c.isspace() for c in value):
        return word
    wholly_quoted = word[0] in "'\"" and word[-1] == word[0] and value == word[1:-1]
    if wholly_quoted and not value.startswith("-"):
        return word
    return value


def _substitutions(word: str) -> list[str]:
    """The text of each ``$(...)`` and backtick substitution in a word.

    Inside double quotes these still run; a single-quoted word is literal.
    """
    if word.startswith("'"):
        return []
    found: list[str] = []
    i = 0
    while (start := word.find("$(", i)) != -1:
        depth = 0
        for j in range(start + 1, len(word)):
            if word[j] == "(":
                depth += 1
            elif word[j] == ")":
                depth -= 1
                if depth == 0:
                    found.append(word[start + 2 : j])
                    break
        i = start + 2
    ticks = word.split("`")
    found.extend(ticks[1:-1:2])
    return found


def dequote_words(command: str) -> str | None:
    """Return ``command`` with the quoting that hides what it runs undone.

    ``r''m``, ``'rm'``, ``'r'm`` and ``r\\m`` all run ``rm``, but a regex sees none
    of them as ``rm``. Words in command position are dequoted: the first word, a
    word after an operator or newline, after a reserved word (``{``, ``!``,
    ``then``, ``do``...), and after ``sudo``, ``env``, ``timeout`` and the like
    (skipping their options, ``VAR=value`` and timeout's duration). Arguments
    lose quotes only where the quotes split one word (``-r''f``, ``m''ain``) or
    wrap a flag; a quoted search pattern or message still reads as data.
    Substitutions inside double quotes are dequoted too and appended.

    This is an extra view for Tier 1; the command as written is checked too.
    Returns None when the command can't be split (an unbalanced quote).
    """
    words = _raw_words(command)
    if words is None:
        return None
    out: list[str] = []
    nested: list[str] = []
    command_next = True
    wrapper: str | None = None
    option_value_next = False
    duration_next = False
    for word in words:
        if word in _WORD_OPS:
            out.append(word)
            command_next = word in _COMMAND_OPS
            wrapper, option_value_next, duration_next = None, False, False
            continue
        for inner in _substitutions(word):
            view = dequote_words(inner)
            if view is not None:
                nested.append(view)
        if option_value_next:
            out.append(word)
            option_value_next = False
            continue
        if wrapper and word.startswith("-"):
            flag = _dequote_argument(word)
            out.append(flag)
            option_value_next = flag in _WRAPPER_ARG_OPTIONS.get(wrapper, ())
            continue
        if duration_next:
            out.append(word)
            duration_next = False
            continue
        if command_next and "=" in word and not word.startswith(("'", '"')):
            out.append(word)  # VAR=value before the command
            continue
        if command_next and word in _KEYWORDS:
            out.append(word)
            continue
        if command_next:
            name = _unquote(word) or word
            out.append(name)
            command_next = name in _RUNS_NEXT
            wrapper = name if command_next else None
            duration_next = name == "timeout"
            continue
        out.append(_dequote_argument(word))
    return " ".join(out + [f"; {view}" for view in nested])
