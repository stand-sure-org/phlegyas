"""Gated actions: calls the guard checks against the ask-gate's standing rules.

v1 gates merges: ``gh pr merge``, ``gh api`` on ``…/pulls/<n>/merge``, any command that names
that endpoint (``curl`` and the like) and MCP tools named ``*merge_pull_request*``. Finding is
deliberately generous (over-matching is safe: it only means asking); a rule can cover only a
**plain** call, the ``gh`` command alone, with no prefix, list, pipe, substitution or variable,
run by its bare name, so what the rule saw is what runs. Design: DESIGN.md section 7.

v2 (rollout step 6) adds classes with their own mode (policy ``gated_actions_by_class``):
``merge_admin`` (``gh pr merge --admin``), ``repo_delete`` (``gh repo delete``, a DELETE of
``repos/<o>/<n>``, MCP ``*delete_repo*``), ``api_delete`` (any other ``gh api`` DELETE) and
``ruleset_write`` (writes to ``…/rulesets``, ruleset GraphQL mutations). None of them is ever
plain, so no standing rule covers them; an admin merge is also a ``merge``, so it can't
escape the merge class's mode.

``pr_approve`` is a call that records a person's judgement on a pull request: an approving
review, a dismissed review, or a comment that Claude Approvals counts as either
(``@claude approve``, ``@claude approvals resolve``). Spec: pr-approve-gate/SPEC.md.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import unquote

from phlegyas import argv as _argv

KIND = "merge_own_pr_green"  # the question class a merge is checked against
# What gh sends a merge to, written in full: the only endpoint a rule can cover.
_MERGE_ENDPOINT = re.compile(r"/?repos/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pulls/\d+/merge")
# Anything that names a merge endpoint, for finding.
_MERGE_PATH = re.compile(r"/pulls/[^/\s'\"]+/merge(?=$|[\s'\"?#;&|)])")
# The flags of `gh pr merge`, `gh api` and `gh repo delete` (gh 2.108).
_SHORT_VALUE = {
    "R": "repo", "X": "method", "f": "raw-field", "F": "field", "H": "header", "b": "body",
    "t": "subject", "A": "author-email", "q": "jq", "p": "preview",
}  # fmt: skip
_SHORT_BOOL = frozenset("dmrsih")
_LONG_VALUE = frozenset(
    {"repo", "method", "raw-field", "field", "header", "body", "body-file", "subject",
     "author-email", "match-head-commit", "input", "jq", "template", "preview", "cache",
     "hostname"}
)  # fmt: skip
_LONG_BOOL = frozenset(
    {"admin", "auto", "disable-auto", "delete-branch", "merge", "rebase", "squash", "include",
     "paginate", "silent", "slurp", "verbose", "yes", "help", "allow-escape-sequences",
     "accept-cascading-deletion-of-private-forks"}
)  # fmt: skip
_PR_URL = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/\d+/?$")
# A generous pre-filter.
_GATED_TEXT = re.compile(r"merge|delete|ruleset|review|@claude", re.IGNORECASE)
_GRAPHQL_MERGE = re.compile(r"mergePullRequest|enablePullRequestAutoMerge")
# One command of a list or pipeline. Words are looked for one after the other in each, since a
# single pattern with a gap (`pr.*merge`) takes quadratic time when the first word repeats.
_SEPARATOR = re.compile(r"[;&|\n]")
_CURL_BODY = re.compile(r"\s(?:-[A-Za-z]*[dFT]|--(?:data|json|form|upload-file))")
_ADMIN = re.compile(r"(?:^|\s)--admin(?:=\S*)?(?=$|\s)")
_REPO_DELETE_TEXT = re.compile(r"\brepo\s+delete\b")
_METHOD_TEXT = r"(?:(?<![\w-])-[A-Za-z]*X[\s=]*|--(?:method|request)[=\s]+)['\"]?"
_DELETE_METHOD_TEXT = re.compile(_METHOD_TEXT + r"(?i:DELETE)\b")
_REPO_ROOT = re.compile(r"(?:^|[/\s'\"])repos/[^/\s'\"]+/[^/\s'\"?#]+/?(?=$|[\s'\"?#;&|)])")
_RULESETS = re.compile(r"(?:^|/)rulesets(?=/|$|[\s'\"?#;&|)])")
_GRAPHQL_RULESET = re.compile(r"(?:create|update|delete)RepositoryRuleset")
_GRAPHQL_REPO_DELETE = re.compile(r"\bdeleteRepository\b")
_WRITE_TEXT = re.compile(
    _METHOD_TEXT + r"(?i:POST|PUT|PATCH)\b"
    r"|\s-i?[fF](?:\s|=|\w+=)|\s--(?:field|raw-field|input)(?:\s|=)"
)
_BODY_FLAGS = ("raw-field", "field", "input")
ADMIN_MERGE = ("merge_admin", "merge")
# Approvals. A comment holding these words is obeyed as its author's own approval or resolve.
_CLAUDE_COMMAND = re.compile(r"@claude\s+(?:approve|approvals\s+resolve)\b", re.IGNORECASE)
_POSTING_COMMANDS = frozenset(
    (kind, verb) for kind in ("pr", "issue") for verb in ("comment", "review", "close", "reopen")
)
_PATH_END = r"(?=$|[\s'\"?#;&|)])"
_REVIEW_PATH = re.compile(r"/(?:pulls/[^/\s'\"]+/reviews|reviews/[^/\s'\"]+/events)" + _PATH_END)
_DISMISS_PATH = re.compile(r"/reviews/[^/\s'\"]+/dismissals" + _PATH_END)
_COMMENT_PATH = re.compile(r"/(?:comments|reviews|replies|events)" + _PATH_END)
# The exact names: addPullRequestReviewThread and the like only reply.
_GRAPHQL_REVIEW = re.compile(r"\b(?:add|submit)PullRequestReview\b")
_GRAPHQL_DISMISS = re.compile(r"\bdismissPullRequestReview\b")
_GRAPHQL_COMMENT = re.compile(r"\badd(?:Comment|PullRequestReview\w*)\b")
# `event=APPROVE`, `event: APPROVE`, `"event":"APPROVE"`, also with escaped quotes. Not `$event:`,
# which declares a GraphQL variable.
_EVENT = re.compile(r"(?<![\w$])event[\\\"']*\s*[:=]\s*[\\\"']*([^\s,;&|\\\"'})]*)")
_OTHER_EVENTS = frozenset({"COMMENT", "REQUEST_CHANGES", "DISMISS"})
_JSON_EVENT = re.compile(r"\"event\\*\"\s*:")
# An escaped quote opens nothing; reading it first also keeps this linear.
_QUOTED = re.compile(r"\\.|'[^']*'|\"(?:\\.|[^\"\\])*\"", re.DOTALL)
_FALSE = frozenset({"0", "f", "F", "false", "FALSE", "False"})  # as gh's flag parser reads it
_PR_WORD = re.compile(r"(?<![\w-])pr\s")
_PR_OR_ISSUE_WORD = re.compile(r"(?<![\w-])(?:pr|issue)\s")
_REVIEW_WORD = re.compile(r"(?<![\w-])review(?![\w-])")
_POSTING_WORD = re.compile(r"(?<![\w-])(?:comment|review|close|reopen)(?![\w-])")
_APPROVE_FLAG = re.compile(
    r"(?<![\w-])(?:--approve(?!=(?:0|[fF]|false|FALSE|False)(?!\w))(?![\w-])|-[cr]*a(?=$|[\s'\"=)`bFR]))"
)
_REPO = re.compile(
    r"^(?:https?://)?(?:github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)


@dataclass(frozen=True)
class GatedAction:
    kind: str  # merges: gh_pr_merge | gh_api_merge | merge_text | mcp_merge; v2: see find()
    plain: bool
    argv: tuple[str, ...] = ()
    github_repo: str | None = None  # the target, when the call names it
    classes: tuple[str, ...] = ("merge",)  # policy.GATE_CLASSES; the first is logged

    @property
    def coverable(self) -> bool:
        """Only a plain merge can be covered by a standing rule."""
        return self.plain and self.classes == ("merge",)

    def as_action(self) -> dict[str, Any]:
        return {"kind": self.kind, "argv": list(self.argv), "github_repo": self.github_repo}


def _repo(value: str) -> str | None:
    m = _REPO.match(value)
    return f"{m.group(1)}/{m.group(2)}".lower() if m else None


@dataclass(frozen=True)
class _Call:
    """A gh call's arguments, read the way gh reads them (spf13/pflag)."""

    positional: tuple[str, ...]
    flags: tuple[tuple[str, str | None], ...]  # (long name, value)
    known: bool  # every flag is one we know, so nothing was misread

    def values(self, name: str) -> list[str]:
        return [v or "" for n, v in self.flags if n == name]

    def has(self, *names: str) -> bool:
        return any(n in names for n, _ in self.flags)


def _read(args: tuple[str, ...]) -> _Call:
    positional: list[str] = []
    flags: list[tuple[str, str | None]] = []
    known = True
    rest = iter(args)
    for arg in rest:
        if arg == "--":
            positional += rest
        elif arg.startswith("--"):
            name, eq, value = arg[2:].partition("=")
            known = known and name in _LONG_VALUE | _LONG_BOOL
            if eq:
                flags.append((name, value))
            else:
                flags.append((name, next(rest, None) if name in _LONG_VALUE else None))
        elif arg.startswith("-") and arg != "-":
            # Letters can be grouped (`-sR o/n`, `-iX DELETE`); the first that takes a value
            # gets the rest of the word (`-Ro/n`, `-R=o/n`), or else the next word.
            letters = arg[1:]
            while letters:
                letter, letters = letters[0], letters[1:]
                if letter in _SHORT_VALUE:
                    value = letters.removeprefix("=") if letters else next(rest, None)
                    flags.append((_SHORT_VALUE[letter], value))
                    break
                flags.append((letter, None))
                known = known and letter in _SHORT_BOOL
        else:
            positional.append(arg)
    return _Call(tuple(positional), tuple(flags), known)


def _from_plain(words: tuple[str, ...]) -> GatedAction | None:
    if not words or words[0] != "gh":
        return None
    call = _read(words[1:])
    # On another GitHub host, the owner/name a rule names is not the same repo.
    readable = call.known and not call.has("hostname")
    command = call.positional[:2]
    if command == ("pr", "merge"):
        return _pr_merge(words, call, readable)
    if command == ("repo", "delete"):
        target = _repo(call.positional[2]) if len(call.positional) > 2 else None
        return GatedAction("gh_repo_delete", False, words, target, ("repo_delete",))
    if command[:1] == ("api",):
        return _api(words, call, readable)
    approves = command == ("pr", "review") and any(
        name in ("approve", "a") and value not in _FALSE for name, value in call.flags
    )
    if approves or (command in _POSTING_COMMANDS and _says_claude_command(words)):
        return GatedAction(f"gh_{command[0]}_{command[1]}", False, words, None, ("pr_approve",))
    return None


def _pr_merge(words: tuple[str, ...], call: _Call, readable: bool) -> GatedAction:
    flags = call.values("repo")
    repo = _repo(flags[0]) if len(flags) == 1 else None  # given twice, gh uses the last one
    if flags and repo is None:
        readable = False  # it names a target we can't read; that isn't "no target"
    if call.has("admin"):
        return GatedAction("gh_pr_merge", False, words, repo, ADMIN_MERGE)
    for target in call.positional[2:]:
        # A PR URL names its own repo (`gh pr merge https://github.com/o/n/pull/5`).
        m = _PR_URL.match(target)
        if m:
            repo = f"{m.group(1)}/{m.group(2)}".lower()
        elif "/" in target or ":" in target:
            readable = False
    if len(call.positional) > 3:
        readable = False
    return GatedAction("gh_pr_merge", readable, words, repo if readable else None)


def _api(words: tuple[str, ...], call: _Call, readable: bool) -> GatedAction | None:
    raw = call.positional[1] if len(call.positional) > 1 else ""
    endpoint = unquote(raw)
    write = _api_write(words, call, endpoint)
    if endpoint == "graphql":
        merges = any(_GRAPHQL_MERGE.search(w) for w in words)
    else:
        merges = bool(_MERGE_PATH.search(endpoint)) or any(_MERGE_PATH.search(w) for w in words)
    if not merges:
        return write
    if write is not None:
        return GatedAction("gh_api_merge", False, words, None, ("merge", *write.classes))
    # Plain only if the endpoint is a merge and nothing else (no query, no placeholder), and
    # no other argument names one: that would be a decoy.
    m = _MERGE_ENDPOINT.fullmatch(raw)
    named = sum(1 for w in words if _MERGE_PATH.search(w))
    if readable and m and named == 1 and _method(call) in ("PUT", "POST"):
        return GatedAction("gh_api_merge", True, words, f"{m.group(1)}/{m.group(2)}".lower())
    return GatedAction("gh_api_merge", False, words, None)


def _api_write(words: tuple[str, ...], call: _Call, endpoint: str) -> GatedAction | None:
    """A ``gh api`` delete, ruleset write or approval (never plain), or None for the rest."""
    if endpoint == "graphql":
        classes = ("repo_delete",) if any(_GRAPHQL_REPO_DELETE.search(w) for w in words) else ()
        if any(_GRAPHQL_RULESET.search(w) for w in words):
            classes += ("ruleset_write",)
        if _graphql_approves(" ".join(words)):
            classes += ("pr_approve",)
        return GatedAction("gh_api_graphql", False, words, None, classes) if classes else None
    method = _method(call) or ("POST" if call.has(*_BODY_FLAGS) else "GET")
    rulesets = bool(_RULESETS.search(endpoint))
    if method == "DELETE":
        first = ("repo_delete",) if _REPO_ROOT.search(endpoint) else ()
        first += ("ruleset_write",) if rulesets else ()
        return GatedAction("gh_api_delete", False, words, None, (*first, "api_delete"))
    if rulesets and method in ("POST", "PUT", "PATCH"):
        return GatedAction("gh_api_ruleset", False, words, None, ("ruleset_write",))
    # Only the field itself: a review's body may well say "event: click".
    fields = (*call.values("raw-field"), *call.values("field"))
    events = [f for f in fields if f.startswith("event=")]
    if method in ("POST", "PUT", "PATCH") and (
        _DISMISS_PATH.search(endpoint)
        or (_COMMENT_PATH.search(endpoint) and _says_claude_command(words))
        or (
            _REVIEW_PATH.search(endpoint)
            and (call.has("input") or _event_approves(" ".join(events)))
        )
    ):
        return GatedAction("gh_api_review", False, words, None, ("pr_approve",))
    return None


def _says_claude_command(words: tuple[str, ...]) -> bool:
    return any(_CLAUDE_COMMAND.search(w) for w in words)


def _event_approves(text: str) -> bool:
    """Whether an event the text shows is, or could be, an approval."""
    return any(e.upper() not in _OTHER_EVENTS for e in _EVENT.findall(text))


def _graphql_approves(text: str) -> bool:
    if _GRAPHQL_DISMISS.search(text):
        return True
    if _GRAPHQL_COMMENT.search(text) and _CLAUDE_COMMAND.search(text):
        return True
    if not _GRAPHQL_REVIEW.search(text):
        return False
    events = {e.upper() for e in _EVENT.findall(text)}
    if len(events) > 1:  # `event:$event` is a GraphQL variable; its value is given elsewhere
        events.discard("$EVENT")
    return not events <= _OTHER_EVENTS or not events


def _method(call: _Call) -> str | None:
    given = call.values("method")
    return given[-1].upper() if given else None  # gh uses the last one


def _followed_by(command: str, word: str, then: re.Pattern[str]) -> bool:
    """Whether one command in the text has ``word`` and, after it, a match of ``then``."""
    first = re.compile(rf"\b{word}\b")
    for part in _SEPARATOR.split(command):
        m = first.search(part)
        if m and then.search(part, m.end()):
            return True
    return False


def find(tool_name: str, input_data: Any) -> GatedAction | None:
    """The gated action this call performs, or None."""
    if not isinstance(tool_name, str):
        return None
    if tool_name.startswith("mcp__") and "merge_pull_request" in tool_name:
        return GatedAction("mcp_merge", False)
    if tool_name.startswith("mcp__") and "delete_repo" in tool_name:
        return GatedAction("mcp_repo_delete", False, classes=("repo_delete",))
    if tool_name.startswith("mcp__") and _mcp_approves(tool_name.lower(), input_data):
        return GatedAction("mcp_review", False, classes=("pr_approve",))
    if tool_name != "Bash" or not isinstance(input_data, dict):
        return None
    written = input_data.get("command")
    if not isinstance(written, str):
        return None
    command = written.replace("\\\n", "")  # the shell joins continued lines
    if not _GATED_TEXT.search(unquote(command)):
        return None
    parsed = _argv.parse(command)
    if (
        parsed is not None
        and not parsed.cd_targets
        and not parsed.sources
        and len(parsed.stages) == 1
    ):
        stage = parsed.stages[0].argv
        if stage and stage[0] == "gh":
            # A plain gh call: its argv decides; the text fallback is for everything else.
            action = _from_plain(stage)
            if action is not None and command != written:
                return replace(action, plain=False)
            return action
    # Not one plain gh call: every matcher runs and the classes are combined, so a delete or
    # ruleset write can't hide behind a merge in the same command (the tightest mode wins).
    kind = None
    classes: list[str] = []
    if _followed_by(command, "pr", re.compile(r"\bmerge\b")):
        kind = "gh_pr_merge"
        classes += ADMIN_MERGE if _ADMIN.search(command) else ("merge",)
    elif _GRAPHQL_MERGE.search(command) or _MERGE_PATH.search(command):
        kind = "merge_text"
        classes.append("merge")
    write_kind, write_classes = _write_text(command)
    kind = kind or write_kind
    classes += write_classes
    for stage in parsed.stages if parsed is not None else ():
        action = _from_plain(stage.argv)
        if action is not None:
            kind = kind or action.kind
            classes += action.classes
    if not classes:
        return None
    return GatedAction(kind or "text", False, classes=tuple(dict.fromkeys(classes)))


def _mcp_approves(name: str, given: Any) -> bool:
    if "review" in name and "dismiss" in name:
        return True
    if not isinstance(given, dict):
        return False
    event, body = given.get("event"), given.get("body")
    if "review" in name and isinstance(event, str) and event.strip().upper() == "APPROVE":
        return True
    posts = "review" in name or "comment" in name
    return posts and isinstance(body, str) and bool(_CLAUDE_COMMAND.search(body))


def _in_order(command: str, *patterns: re.Pattern[str]) -> bool:
    """Whether one command in the text matches each pattern, one after the other.

    Read twice: as written (`bash -c '…'` runs its text), and without quoted text, where a
    separator inside a message doesn't end the command.
    """
    for text in (command, _QUOTED.sub(" _ ", command)):
        for part in _SEPARATOR.split(text):
            end = 0
            for pattern in patterns:
                m = pattern.search(part, end)
                if m is None:
                    break
                end = m.end()
            else:
                return True
    return False


def _approve_text(command: str) -> bool:
    """An approval in a command that is not one plain gh call."""
    if _in_order(command, _PR_WORD, _REVIEW_WORD, _APPROVE_FLAG):
        return True
    if "graphql" in command and _graphql_approves(command):
        return True
    says = bool(_CLAUDE_COMMAND.search(command))
    if says and _in_order(command, _PR_OR_ISSUE_WORD, _POSTING_WORD):
        return True
    curl_body = _followed_by(command, "curl", _CURL_BODY)
    if not curl_body and not _WRITE_TEXT.search(command):
        return False
    if _DISMISS_PATH.search(command) or (says and _COMMENT_PATH.search(command)):
        return True
    if not _REVIEW_PATH.search(command):
        return False
    # With --input, gh puts `-f event=…` in the URL, so only JSON shows what the body says.
    unseen = (curl_body or "--input" in command) and not _JSON_EVENT.search(command)
    return unseen or _event_approves(command)


def _write_text(command: str) -> tuple[str | None, list[str]]:
    """Deletes, ruleset writes and approvals in a command that is not one plain gh call."""
    kind = None
    classes: list[str] = []
    if _REPO_DELETE_TEXT.search(command) or _GRAPHQL_REPO_DELETE.search(command):
        kind = "delete_text"
        classes.append("repo_delete")
    rulesets = bool(_RULESETS.search(command))
    if _GRAPHQL_RULESET.search(command) or (
        rulesets and (_WRITE_TEXT.search(command) or _followed_by(command, "curl", _CURL_BODY))
    ):
        kind = kind or "ruleset_text"
        classes.append("ruleset_write")
    if _DELETE_METHOD_TEXT.search(command):
        kind = kind or "delete_text"
        if _REPO_ROOT.search(command):
            classes.append("repo_delete")
        if rulesets:
            classes.append("ruleset_write")
        classes.append("api_delete")
    if _approve_text(command):
        kind = kind or "review_text"
        classes.append("pr_approve")
    return kind, classes
