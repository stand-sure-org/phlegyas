"""Gated actions: calls the guard checks against the ask-gate's standing rules.

v1 gates merges: ``gh pr merge``, ``gh api`` on ``…/pulls/<n>/merge``, any command that names
that endpoint (``curl`` and the like) and MCP tools named ``*merge_pull_request*``. Finding is
deliberately generous (over-matching is safe: it only means asking); a rule can cover only a
**plain** call, the ``gh`` command alone, with no prefix, list, pipe, substitution or variable,
run by its bare name, so what the rule saw is what runs. Design: DESIGN.md section 7.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from phlegyas import argv as _argv

KIND = "merge_own_pr_green"  # the question class a merge is checked against
_MERGE_PATH = re.compile(
    r"(?:^|/)repos/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pulls/[^/\s'\"]+/merge(?:$|[\s'\"?])"
)
# gh flags (pr merge, api) that take a separate value.
_VALUE_FLAGS = frozenset(
    {"-R", "--repo", "-b", "--body", "-F", "--body-file", "-t", "--subject", "-A",
     "--author-email", "--match-head-commit", "-X", "--method", "-f", "--raw-field",
     "--field", "-H", "--header", "--input", "-q", "--jq", "--hostname"}
)  # fmt: skip
_PR_URL = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/\d+/?$")
_MERGE_TEXT = re.compile(r"merge", re.IGNORECASE)  # generous pre-filter; argv decides
_GRAPHQL_MERGE = re.compile(r"mergePullRequest|enablePullRequestAutoMerge")
_PR_MERGE_TEXT = re.compile(r"\bpr\b[^;&|\n]*\bmerge\b")
_REPO = re.compile(
    r"^(?:https?://)?(?:github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)


@dataclass(frozen=True)
class GatedAction:
    kind: str  # "gh_pr_merge" | "gh_api_merge" | "merge_text" | "mcp_merge"
    plain: bool
    argv: tuple[str, ...] = ()
    github_repo: str | None = None  # the target, when the call names it

    def as_action(self) -> dict[str, Any]:
        return {"kind": self.kind, "argv": list(self.argv), "github_repo": self.github_repo}


def _repo(value: str) -> str | None:
    m = _REPO.match(value)
    return f"{m.group(1)}/{m.group(2)}".lower() if m else None


def _repo_flag_count(args: tuple[str, ...]) -> int:
    return sum(1 for a in args if a in ("-R", "--repo") or a.startswith(("--repo=", "-R")))


def _repo_flag(args: tuple[str, ...]) -> str | None:
    for i, a in enumerate(args):
        if a in ("-R", "--repo") and i + 1 < len(args):
            return _repo(args[i + 1])
        if a.startswith("--repo="):
            return _repo(a[len("--repo=") :])
        if a.startswith("-R") and len(a) > 2:
            return _repo(a[2:])
    return None


def _from_plain(words: tuple[str, ...]) -> GatedAction | None:
    if not words or words[0] != "gh":
        return None
    args = words[1:]
    # Another GitHub host: the owner/name a rule names is not the same repo.
    hosted = any(a == "--hostname" or a.startswith("--hostname=") for a in args)
    positional = []
    skip = False
    for a in args:
        if skip:
            skip = False
        elif a in _VALUE_FLAGS:
            skip = True  # its value is not a positional
        elif not a.startswith("-"):
            positional.append(a)
    if hosted and positional[:1] in (["api"], ["pr"]):
        if positional[:2] == ["pr", "merge"] or any(_MERGE_PATH.search(x) for x in args):
            return GatedAction(
                "gh_api_merge" if positional[0] == "api" else "gh_pr_merge", False, words
            )
        return None
    if positional[:2] == ["pr", "merge"]:
        # A PR URL names its own repo (`gh pr merge https://github.com/o/n/pull/5`).
        for a in positional[2:]:
            m = _PR_URL.match(a)
            if m:
                return GatedAction("gh_pr_merge", True, words, f"{m.group(1)}/{m.group(2)}".lower())
            if "/" in a or ":" in a:
                return GatedAction("gh_pr_merge", False, words, None)  # a target we can't read
        if _repo_flag_count(args) > 1:
            return GatedAction("gh_pr_merge", False, words, None)  # gh uses the last one
        return GatedAction("gh_pr_merge", True, words, _repo_flag(args))
    if positional[:2] == ["api", "graphql"] and any(_GRAPHQL_MERGE.search(a) for a in args):
        return GatedAction("gh_api_merge", False, words, None)
    if positional[:1] == ["api"]:
        # Only the endpoint positional counts; a merge path anywhere else (a field or header
        # value) is a decoy, so the call is never plain.
        endpoint = positional[1] if len(positional) > 1 else ""
        m = _MERGE_PATH.search(endpoint)
        elsewhere = sum(1 for a in args if _MERGE_PATH.search(a)) - (1 if m else 0)
        if m:
            if elsewhere == 0 and _method(args) in ("PUT", "POST"):
                return GatedAction(
                    "gh_api_merge", True, words, f"{m.group(1)}/{m.group(2)}".lower()
                )
            return GatedAction("gh_api_merge", False, words, None)
        if elsewhere:
            return GatedAction("gh_api_merge", False, words, None)
    return None


def _method(args: tuple[str, ...]) -> str | None:
    for i, a in enumerate(args):
        if a in ("-X", "--method") and i + 1 < len(args):
            return args[i + 1].upper()
        if a.startswith("--method="):
            return a[len("--method=") :].upper()
        if a.startswith("-X") and len(a) > 2:
            return a[2:].upper()
    return None


def find(tool_name: str, input_data: Any) -> GatedAction | None:
    """The gated action this call performs, or None."""
    if not isinstance(tool_name, str):
        return None
    if tool_name.startswith("mcp__") and "merge_pull_request" in tool_name:
        return GatedAction("mcp_merge", False)
    if tool_name != "Bash" or not isinstance(input_data, dict):
        return None
    command = input_data.get("command")
    if not isinstance(command, str) or not _MERGE_TEXT.search(command):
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
            return _from_plain(stage)
    if _PR_MERGE_TEXT.search(command):
        return GatedAction("gh_pr_merge", False)
    if _GRAPHQL_MERGE.search(command) or re.search(
        r"/pulls/[^/\s'\"]+/merge(?:$|[\s'\"?])", command
    ):
        return GatedAction("merge_text", False)
    return None
