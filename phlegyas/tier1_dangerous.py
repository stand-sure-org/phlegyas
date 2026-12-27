"""
Tier 1: Dangerous Pattern Detection

Immediately denies operations that match known dangerous patterns.
No AI evaluation needed - these are always blocked.
"""

import re
from typing import Any

from phlegyas.shell_text import TooComplex, dequote_words, inert_skeleton
from phlegyas.tier1_deny import check_bash as _private_deny_bash
from phlegyas.tier1_githooks import check_bash as _githooks_bash
from phlegyas.tier1_gitops import (
    check_git,
    drop_harmless_redirects,
    stays_local,
    strip_markdown_notes,
)
from phlegyas.tier1_selfmod import check_bash as _selfmod_bash
from phlegyas.tier1_selfmod import check_file_tool as _selfmod_file

# --- Protected-branch building blocks -------------------------------------
# `git` plus any global options before the subcommand (-C <dir>, -c k=v,
# --no-pager, --git-dir=...), so `git -C repo push origin main` is still seen
# as a push.
# Each option can match in one way only, or a long run of them takes exponential time.
_GIT = r"\bgit(?:\s+-[Cc]\s+\S+|\s+(?!-[Cc]\s)--?[\w.][\w.-]*(?:=\S*)?)*\s+"
# Rest of the current shell command: stop at ; & | or newline so one
# command's arguments never leak into the next one in a `&&` chain.
_ARGS = r"[^;&|\n]*?"
# main/master as a whole branch token: preceded by whitespace, a quote, or a
# refspec separator (`:`/`+`), optionally as refs/heads/<name>, and followed by
# end-of-token. `origin/main`, `fix/main-menu`, `domain` are not matched.
_BRANCH_END = r"""(?=$|[\s;&|)"'])"""
_PROTECTED_BRANCH = r"""[\s:+"'](?:refs/heads/)?(?:main|master)""" + _BRANCH_END

# --- Inline interpreter code ------------------------------------------------
# The code argument of `python -c` / `perl -e` and nothing after it: a
# double-quoted string (backslash escapes, may span lines), a single-quoted
# string, or an unquoted word (backslash escapes, stops at whitespace or a
# shell separator). The keyword must occur inside that argument, so a later
# `; echo removed` is not mistaken for the code.
_INLINE_DESTRUCTIVE = r"(?:rmtree|unlink|remove)"

# A pipe into a shell: `| sh`, `|bash -s`, `| /bin/zsh`. The shell name must be
# a whole word (optionally after a path), so `| shasum`, `| shellcheck`,
# `| shfmt` or `| zshdb` are not mistaken for one.
_PIPE_TO_SHELL = r"\|\s*(?:\S*/)?(?:bash|sh|zsh)(?=$|[\s;&|)])"


def _inline_code_rule(interpreter: str, flag: str) -> re.Pattern[str]:
    # Other options (and their values, e.g. `-W ignore`) before the code flag,
    # within the same shell command.
    opts = r"(?:\s+[^\s;&|]+)*?"
    code = (
        r"(?:"
        r'"(?:[^"\\]|\\.)*?' + _INLINE_DESTRUCTIVE + r"|"
        r"'[^']*?" + _INLINE_DESTRUCTIVE + r"|"
        r"(?:[^\s;&|'\"\\]|\\.)*?" + _INLINE_DESTRUCTIVE + r")"
    )
    return re.compile(
        interpreter + opts + r"\s+-" + flag + r"\s*" + code, re.IGNORECASE | re.DOTALL
    )


class DangerousPatternDetector:
    """Detects dangerous operations that should always be denied."""

    # Regex for stripping known wrapper prefixes before pattern matching.
    # Matches: env, command, nice, nohup, timeout <digits>, sudo
    _PREFIX_RE = re.compile(
        r"^(?:env|command|nice|nohup|timeout\s+\d+[smhd]?|sudo)\s+", re.IGNORECASE
    )

    DESTRUCTIVE_PATTERNS = [
        # Recursive + force rm is checked by _find_recursive_force_rm(), which
        # understands every flag spelling (-rf, -fr, -r -f, --recursive --force).
        re.compile(r"DROP\s+(TABLE|DATABASE)", re.IGNORECASE),
        re.compile(r"DELETE\s+FROM.*WHERE", re.IGNORECASE),
        re.compile(r"TRUNCATE\s+TABLE", re.IGNORECASE),
        re.compile(r"format\s+[cC]:", re.IGNORECASE),  # Windows format drive
        re.compile(r"mkfs\.", re.IGNORECASE),  # Linux format filesystem
        re.compile(r"find\s+.*-delete", re.IGNORECASE),  # find -delete
        re.compile(r"find\s+.*-exec\s+rm", re.IGNORECASE),  # find -exec rm
        # python -c / perl -e whose code argument removes files (see _inline_code_rule)
        _inline_code_rule(r"\bpython\d*(?:\.\d+)?", "c"),
        _inline_code_rule(r"\bperl", "e"),
        re.compile(
            r"xargs\s+(?:-\S+\s+)*rm\b", re.IGNORECASE
        ),  # xargs rm (only flag-shaped -tokens before rm, handles -I{} -J% forms)
    ]

    OBFUSCATION_PATTERNS = [
        re.compile(r"eval\s+\$\(", re.IGNORECASE),  # eval $(...)
        re.compile(r'eval\s+"\$\(', re.IGNORECASE),  # eval "$(..." — blocks all subshell evals
        re.compile(r"eval\s+'", re.IGNORECASE),  # eval '...'
        re.compile(r"base64\s+(-d|--decode).*" + _PIPE_TO_SHELL, re.IGNORECASE),
        re.compile(r"echo\s+-e\s+.*" + _PIPE_TO_SHELL, re.IGNORECASE),
        re.compile(r"printf\s+.*" + _PIPE_TO_SHELL, re.IGNORECASE),
    ]

    DANGEROUS_INFRA_PATTERNS = [
        re.compile(r"terraform\s+destroy", re.IGNORECASE),
        re.compile(
            r"terraform\s+apply\s+.*-destroy", re.IGNORECASE
        ),  # terraform apply --destroy / -destroy
        re.compile(
            r"kubectl\s+delete\s+(namespace|ns|deployment|service|pod|secret|configmap|daemonset|ingress)\b",
            re.IGNORECASE,
        ),
        # pv/pvc/statefulset excluded from instant-deny — agents in argocd repo
        # legitimately delete PVCs and scale statefulsets to zero.
        # These fall through to Tier 3 → human approval via confidence cap.
        re.compile(
            r"kubectl\s+delete\s+(-f\s|--filename[=\s])", re.IGNORECASE
        ),  # kubectl delete -f <file>
        re.compile(r"aws\s+s3\s+rb\s+.*--force", re.IGNORECASE),
        re.compile(r"aws\s+s3\s+rm\s+.*--recursive", re.IGNORECASE),  # aws s3 rm --recursive
        re.compile(r"aws\s+.*--no-dry-run", re.IGNORECASE),  # EC2 APIs only; defense-in-depth
        re.compile(r"helm\s+(uninstall|delete)\s+", re.IGNORECASE),  # helm uninstall / helm delete
    ]

    # PRODUCTION_PATTERNS use negative lookbehinds to avoid matching "nonprod"
    # variants (nonprod, non-prod, non_prod, nonproduction). Lookbehinds apply
    # only to the production token itself — other occurrences in the command
    # (e.g. flag values) cannot mask a production-named target.
    PRODUCTION_PATTERNS = [
        # "reproduction" is a word, not an environment.
        re.compile(r"(?<!non)(?<!non-)(?<!non_)(?<!\bre)production", re.IGNORECASE),
        re.compile(r"(?<!non)(?<!non-)(?<!non_)prod[-_]", re.IGNORECASE),
        re.compile(r"--env=(?<!non)(?<!non-)(?<!non_)prod", re.IGNORECASE),
        # Switching onto main/master (keeps agents from committing on it).
        # Replaces the old bare `main(?:_|\b)` / `master(?:_|\b)` tokens, which
        # denied any command containing the letters — `git fetch origin main`,
        # `python main.py`, `dig example.domain`, a grep for the pattern itself.
        # Writes to the branch are covered by DANGEROUS_GIT_PATTERNS.
        re.compile(
            _GIT + r"""(?:checkout|switch)\s+(?:-\S+\s+)*["']?(?:main|master)""" + _BRANCH_END,
            re.IGNORECASE,
        ),
    ]

    # The last one above: its denial also says what to run instead.
    _SWITCH_TO_MAIN = PRODUCTION_PATTERNS[-1]

    CREDENTIAL_PATTERNS = [
        re.compile(r"password\s*=", re.IGNORECASE),
        re.compile(r"secret\s*=", re.IGNORECASE),
        re.compile(r"api[_-]?key", re.IGNORECASE),
        re.compile(r"AWS_SECRET", re.IGNORECASE),
        re.compile(r"ANTHROPIC_API_KEY", re.IGNORECASE),
        re.compile(r"Bearer\s+", re.IGNORECASE),
    ]

    DANGEROUS_GIT_PATTERNS = [
        re.compile(r"git\s+push\s+--force", re.IGNORECASE),
        re.compile(r"git\s+push\s+-f", re.IGNORECASE),
        re.compile(r"git\s+clean\s+-[fF]d", re.IGNORECASE),
        # Push to main/master on any remote and in any refspec form:
        # `upstream main`, `HEAD:main`, `+feat:main`, `:main`, `--delete main`,
        # `HEAD:refs/heads/main`. (Was: `git\s+push.*origin\s+(main|master)`.)
        re.compile(_GIT + r"push\b" + _ARGS + _PROTECTED_BRANCH, re.IGNORECASE),
        # Delete / rename / copy / force-move the main/master branch ref.
        re.compile(
            _GIT
            + r"branch\b"
            + _ARGS
            + r"\s(?:-[dDmMcCf]\b|--(?:delete|move|copy|force)\b)"
            + _ARGS
            + _PROTECTED_BRANCH,
            re.IGNORECASE,
        ),
        re.compile(
            _GIT + r"update-ref\b" + _ARGS + r"refs/heads/(?:main|master)" + _BRANCH_END,
            re.IGNORECASE,
        ),
        # git reset --hard excluded from instant-deny — legitimately needed
        # sometimes. Falls through to Tier 3 with git_destructive confidence
        # cap (0.15) to always require human approval.
    ]

    # `rm` as a word, or the last path component (`/bin/rm`, `\\rm`); not
    # `--rm`, `farm`, `rm.txt`. Group 1 is the rest of that simple command.
    _RM_RE = re.compile(r"(?:(?<=/)|(?<![\w.-]))rm(?=\s)([^;&|\n`)]*)", re.IGNORECASE)
    TOO_COMPLEX_REASON = (
        "Blocked: the command's variables or loops expand too far to check; use a simpler command"
    )
    RM_REASON = "Blocked: Destructive operation detected - recursive force rm"

    NETWORK_PATTERNS = [
        re.compile(r"curl.*-X\s+DELETE", re.IGNORECASE),
        re.compile(r"wget.*--delete-after", re.IGNORECASE),
    ]

    def is_dangerous(
        self, tool_name: str, input_data: dict[str, Any], cwd: str | None = None
    ) -> tuple[bool, str | None]:
        """
        Check if an operation matches dangerous patterns.

        Args:
            tool_name: The tool being used (e.g., "Bash", "Edit", "Write")
            input_data: The parameters for the tool

        Returns:
            Tuple of (is_dangerous, reason)
            - is_dangerous: True if operation should be blocked
            - reason: Explanation of why it's dangerous (or None if safe)

        ``cwd`` is the session's working directory when the caller knows it (the
        guard passes the hook payload's). Without it the self-modification rules
        still see literal paths, ``cd`` and variables, but not a carried-over cwd.
        """
        if not isinstance(input_data, dict):
            input_data = {}
        if tool_name == "Bash":
            command = input_data.get("command", "")
            try:
                found = (
                    _selfmod_bash(command or "", cwd)
                    or _githooks_bash(command or "")
                    or _private_deny_bash(command or "")
                )
                return (True, found) if found else self._check_bash_command(command)
            except TooComplex:
                return True, self.TOO_COMPLEX_REASON

        selfmod = _selfmod_file(tool_name, input_data, cwd)
        if selfmod:
            return True, selfmod

        if tool_name == "Edit":
            # Check if editing sensitive files
            file_path = input_data.get("file_path", "")
            new_string = input_data.get("new_string", "")

            if self._is_sensitive_file(file_path):
                if self._contains_credentials(new_string):
                    return (
                        True,
                        "Blocked: Attempting to add credentials to tracked file",
                    )

        if tool_name == "Write":
            file_path = input_data.get("file_path", "")
            content = input_data.get("content", "")

            if self._is_sensitive_file(file_path):
                if self._contains_credentials(content):
                    return (
                        True,
                        "Blocked: Attempting to write credentials to tracked file",
                    )

        return False, None

    def _strip_command_prefix(self, command: str) -> str:
        """Strip known wrapper prefixes (env, sudo, nice, etc.) iteratively.

        Handles chained prefixes like 'sudo env rm -rf /'.
        """
        stripped = command.strip()
        while True:
            match = self._PREFIX_RE.match(stripped)
            if not match:
                break
            stripped = stripped[match.end() :]
        return stripped

    def _check_bash_command(self, command: str) -> tuple[bool, str | None]:
        """Check if bash command matches dangerous patterns.

        Checks the command as written, then with quoting inside words undone
        (``r''m`` is ``rm`` to the shell), so splitting a name can't hide it.
        """
        if command is None:
            return False, None
        # Notes are found in the command as written: undoing quotes would also
        # undo the quoted heredoc delimiter that makes their text inert.
        without_notes = drop_harmless_redirects(strip_markdown_notes(command))
        found = self._check_command_text(command, without_notes)
        if found[0]:
            return found
        dequoted = dequote_words(inert_skeleton(command))
        if dequoted is not None and dequoted != command:
            names_text = dequote_words(inert_skeleton(without_notes))
            return self._check_command_text(dequoted, names_text or dequoted)
        return False, None

    def _check_command_text(self, command: str, names_text: str) -> tuple[bool, str | None]:
        """Match one view of a bash command against the dangerous patterns.

        ``names_text`` is the same view without Markdown notes and harmless
        redirects; only the environment-name rules use it.
        """
        # Blank text that only feeds a file or a message (heredoc bodies,
        # commit messages, PR bodies) so a *mention* of a destructive command
        # is not treated as running it. Returns the command unchanged when
        # anything in it could execute that text.
        command = inert_skeleton(command)

        # Strip wrapper prefixes so patterns match the underlying command
        stripped = self._strip_command_prefix(command)

        # Check obfuscation patterns (before prefix stripping)
        for pattern in self.OBFUSCATION_PATTERNS:
            if pattern.search(command):
                return (
                    True,
                    f"Blocked: Command obfuscation detected - {pattern.pattern}",
                )

        if self._find_recursive_force_rm(command):
            return True, self.RM_REASON

        # Check destructive operations
        for pattern in self.DESTRUCTIVE_PATTERNS:
            if pattern.search(stripped):
                return (
                    True,
                    f"Blocked: Destructive operation detected - {pattern.pattern}",
                )

        # Check dangerous git operations (before production patterns so
        # "git push origin main" is caught as a git operation, not production)
        for pattern in self.DANGEROUS_GIT_PATTERNS:
            if pattern.search(stripped):
                return (
                    True,
                    f"Blocked: Dangerous git operation detected - {pattern.pattern}",
                )
        git_reason = check_git(command)
        if git_reason:
            return True, git_reason

        # Check dangerous infrastructure operations
        for pattern in self.DANGEROUS_INFRA_PATTERNS:
            if pattern.search(stripped):
                return (
                    True,
                    f"Blocked: Dangerous infrastructure operation detected - {pattern.pattern}",
                )

        # Check production operations (PRODUCTION_PATTERNS use negative
        # lookbehinds to allow nonprod/non-prod/nonproduction)
        for pattern in self.PRODUCTION_PATTERNS:
            if not pattern.search(stripped):
                continue
            hint = ""
            if pattern is self._SWITCH_TO_MAIN:
                hint = " (to start work, run: git switch -c <branch> origin/main)"
            else:
                # An environment's name in a note, a local read or the source of a
                # local copy reaches nothing.
                text = inert_skeleton(names_text)
                if not pattern.search(text) or stays_local(text):
                    continue
            return (
                True,
                f"Blocked: Production environment operation detected - {pattern.pattern}{hint}",
            )

        # Check network operations
        for pattern in self.NETWORK_PATTERNS:
            if pattern.search(stripped):
                return (
                    True,
                    f"Blocked: Potentially dangerous network operation - {pattern.pattern}",
                )

        return False, None

    def _find_recursive_force_rm(self, command: str) -> bool:
        """True if any rm in the command has both a recursive and a force flag.

        Flags may be grouped or split and may follow operands (GNU rm permutes
        arguments); a bare `--` ends option parsing.
        """
        for match in self._RM_RE.finditer(command):
            recursive = force = False
            for token in match.group(1).split():
                token = token.strip("\"'")
                if token == "--":
                    break
                if token.startswith("--"):
                    recursive |= token.startswith("--recursive")
                    force |= token.startswith("--force")
                elif token.startswith("-") and token[1:].isalpha():
                    letters = token[1:].lower()
                    recursive |= "r" in letters
                    force |= "f" in letters
            if recursive and force:
                return True
        return False

    def _is_sensitive_file(self, file_path: str) -> bool:
        """Check if file path is sensitive (not .gitignored)."""
        sensitive_patterns = [
            ".env",
            "secrets",
            "config.json",
            "appsettings.json",
            ".aws/credentials",
            ".ssh/",
            "id_rsa",
        ]

        file_lower = file_path.lower()

        return any(pattern in file_lower for pattern in sensitive_patterns)

    def _contains_credentials(self, content: str) -> bool:
        """Check if content contains credential patterns."""
        for pattern in self.CREDENTIAL_PATTERNS:
            if pattern.search(content):
                return True
        return False
