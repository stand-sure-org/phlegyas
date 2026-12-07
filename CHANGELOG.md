# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **Tier 2 no longer auto-approves access to credential files.** A Read, Grep, Glob, Edit, Write or shell command that names a credential location now falls through to Tier 3 instead of being approved as read-only. Covered: `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/{gh,fnox,sops}`, `~/.kube/config`, `~/.docker/config.json`, keychains, `.env*` (not `.example`/`.sample`/`.template`/`.dist`), `.netrc`/`.npmrc`/`.pypirc`/`.git-credentials`/`.pgpass`, private keys, and `*auth*`/`*token*`/`*secret*`/`*credential*` config files. Previously any Read was approved whatever its path, and the sensitive-file list only gated writes.
- User `sensitive_files` in `safe-patterns.json` now also gate reads, searches and shell commands.

### Changed

- **CI moved to stand-sure-org's Oui-DELIVER:** builds and merge-checks use the shared uv workflows (`build-python-dist-uv`, `merge-checks-python-uv`); auto-pr, stale-run cancellation and Claude review point at stand-sure-org instead of innago-property-management
- **PyPI publishing from stand-sure-org:** `build-publish.yml` replaces `publish.yml`; the version comes from the release tag and is stamped into `pyproject.toml` at build time
- **Static version in `pyproject.toml`** (was dynamic from `phlegyas/__init__.py`); `__version__` now comes from package metadata, and `scripts/release-runtime.sh` reads `pyproject.toml` (falling back to the old `__init__.py` literal for older commits)
- **Packaging metadata:** PEP 639 licence expression, project URLs point at stand-sure-org, and the sdist is limited to the package, tests and docs
- Dependencies locked in `uv.lock`; dev tools also declared as a PEP 735 `dev` group (the `.[dev]` extra remains for pip)

### Removed

- `requirements-ci.txt` (only fed the old pip-based merge-checks)

## [0.3.0] - 2026-03-27

### Added

- **Tier 2.5: Script trust store (TOFU):** Human-trusted scripts auto-approved via SHA-256 content hashing with `phlegyas-trust` CLI
- **Supervisor delegation:** `supervisor_approve` MCP tool for supervisor agents to approve/deny/escalate pending requests within workflow policy constraints
- **`poll_approval` MCP tool:** Agent-oriented polling to check resolution status of pending approval requests
- **File queue for pending approvals:** JSON files written to `~/.claude/pending-approvals/` for cross-session visibility and external tool integration (Pharos)
- **macOS system notifications:** `osascript`-based notifications when pending approvals are created (darwin only, configurable via `PHLEGYAS_NOTIFY_MACOS`)
- **User-configurable safe patterns:** `SafePatternStore` loads project/user patterns from `~/.claude/safe-patterns.json` to augment built-in Tier 2 defaults
- **Prompt injection hardening:** System/user prompt separation, random delimiters, input truncation, confidence caps, structured `tool_use` output, Tier 1 post-hoc re-check (52 tests)
- **Supervisor policy enforcement:** Workflow-scoped delegation with confidence floor, Tier 1 override protection, and recursion guard

### Changed

- **StrEnums for Decision/Category:** Replaced string literals with `Decision` and `Category` StrEnums for type safety
- **ApproverState encapsulation:** Centralized mutable server state (pending approvals, cache, audit log) into `ApproverState` dataclass
- MCP server now exposes seven tools (added `poll_approval` and `supervisor_approve`)
- 575 tests (100% passing)

## [0.2.0] - 2026-03-18

### Added

- **Slack human escalation:** When Tier 3 returns `ask_user` and Slack is configured, phlegyas escalates via interactive Approve/Deny buttons in Slack
  - `permissions__approve`: blocks waiting for button response
  - `validate_operation`: fire-and-forget notification with `request_id`
  - Auto-detect: starts if `SLACK_BOT_TOKEN` set, silently disabled otherwise
  - Thread-safe Future resolution with per-request event loop capture
  - Auto-deny on timeout (default 300s, configurable)
  - Audit labels: `tier3_slack_approved`, `tier3_slack_denied`
- **PreToolUse hook guardrail:** `phlegyas-guardrail.py` for Claude Code hooks — fast Tier 1+2 evaluation without MCP overhead, ideal for supervised agent workflows
- **README:** Hook setup guide, Slack configuration, Hook vs MCP comparison table

### Removed

- Legacy `approver.py` FastMCP server (dead code)
- `fastmcp` dependency

### Changed

- Version now sourced dynamically from `phlegyas/__init__.py` via hatchling (single source of truth)
- 334 tests (100% passing)

## [0.1.1] - 2026-03-16

### Fixed

- Fix PyPI publish workflow: use commit SHA instead of annotated tag SHA for Docker-based action

## [0.1.0] - 2026-03-16 [YANKED]

### Added

- **Tier 1:** Dangerous pattern detection — instant denial via regex matching for destructive operations, production patterns, credential exposure, and dangerous git commands
- **Tier 2:** Safe operation auto-approval — instant approval for read-only tools, safe bash commands (git, test, lint, build, info), and safe directories
- **Tier 2 (User-configurable):** `SafePatternStore` loads custom safe patterns from `~/.claude/safe-patterns.json` — augments built-in defaults, never replaces them
- **Tier 2.5:** Script trust store (TOFU model) — trust scripts once via `phlegyas-trust` CLI, auto-approve on SHA-256 hash match
- **Tier 3:** AI evaluation via Claude (Haiku/Sonnet) for ambiguous cases with confidence thresholds
- **Prompt injection hardening:** System/user prompt separation, random delimiters, input truncation, confidence caps, structured tool_use output, Tier 1 post-hoc re-check
- MCP server with five tools: `permissions__approve`, `validate_operation`, `submit_approval`, `get_pending_approvals`, `get_approval_stats`
- JSONL audit logging with credential masking
- 299 tests (100% passing)

[0.3.0]: https://github.com/innago-property-management/phlegyas/releases/tag/0.3.0
[0.2.0]: https://github.com/innago-property-management/phlegyas/releases/tag/0.2.0
[0.1.1]: https://github.com/innago-property-management/phlegyas/releases/tag/0.1.1
[0.1.0]: https://github.com/innago-property-management/phlegyas/releases/tag/0.1.0
