#!/bin/bash
# Start the phlegyas MCP server (approver_mcp) from this checkout's .venv.
#
# Secrets (ANTHROPIC_API_KEY) come from fnox when available, via this repo's
# fnox.toml; otherwise approver_mcp falls back to load_dotenv() and .env.
#
# The PreToolUse guard does NOT use this script; it runs from the pinned
# runtime configured in managed settings (see deploy/README.md).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER="$SCRIPT_DIR/.venv/bin/phlegyas"
FNOX="/opt/homebrew/bin/fnox"

if [ ! -x "$SERVER" ]; then
    echo "phlegyas: $SERVER not found; run: python3 -m venv .venv && .venv/bin/pip install -e ." >&2
    exit 1
fi

# The server treats the folder it runs in as the project (Tier 2 approves writes
# there), so it must run in the caller's folder, never in this checkout. Only
# fnox runs here: it finds its config from the working directory. The server
# finds this checkout's .env by itself.
PROJECT_DIR="$(pwd)"

# The environment the server gets: what it and its libraries read, and nothing
# else. The caller's shell or fnox may hold every secret you have. Names starting
# with PHLEGYAS_ or LC_ are kept too. tests/test_start_mcp_server.py finds the
# names in the server's code and fails if one is missing here.
KEEP="
ANTHROPIC_API_KEY SLACK_BOT_TOKEN SLACK_APP_TOKEN SLACK_APPROVAL_CHANNEL
CLAUDE_MODEL APPROVAL_CONFIDENCE_THRESHOLD DENIAL_CONFIDENCE_THRESHOLD
PROJECT_NAME PROJECT_TYPE CURRENT_TASK
AUDIT_LOG_FILE ENABLE_AUDIT_LOG LOG_LEVEL
CACHE_MAX_SIZE CACHE_TTL_SECONDS ENABLE_APPROVAL_CACHE
PENDING_MAX_SIZE PENDING_TTL_SECONDS
CYGNUS_AGENT_ID CYGNUS_WORKFLOW_ID CLAUDE_CODE_ENTRYPOINT
ANTHROPIC_BASE_URL ANTHROPIC_CUSTOM_HEADERS ANTHROPIC_LOG
HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy
SSL_CERT_FILE SSL_CERT_DIR
PATH HOME USER LOGNAME SHELL PWD TMPDIR LANG LANGUAGE TZ __CF_USER_TEXT_ENCODING
"

# Runs after fnox, which may set AUDIT_LOG_FILE. A relative log path means this
# checkout; otherwise every project would get its own audit.jsonl.
# shellcheck disable=SC2016  # expanded by the inner shell
START='
for name in $(compgen -A function); do unset -f "$name"; done
for name in $(compgen -e); do
    case "$name" in PHLEGYAS_* | LC_*) continue ;; esac
    case " $4 " in *[[:space:]]"$name"[[:space:]]*) continue ;; esac
    unset "$name" 2>/dev/null
done
cd "$1" || exit 1
case "${AUDIT_LOG_FILE:=audit.jsonl}" in
    /*) ;;
    *) AUDIT_LOG_FILE="$2/$AUDIT_LOG_FILE" ;;
esac
export AUDIT_LOG_FILE
exec "$3"
'

cd "$SCRIPT_DIR"

if [ -x "$FNOX" ]; then
    exec "$FNOX" exec -- /bin/bash -c "$START" start-mcp-server "$PROJECT_DIR" "$SCRIPT_DIR" "$SERVER" "$KEEP"
fi
exec /bin/bash -c "$START" start-mcp-server "$PROJECT_DIR" "$SCRIPT_DIR" "$SERVER" "$KEEP"
