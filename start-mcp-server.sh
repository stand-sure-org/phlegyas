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

# Runs after fnox, which may set AUDIT_LOG_FILE. A relative log path means this
# checkout; otherwise every project would get its own audit.jsonl.
# shellcheck disable=SC2016  # expanded by the inner shell
START='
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
    exec "$FNOX" exec -- /bin/bash -c "$START" start-mcp-server "$PROJECT_DIR" "$SCRIPT_DIR" "$SERVER"
fi
exec /bin/bash -c "$START" start-mcp-server "$PROJECT_DIR" "$SCRIPT_DIR" "$SERVER"
