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

# fnox resolves fnox.toml from the working directory; .env is found here too.
cd "$SCRIPT_DIR"

if [ -x "$FNOX" ]; then
    exec "$FNOX" exec -- "$SERVER"
fi
exec "$SERVER"
