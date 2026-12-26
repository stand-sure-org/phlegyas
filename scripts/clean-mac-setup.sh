#!/bin/bash
# Install the guard with phlegyas-setup on a clean, disposable Mac, as root for real.
#
# Runs every command phlegyas-setup prints, so NEVER run it on a Mac you use: it is for
# .github/workflows/clean-mac-setup.yml. It refuses to run outside GitHub Actions.
set -euo pipefail

[ "${GITHUB_ACTIONS:-}" = true ] || { echo "only for a disposable CI runner" >&2; exit 64; }
[ ! -e "/Library/Application Support/Phlegyas" ] || { echo "not a clean Mac" >&2; exit 1; }

REF=${1:-main}
OUT=$(mktemp -d)
CLAUDE_DIR="/Library/Application Support/ClaudeCode"
DROP_IN="$CLAUDE_DIR/managed-settings.d/50-phlegyas.json"

step() { printf '\n== %s\n' "$*"; }
die() { echo "FAILED: $*" >&2; exit 1; }
setup() { uv run --no-dev --quiet phlegyas-setup "$@"; }

# Run the commands setup printed, one by one, stopping at the first failure.
run_printed() {
    grep -E '^  (sudo|printf) ' "$1" | sed 's/^  //' > "$OUT/commands"
    [ -s "$OUT/commands" ] || die "setup printed no commands"
    while IFS= read -r command; do
        echo "+ $command"
        /bin/bash -c "$command" < /dev/null || return 1
    done < "$OUT/commands"
}

step "Before: --check must fail"
if setup --check; then die "--check passed on a clean Mac"; fi

step "Round 1, with a file swapped after the commands were printed"
setup --ref "$REF" | tee "$OUT/round1"
cp "$HOME/.phlegyas/setup/phlegyas-guard.sh" "$OUT/good"
echo "echo swapped" >> "$HOME/.phlegyas/setup/phlegyas-guard.sh"
if run_printed "$OUT/round1"; then die "a swapped file was installed"; fi
[ ! -e "/Library/Application Support/Phlegyas/libexec/phlegyas-guard.sh" ] || die "the swapped launcher is there"
cp "$OUT/good" "$HOME/.phlegyas/setup/phlegyas-guard.sh"

step "Round 1"
run_printed "$OUT/round1" || die "round 1"

step "Round 2: the settings step"
setup --ref "$REF" --hooks-reviewed | tee "$OUT/round2"
run_printed "$OUT/round2" || die "round 2"

step "After: --check must pass"
setup --check || die "--check"

step "The installed hook command blocks and passes, as Claude Code would run it"
hook=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["hooks"]["PreToolUse"][0]["hooks"][0]["command"])' "$DROP_IN")
probe() {
    local rc=0
    python3 -c 'import json, sys; print(json.dumps({"tool_name": "Bash", "tool_input": {"command": sys.argv[1]}}))' "$1" \
        | /bin/sh -c "$hook" || rc=$?
    [ "$rc" -eq "$2" ] || die "'$1' exited $rc, expected $2"
}
probe "rm -rf /" 2
probe "pwd" 0

step "Does Claude Code combine hooks from the main file and drop-ins?"
# SessionStart hooks run before any model call, so a made-up API key is enough.
marker_settings() {
    python3 -c 'import json, sys; print(json.dumps({"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "/usr/bin/touch " + sys.argv[1]}]}]}}))' "$1"
}
marker_settings "$OUT/main-ran" > "$OUT/main.json"
marker_settings "$OUT/drop-in-ran" > "$OUT/drop.json"
sudo install -m 644 "$OUT/main.json" "$CLAUDE_DIR/managed-settings.json"
sudo install -m 644 "$OUT/drop.json" "$CLAUDE_DIR/managed-settings.d/60-test.json"
ANTHROPIC_API_KEY=not-a-key perl -e 'alarm 60; exec @ARGV' claude -p hello < /dev/null || true
ls "$OUT"
[ -e "$OUT/main-ran" ] || die "inconclusive: the main file's hook didn't run either"
[ -e "$OUT/drop-in-ran" ] || die "Claude Code ignored the drop-in's hook"

step "All good"
