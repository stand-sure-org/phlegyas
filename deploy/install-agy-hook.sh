#!/bin/bash
# Install the phlegyas PreToolUse hook for agy (Antigravity CLI).
#
#   deploy/install-agy-hook.sh [--dry-run] [--remove-gemini-cli-hook]
#
# Adds (or replaces) the named hook "phlegyas" from deploy/agy-hooks.json in
# agy's global hooks file, ~/.gemini/config/hooks.json (override with AGY_HOOKS_FILE).
# Other named hooks in that file are kept. A timestamped backup is written
# first, and the file's permissions are preserved.
#
# The hook runs the pinned runtime, so release one that contains
# phlegyas.agy_guard first (scripts/release-runtime.sh <ref>).
#
# --remove-gemini-cli-hook also removes the BeforeTool entry that runs
#   ~/.gemini/hooks/day2_posture_v2.py from ~/.gemini/settings.json (backed up
#   first). That hook is for Gemini CLI, which agy does not read.
#
# This is run by a human. An agent should not run it.
#
# Requires macOS: it preserves file modes with BSD `stat -f %Lp`.
set -euo pipefail

die() { echo "install-agy-hook: $*" >&2; exit 1; }

dry_run=0
remove_gemini=0
for arg in "$@"; do
    case "$arg" in
        --dry-run) dry_run=1 ;;
        --remove-gemini-cli-hook) remove_gemini=1 ;;
        *) die "unknown argument: $arg" ;;
    esac
done

command -v jq >/dev/null || die "jq is required"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
snippet="$here/agy-hooks.json"
hooks="${AGY_HOOKS_FILE:-$HOME/.gemini/config/hooks.json}"
runtime="/Library/Application Support/Phlegyas/runtime/current/bin/python"
stamp="$(date +%Y%m%d%H%M%S)"

[ -f "$snippet" ] || die "missing $snippet"
[ -x "$runtime" ] || die "no guard runtime at $runtime; build it with scripts/release-runtime.sh and install it with the root-owned install-runtime.sh first"
"$runtime" -I -m phlegyas.agy_guard --self-test \
    || die "the current runtime has no working phlegyas.agy_guard; release a newer ref"

if [ -f "$hooks" ]; then
    jq -e 'type == "object"' "$hooks" >/dev/null || die "$hooks is not a JSON object"
    current="$hooks"
else
    current=/dev/null
fi

merged="$(jq -s '(.[0] // {}) + .[1]' "$current" "$snippet")"

if [ "$dry_run" = 1 ]; then
    echo "would write $hooks:"
    echo "$merged"
else
    mkdir -p "$(dirname "$hooks")"
    if [ -f "$hooks" ]; then
        cp -p "$hooks" "$hooks.bak-$stamp"
        echo "backup: $hooks.bak-$stamp"
    fi
    tmp="$(mktemp "$hooks.XXXXXX")"
    printf '%s\n' "$merged" > "$tmp"
    if [ -f "$hooks" ]; then chmod "$(stat -f %Lp "$hooks")" "$tmp"; else chmod 600 "$tmp"; fi
    mv "$tmp" "$hooks"
    echo "installed: named hook \"phlegyas\" in $hooks"
fi

if [ "$remove_gemini" = 1 ]; then
    gsettings="$HOME/.gemini/settings.json"
    [ -f "$gsettings" ] || die "no $gsettings"
    cleaned="$(jq '
        if .hooks.BeforeTool then
            .hooks.BeforeTool |= map(select(([.hooks[]?.command // ""] | map(test("day2_posture")) | any) | not))
            | if (.hooks.BeforeTool | length) == 0 then del(.hooks.BeforeTool) else . end
        else . end' "$gsettings")"
    if [ "$dry_run" = 1 ]; then
        echo "would write $gsettings:"
        echo "$cleaned"
    else
        cp -p "$gsettings" "$gsettings.bak-$stamp"
        tmp="$(mktemp "$gsettings.XXXXXX")"
        printf '%s\n' "$cleaned" > "$tmp"
        chmod "$(stat -f %Lp "$gsettings")" "$tmp"
        mv "$tmp" "$gsettings"
        echo "removed the day2_posture BeforeTool hook from $gsettings (backup: $gsettings.bak-$stamp)"
    fi
fi
