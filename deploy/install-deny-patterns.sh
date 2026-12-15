#!/bin/bash
# Validate, then install the private Tier 1 deny rules (deny-patterns.json).
#
#   sudo "/Library/Application Support/Phlegyas/libexec/install-deny-patterns.sh" FILE
#
# 1. copies FILE into a private folder next to the live file, so what is
#    checked is exactly what is installed
# 2. validates the copy with the installed guard runtime, as `nobody`
#    (python -m phlegyas.tier1_deny --check -); an invalid file is refused and
#    nothing changes
# 3. keeps the live file as deny-patterns.prev.json, but only if the live file
#    is itself valid, so a broken file never becomes the fallback
# 4. renames the copy into place (root:wheel 644), atomically
#
# The guard falls back to deny-patterns.prev.json when the live file is broken,
# and asks on every call when there is no good previous file either.
#
# Run as root, this script must not execute anything a user process can edit.
# Install it once into the root-owned libexec, next to install-runtime.sh:
#
#   sudo install -o root -g wheel -m 755 deploy/install-deny-patterns.sh \
#       "/Library/Application Support/Phlegyas/libexec/"
#
# As root it refuses unless this script and the runtime python, and every
# directory above them, are root-owned and not group- or world-writable.
#
# Env (testing only): PHLEGYAS_BASE overrides the Phlegyas folder. Without root,
# only an overridden folder is accepted, and ownership changes and the drop to
# `nobody` are skipped.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C
umask 077

die() { echo "install-deny-patterns: $*" >&2; exit 1; }

[ $# -eq 1 ] || { echo "usage: sudo $0 FILE" >&2; exit 64; }

DEFAULT_BASE="/Library/Application Support/Phlegyas"
BASE=${PHLEGYAS_BASE:-$DEFAULT_BASE}
LIVE="$BASE/deny-patterns.json"
PREV="$BASE/deny-patterns.prev.json"

AS_ROOT=0
[ "$(id -u)" -eq 0 ] && AS_ROOT=1
if [ "$AS_ROOT" -eq 0 ] && [ "$BASE" = "$DEFAULT_BASE" ]; then
    die "installing into '$DEFAULT_BASE' needs root: run the root-owned copy in .../Phlegyas/libexec with sudo"
fi

# Owned by root and not writable by group or others: the path and every
# directory above it, up to /.
check_root_owned() {
    local p=$1 owner mode
    while :; do
        [ ! -L "$p" ] || die "$p is a symlink; not running as root from it"
        read -r owner mode < <(stat -f '%u %Lp' "$p")
        [ "$owner" = 0 ] || die "$p is not root-owned; not running as root from it"
        [ $((8#$mode & 8#022)) -eq 0 ] || die "$p is group- or world-writable; not running as root from it"
        [ "$p" = / ] && break
        p=$(dirname "$p")
    done
}

[ -d "$BASE" ] || die "$BASE does not exist: install phlegyas first"
RT=$(cd -P "$BASE/runtime/current" 2>/dev/null && pwd -P) \
    || die "no installed guard runtime at $BASE/runtime/current: install one first"
PY="$RT/bin/python"
[ -x "$PY" ] || die "no python in the installed guard runtime ($PY)"
# bin/python is a symlink into the runtime; check and run the real interpreter.
PY=$(realpath "$PY") || die "can't resolve the runtime python ($PY)"
case "$PY" in
    "$RT"/*) ;;
    *) die "the runtime python resolves outside the runtime: $PY" ;;
esac

if [ "$AS_ROOT" -eq 1 ]; then
    check_root_owned "$(cd "$(dirname "$0")" && pwd -P)/$(basename "$0")"
    check_root_owned "$PY"
fi

[ -f "$1" ] || die "not a file: $1"

# Validate a file's contents with the installed runtime, unprivileged. Only an
# explicit "ok: N rules" counts: a runtime without the checker prints nothing.
check() {
    local out
    out=$(check_raw "$1") || return 1
    case "$out" in
        "ok: "*) echo "$out" ;;
        *) echo "the installed runtime can't check deny-patterns files: upgrade it first" >&2; return 1 ;;
    esac
}

check_raw() {
    if [ "$AS_ROOT" -eq 1 ]; then
        /usr/bin/sudo -u nobody /usr/bin/env -i HOME=/var/empty PATH=/usr/bin:/bin \
            "$PY" -I -m phlegyas.tier1_deny --check - <"$1"
    else
        /usr/bin/env -i HOME=/var/empty PATH=/usr/bin:/bin \
            "$PY" -I -m phlegyas.tier1_deny --check - <"$1"
    fi
}

TMP=$(mktemp -d "$BASE/.deny-incoming.XXXXXX")
trap 'rm -rf "$TMP"' EXIT
cat -- "$1" >"$TMP/new.json"

SUMMARY=$(check "$TMP/new.json") || die "refused $1: not installed (the live file is unchanged)"

finish() {  # root:wheel 644, then an atomic rename to $2
    chmod 644 "$1"
    [ "$AS_ROOT" -eq 0 ] || chown root:wheel "$1"
    mv -f "$1" "$2"
}

if [ -e "$LIVE" ] || [ -L "$LIVE" ]; then
    if [ -f "$LIVE" ] && [ ! -L "$LIVE" ] && check "$LIVE" >/dev/null 2>&1; then
        cat -- "$LIVE" >"$TMP/prev.json"
        finish "$TMP/prev.json" "$PREV"
        KEPT="kept the old file as $(basename "$PREV")"
    else
        KEPT="the old file was broken, so it was not kept; $(basename "$PREV") is unchanged"
    fi
else
    KEPT="there was no old file"
fi

finish "$TMP/new.json" "$LIVE"
echo "installed $LIVE ($SUMMARY); $KEPT"
