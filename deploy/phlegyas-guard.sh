#!/bin/dash
# phlegyas fail-closed launcher (DESIGN §4.3).
#
# Installed root-owned, next to the runtime installer:
#   /Library/Application Support/Phlegyas/libexec/phlegyas-guard.sh
# and run by the managed-settings PreToolUse hook. It runs the guard from the
# root-owned runtime that deploy/install-runtime.sh maintains, and only if:
#   - `current` resolves to a release directly under runtime/releases/
#   - that release has an executable bin/python
#   - the Phlegyas folder, runtime/, releases/, the release, and its bin/ and
#     python/ are all owned by root and not writable by group or others
#   - so is every folder above Phlegyas, up to /
#   - none of them has an access control list
#     (the installer locked down everything below them)
# Anything else exits 2, which Claude Code treats as a block, with a message
# naming the reason. There is no fallback to a runtime in the user's home, and
# no environment variable changes these paths.
#
# dash, not /bin/sh: /bin/sh is bash, which imports functions exported in the
# environment (BASH_FUNC_name%%=...). One named `read` or `cd` could skip or
# redirect the checks below. dash imports none, and starting it (a SIP-protected
# binary) also drops DYLD_* variables before the runtime's python sees them.
PATH=/usr/bin:/bin
export PATH
BASE="/Library/Application Support/Phlegyas"
OWNER=root

fail() {
    echo "phlegyas: $*; failing closed" >&2
    exit 2
}

R=$(cd -P "$BASE/runtime" 2>/dev/null && pwd -P) || fail "guard runtime missing"
D=$(cd -P "$R/current" 2>/dev/null && pwd -P) || fail "guard runtime missing"
case "$D" in
    "$R/releases/"*/*) fail "guard runtime is not a release under $R/releases" ;;
    "$R/releases/"?*) ;;
    *) fail "guard runtime is not a release under $R/releases" ;;
esac
[ -x "$D/bin/python" ] || fail "guard runtime missing"

# check ALSO PATH...: each PATH is owned by $OWNER (or by ALSO), is not writable
# by group or others, and has no access control list (an ACL can grant write
# access that the mode bits don't show).
check() {
    also=$1
    shift
    S=$(/usr/bin/stat -f '%Su %Sp %N' "$@" 2>/dev/null) || fail "guard runtime missing"
    # A here-document, not a pipe: no subshell, so `bad` survives the loop.
    bad=
    while read -r user mode name; do
        if [ "$user" != "$OWNER" ] && [ "$user" != "$also" ]; then
            bad=$name
            break
        fi
        case "$mode" in
            ?????w* | ????????w*)
                bad=$name
                break
                ;;
        esac
    done <<EOF
$S
EOF
    [ -z "$bad" ] || fail "guard runtime is not root-owned or is writable by others ($bad)"
    A=$(/bin/ls -lde "$@" 2>/dev/null) || fail "guard runtime missing"
    case "$A" in
        *"
 0: "*) fail "guard runtime has an access control list" ;;
    esac
}

check "$OWNER" "$R" "$R/releases" "$D" "$D/bin" "$D/python"

# The Phlegyas folder and every folder above it, up to /. Whoever can write one
# of them can rename what is below and put something else in its place. Above
# Phlegyas, root may own them too (it is $OWNER except in the tests).
B=$(cd -P "$BASE" 2>/dev/null && pwd -P) || fail "guard runtime missing"
set -- "$B"
p=$B
while [ "$p" != / ]; do
    p=${p%/*}
    [ -n "$p" ] || p=/
    set -- "$@" "$p"
done
check root "$@"

exec "$D/bin/python" -I -m phlegyas.guard
