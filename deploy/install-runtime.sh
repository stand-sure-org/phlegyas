#!/bin/bash
# Install a built guard runtime release into the root-owned runtime (DESIGN §4.1).
#
#   sudo deploy/install-runtime.sh [--expect <manifest-sha256> <symlinks-sha256>] <release-dir>
#
# <release-dir> is a release that scripts/release-runtime.sh built and tested,
# usually ~/Library/Application Support/phlegyas/runtime/current. This script:
#
#   1. checks the staged release against its own manifest
#   2. copies it into  /Library/Application Support/Phlegyas/runtime/releases/<name>
#      (via a private .incoming dir), owned root:wheel, nothing group- or
#      world-writable, no setuid/setgid bits
#      while it is being copied, only its owner can open it
#   3. checks the copy against the manifest again, and the manifest and symlink
#      list against the --expect hashes, if given
#   4. smoke-tests the copy as `nobody`: self-test, a dangerous sample exits 2,
#      a safe sample exits 0
#   5. moves it into place and switches `current` with an atomic rename
#      (system perl, never the release's own python)
#
# If <name> is already installed, it is re-verified and re-tested, then
# `current` is pointed at it (rollback). Anything that fails leaves `current`
# and the installed releases as they were.
#
# Trust: the manifest proves the root copy is exactly what was staged, and the
# root copy can't be changed by the user's processes afterwards. It does not
# prove what was staged: install a release right after building it, and check
# the commit it reports. --expect closes most of that gap: phlegyas-setup takes
# the hashes right after building and puts them in the command it prints.
#
# Run as root, this script must not execute anything a user process can edit.
# So it never runs from the checkout: a human installs it once, with the
# manifest script beside it, into a root-owned directory and runs that copy:
#
#   sudo install -d -o root -g wheel -m 755 "/Library/Application Support/Phlegyas/libexec"
#   sudo install -o root -g wheel -m 755 deploy/install-runtime.sh scripts/runtime-manifest.sh \
#       "/Library/Application Support/Phlegyas/libexec/"
#   sudo "/Library/Application Support/Phlegyas/libexec/install-runtime.sh" <release-dir>
#
# As root it refuses unless both scripts and every directory above them are
# root-owned and not group- or world-writable. PATH is fixed, so nothing on the
# caller's PATH runs.
#
# Env (testing only): PHLEGYAS_RUNTIME_ROOT overrides the install location.
# Without root, only an overridden location is accepted, ownership changes and
# the drop to `nobody` are skipped, and the manifest script may also be found
# at ../scripts/ (the checkout layout).
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C
umask 022

die() { echo "install-runtime: $*" >&2; exit 1; }

usage() { echo "usage: sudo $0 [--expect <manifest-sha256> <symlinks-sha256>] <release-dir>" >&2; exit 64; }

EXPECT_MANIFEST=
EXPECT_SYMLINKS=
if [ "${1:-}" = --expect ]; then
    [ $# -eq 4 ] || usage
    [[ "$2" =~ ^[0-9a-f]{64}$ && "$3" =~ ^[0-9a-f]{64}$ ]] || usage
    EXPECT_MANIFEST=$2
    EXPECT_SYMLINKS=$3
    shift 3
fi
[ $# -eq 1 ] || usage

DEFAULT_ROOT="/Library/Application Support/Phlegyas/runtime"
ROOT=${PHLEGYAS_RUNTIME_ROOT:-$DEFAULT_ROOT}
MARKER=.phlegyas-release-ok

AS_ROOT=0
[ "$(id -u)" -eq 0 ] && AS_ROOT=1
if [ "$AS_ROOT" -eq 0 ] && [ "$ROOT" = "$DEFAULT_ROOT" ]; then
    die "installing into '$DEFAULT_ROOT' needs root: run the root-owned copy in .../Phlegyas/libexec with sudo"
fi

SELF_DIR=$(cd "$(dirname "$0")" && pwd -P)
SELF="$SELF_DIR/$(basename "$0")"
MANIFEST_SH="$SELF_DIR/runtime-manifest.sh"
if [ ! -f "$MANIFEST_SH" ] && [ "$AS_ROOT" -eq 0 ]; then
    MANIFEST_SH="$SELF_DIR/../scripts/runtime-manifest.sh"
fi
[ -f "$MANIFEST_SH" ] || die "runtime-manifest.sh must be installed next to this script"

# Owned by root and not writable by group or others: the path and every
# directory above it, up to /.
check_root_owned() {
    local p=$1 owner mode
    while :; do
        [ ! -L "$p" ] || die "$p is a symlink; run the installer from a root-owned copy (libexec)"
        read -r owner mode < <(stat -f '%u %Lp' "$p")
        [ "$owner" = 0 ] || die "$p is not root-owned; run the installer from a root-owned copy (libexec)"
        [ $((8#$mode & 8#022)) -eq 0 ] || die "$p is group- or world-writable; not running as root from it"
        [ "$p" = / ] && break
        p=$(dirname "$p")
    done
}

if [ "$AS_ROOT" -eq 1 ]; then
    check_root_owned "$SELF"
    check_root_owned "$MANIFEST_SH"
fi

[ -d "$1" ] || die "not a directory: $1"
SRC=$(cd "$1" && pwd -P)
NAME=$(basename "$SRC")
[[ "$NAME" =~ ^[0-9A-Za-z][0-9A-Za-z.+_-]*$ ]] && [ "$NAME" != current ] \
    || die "not a release directory name: '$NAME'"
[ -f "$SRC/$MARKER" ] || die "$SRC has no $MARKER: build it with scripts/release-runtime.sh first"
[ -f "$SRC/.phlegyas-manifest.sha256" ] || die "$SRC has no manifest: rebuild it with a current scripts/release-runtime.sh"

RELEASES="$ROOT/releases"
DEST="$RELEASES/$NAME"
COMMIT=$(head -c 40 "$SRC/$MARKER")

# Run a command with a clean environment, as `nobody` when we are root, so
# smoke-testing never runs release code with privileges.
unprivileged() {
    if [ "$AS_ROOT" -eq 1 ]; then
        /usr/bin/sudo -u nobody /usr/bin/env -i HOME=/var/empty PATH=/usr/bin:/bin \
            PHLEGYAS_NOTIFY_MACOS=false "$@"
    else
        /usr/bin/env -i HOME=/var/empty PATH=/usr/bin:/bin PHLEGYAS_NOTIFY_MACOS=false "$@"
    fi
}

smoke_test() {
    local py="$1/bin/python" rc out
    unprivileged "$py" -I -m phlegyas.guard --self-test >/dev/null \
        || die "smoke: --self-test failed in $1"
    rc=0
    # Blocking prints a message on stderr; keep it, and show it if the exit
    # code is wrong (a crash would otherwise be reported only as a number).
    out=$(printf '%s' '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' \
        | (cd / && unprivileged "$py" -I -m phlegyas.guard) 2>&1) || rc=$?
    [ "$rc" -eq 2 ] || die "smoke: dangerous sample exited $rc, expected 2: $out"
    rc=0
    printf '%s' '{"tool_name":"Bash","tool_input":{"command":"git status"}}' \
        | (cd / && unprivileged "$py" -I -m phlegyas.guard) || rc=$?
    [ "$rc" -eq 0 ] || die "smoke: safe sample exited $rc, expected 0"
}

lock_down() {
    if [ "$AS_ROOT" -eq 1 ]; then
        chown -R -h root:wheel "$1"
    fi
    # BSD chmod -R does not follow symlinks. -N removes ACLs: they survive
    # chown and go-w, and stat's mode string doesn't show them.
    chmod -R -N "$1"
    chmod -R go-w,u-s,g-s "$1"
    # ditto --noextattr still copies them on APFS. They grant no access, but
    # nothing in a release needs them. macOS keeps its own com.apple.provenance.
    # -s: act on symlinks themselves, never on what they point to.
    /usr/bin/xattr -crs "$1"
}

# ACL entries anywhere under $1, as `ls -le` prints them (" 0: user:...").
# Not a pipe: with pipefail, grep -q exiting early could make ls fail and
# hide a match. If ls itself fails, report an ACL (fail closed).
has_acl() {
    local out
    out=$(/bin/ls -leRa "$1") || return 0
    grep -Eq '^ *[0-9]+: ' <<<"$out"
}

# The root-owned tree $1 carries the manifest and symlink list named by --expect.
# Without --expect there is nothing to compare.
check_expected() {
    local f want got
    [ -n "$EXPECT_MANIFEST" ] || return 0
    for f in .phlegyas-manifest.sha256 .phlegyas-symlinks; do
        want=$EXPECT_MANIFEST
        [ "$f" = .phlegyas-manifest.sha256 ] || want=$EXPECT_SYMLINKS
        [ -f "$1/$f" ] && [ ! -L "$1/$f" ] || die "$1 has no $f; not switching"
        got=$(shasum -a 256 < "$1/$f")
        [ "${got%% *}" = "$want" ] || die "$NAME is not the release that was built ($f differs); not switching"
    done
}

"$MANIFEST_SH" verify "$SRC" || die "staged release $NAME does not match its manifest; not installing"

mkdir -p "$RELEASES"
if [ "$AS_ROOT" -eq 1 ]; then
    chown root:wheel "$ROOT" "$RELEASES"
fi
chmod -N "$ROOT" "$RELEASES"
chmod 755 "$ROOT" "$RELEASES"

# Remove whatever this run created if it stops early, including when killed
# between creating the temporary `current` link and renaming it.
INCOMING=
TMPLINK=
cleanup() {
    if [ -n "$TMPLINK" ]; then
        rm -f "$TMPLINK"
    fi
    if [ -n "$INCOMING" ]; then
        rm -rf "$INCOMING"
    fi
}
trap cleanup EXIT

if [ -d "$DEST" ]; then
    echo "release $NAME is already installed; re-verifying it"
    if [ "$AS_ROOT" -eq 1 ]; then
        odd=$(find "$DEST" \( ! -user root -o -perm -g+w -o -perm -o+w -o -perm +6000 \) ! -type l -print -quit)
        [ -z "$odd" ] || die "installed release $NAME has a file not locked down: $odd; not switching"
    fi
    ! has_acl "$DEST" || die "installed release $NAME has an access control list on a file; not switching"
    check_expected "$DEST"
    "$MANIFEST_SH" verify "$DEST" || die "installed release $NAME no longer matches its manifest; not switching"
    smoke_test "$DEST"
else
    # mktemp makes it 0700. It stays that way until the copy is locked down and
    # checked: a file opened for writing earlier would stay writable afterwards.
    INCOMING=$(mktemp -d "$RELEASES/.incoming.XXXXXX")
    /usr/bin/ditto --noacl --noextattr --noqtn "$SRC" "$INCOMING/$NAME"
    lock_down "$INCOMING/$NAME"
    ! has_acl "$INCOMING/$NAME" || die "the copy of $NAME still has an access control list; not installing"
    check_expected "$INCOMING/$NAME"
    "$MANIFEST_SH" verify "$INCOMING/$NAME" || die "the copy of $NAME does not match its manifest; not installing"
    chmod 755 "$INCOMING" # the smoke test runs as nobody
    smoke_test "$INCOMING/$NAME"
    mv "$INCOMING/$NAME" "$DEST"
fi

# Atomic switch: a temp link renamed over `current` with rename(2).
TMPLINK="$ROOT/current.tmp.$$"
rm -f "$TMPLINK"
ln -s "releases/$NAME" "$TMPLINK"
/usr/bin/perl -e 'rename($ARGV[0], $ARGV[1]) or die "rename: $!\n"' "$TMPLINK" "$ROOT/current"

echo "installed $NAME (commit $COMMIT): $ROOT/current -> releases/$NAME"
