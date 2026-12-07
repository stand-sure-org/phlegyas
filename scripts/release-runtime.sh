#!/bin/bash
# Build the pinned phlegyas guard runtime from a git ref (DESIGN §4.1).
#
#   scripts/release-runtime.sh <git-ref>
#
# Builds from a COMMIT (git archive), never from the working tree, into
#   ~/Library/Application Support/phlegyas/runtime/releases/<version>-<shortsha>/
# as a fresh venv with a non-editable install, smoke-tests it, and only then
# switches `current` with an atomic rename.
#
# If the release already exists it is smoke-tested again and `current` is
# pointed at it, so rolling back is: scripts/release-runtime.sh <old-ref>.
#
# The venv links to its base interpreter. If that interpreter goes away (for
# example `brew upgrade python`), the launcher sees a missing runtime and
# blocks every tool call. Re-run this script after upgrading Python.
#
# Env (optional): PHLEGYAS_BASE_PYTHON, the interpreter to build with
# (default: python3 on PATH; must be >= 3.11).
set -euo pipefail

die() { echo "release-runtime: $*" >&2; exit 1; }

[ $# -eq 1 ] || { echo "usage: $0 <git-ref>" >&2; exit 64; }
REF=$1
REPO=$(cd "$(dirname "$0")/.." && pwd)
BASE_PY=${PHLEGYAS_BASE_PYTHON:-python3}
RUNTIME="$HOME/Library/Application Support/phlegyas/runtime"
RELEASES="$RUNTIME/releases"
MARKER=".phlegyas-release-ok"

SHA=$(git -C "$REPO" rev-parse --verify --quiet "${REF}^{commit}") || die "unknown ref: $REF"
SHORT=$(git -C "$REPO" rev-parse --short=8 "$SHA")

# Only reviewed code becomes the guard: the commit must already be on the
# release branch of the release remote. Any process running as this user can
# commit or tag locally, or repoint `origin`, so the branch is fetched from a
# fixed URL into a private ref, never read from `origin/*`. Fails closed.
RELEASE_REMOTE=${PHLEGYAS_RELEASE_REMOTE:-https://github.com/stand-sure-org/phlegyas.git}
RELEASE_BRANCH=${PHLEGYAS_RELEASE_BRANCH:-main}
RELEASE_REF=refs/phlegyas-release/verified
git -C "$REPO" fetch --quiet --no-tags "$RELEASE_REMOTE" \
    "+refs/heads/$RELEASE_BRANCH:$RELEASE_REF" \
    || die "cannot fetch $RELEASE_BRANCH from $RELEASE_REMOTE to verify $SHORT; refusing to build"
git -C "$REPO" merge-base --is-ancestor "$SHA" "$RELEASE_REF" \
    || die "$SHORT is not on $RELEASE_BRANCH at $RELEASE_REMOTE (unreviewed or local-only); refusing to build"
echo "verified: $SHORT is on $RELEASE_BRANCH at $RELEASE_REMOTE"

# The version is the static [project] version in pyproject.toml. Commits before the
# move to Oui-DELIVER kept it as a literal __version__ in phlegyas/__init__.py instead.
VERSION=$(git -C "$REPO" show "$SHA:pyproject.toml" \
    | sed -n 's/^version = "\(.*\)"$/\1/p' | head -n 1)
if [ -z "$VERSION" ]; then
    VERSION=$(git -C "$REPO" show "$SHA:phlegyas/__init__.py" \
        | sed -n 's/^__version__ = "\(.*\)"$/\1/p' | head -n 1)
fi
[ -n "$VERSION" ] || die "cannot read the version (pyproject.toml or __version__) at $SHORT"
git -C "$REPO" cat-file -e "$SHA:phlegyas/guard.py" 2>/dev/null \
    || die "$SHORT has no phlegyas/guard.py; nothing to release"
NAME="$VERSION-$SHORT"
DEST="$RELEASES/$NAME"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/phlegyas-release.XXXXXX")
cleanup() {
    rm -rf "$WORK"
    # A release without the marker never passed its smoke test: remove it.
    if [ -n "${BUILDING:-}" ] && [ ! -f "$DEST/$MARKER" ]; then rm -rf "$DEST"; fi
}
trap cleanup EXIT

smoke_test() {
    local py="$DEST/bin/python" rc
    "$py" -I -c 'import sys, phlegyas
assert phlegyas.__file__.startswith(sys.prefix), phlegyas.__file__' \
        || die "smoke: phlegyas is not installed inside the release"
    "$py" -I -m phlegyas.guard --self-test || die "smoke: --self-test failed"
    # Older refs (rollbacks) predate the agy adapter; only test it when present.
    if "$py" -I -c 'import importlib.util, sys
sys.exit(0 if importlib.util.find_spec("phlegyas.agy_guard") else 1)'; then
        "$py" -I -m phlegyas.agy_guard --self-test || die "smoke: agy --self-test failed"
    fi
    rc=0
    printf '%s' '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' \
        | (cd "$WORK" && env -i HOME="$HOME" PATH=/usr/bin:/bin PHLEGYAS_NOTIFY_MACOS=false \
            "$py" -I -m phlegyas.guard) 2>/dev/null || rc=$?
    [ "$rc" -eq 2 ] || die "smoke: dangerous sample exited $rc, expected 2"
    rc=0
    printf '%s' '{"tool_name":"Bash","tool_input":{"command":"git status"}}' \
        | (cd "$WORK" && env -i HOME="$HOME" PATH=/usr/bin:/bin PHLEGYAS_NOTIFY_MACOS=false \
            "$py" -I -m phlegyas.guard) || rc=$?
    [ "$rc" -eq 0 ] || die "smoke: safe sample exited $rc, expected 0"
}

mkdir -p "$RELEASES"

if [ -f "$DEST/$MARKER" ]; then
    echo "release $NAME already built; re-running smoke test"
else
    "$BASE_PY" -c 'import sys; sys.exit(sys.version_info < (3, 11))' \
        || die "$BASE_PY is older than 3.11 (set PHLEGYAS_BASE_PYTHON)"
    rm -rf "$DEST"
    BUILDING=1
    mkdir "$WORK/src"
    git -C "$REPO" archive --format=tar "$SHA" | tar -x -C "$WORK/src"
    echo "building $NAME from $SHA"
    "$BASE_PY" -m venv "$DEST"
    "$DEST/bin/python" -m pip install --quiet --disable-pip-version-check "$WORK/src"
fi

smoke_test
printf '%s\n' "$SHA" > "$DEST/$MARKER"
BUILDING=

# Atomic switch: make a temp link, then rename(2) it over `current`.
# (`ln -sfn` is not atomic, and BSD `mv` onto a symlink to a directory moves the
# link INTO that directory.)
TMPLINK="$RUNTIME/current.tmp.$$"
rm -f "$TMPLINK"
ln -s "releases/$NAME" "$TMPLINK"
"$DEST/bin/python" -I -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' \
    "$TMPLINK" "$RUNTIME/current"

echo "current -> releases/$NAME"
