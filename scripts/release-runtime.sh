#!/bin/bash
# Build the pinned phlegyas guard runtime from a git ref (DESIGN §4.1).
#
#   scripts/release-runtime.sh <git-ref>
#
# Builds from a COMMIT (git archive), never from the working tree, into
#   ~/Library/Application Support/phlegyas/runtime/releases/<version>-<shortsha>/
# with its own pinned standalone CPython (python-build-standalone, fetched and
# checksum-verified by `uv python install`), a non-editable install of phlegyas
# into that interpreter, and every module precompiled. It smoke-tests the
# release, writes a manifest of every file and symlink
# (scripts/runtime-manifest.sh), smoke-tests again and checks the manifest still
# matches (runs must not change a release), and only then switches `current`
# with an atomic rename.
#
#   releases/<v>/python/       the interpreter, phlegyas in its site-packages
#   releases/<v>/bin/python -> ../python/bin/python3   (the launcher's entry)
#
# Nothing in a release points outside it, so a release keeps working after
# `brew upgrade python`, and can be copied elsewhere as a whole.
#
# If the release already exists (with a manifest) the manifest is verified, it
# is smoke-tested again and `current` is pointed at it, so rolling back is:
# scripts/release-runtime.sh <old-ref>. Older releases without a manifest are
# rebuilt.
#
# Requires: uv on PATH (and network access the first time a CPython is fetched).
set -euo pipefail

die() { echo "release-runtime: $*" >&2; exit 1; }

[ $# -eq 1 ] || { echo "usage: $0 <git-ref>" >&2; exit 64; }
REF=$1
REPO=$(cd "$(dirname "$0")/.." && pwd)
# The interpreter every release is built with. Bump deliberately: it is part of
# what each release pins.
PY_VERSION="3.13.15"
MANIFEST_SH="$REPO/scripts/runtime-manifest.sh"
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
    # The interpreter itself must live in the release, not in Homebrew or a venv base.
    "$py" -I -c 'import os, sys
root = os.path.realpath(sys.argv[1])
base = os.path.realpath(sys.base_prefix)
assert base.startswith(root + os.sep), (base, root)' "$DEST" \
        || die "smoke: the interpreter is not inside the release"
    # As install-runtime.sh runs it as `nobody`: from `/`, HOME=/var/empty, no env.
    (cd / && env -i HOME=/var/empty PATH=/usr/bin:/bin PHLEGYAS_NOTIFY_MACOS=false \
        "$py" -I -m phlegyas.guard --self-test) || die "smoke: --self-test failed"
    # Older refs (rollbacks) predate the agy adapter; only test it when present.
    if "$py" -I -c 'import importlib.util, sys
sys.exit(0 if importlib.util.find_spec("phlegyas.agy_guard") else 1)'; then
        (cd / && env -i HOME=/var/empty PATH=/usr/bin:/bin PHLEGYAS_NOTIFY_MACOS=false \
            "$py" -I -m phlegyas.agy_guard --self-test) || die "smoke: agy --self-test failed"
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

if [ -f "$DEST/$MARKER" ] && [ -f "$DEST/.phlegyas-manifest.sha256" ]; then
    echo "release $NAME already built; verifying its manifest and re-running smoke test"
    "$MANIFEST_SH" verify "$DEST" || die "release $NAME no longer matches its manifest"
    smoke_test
else
    command -v uv >/dev/null || die "uv is required (https://docs.astral.sh/uv/)"
    rm -rf "$DEST"
    BUILDING=1
    mkdir "$WORK/src" "$WORK/py"
    git -C "$REPO" archive --format=tar "$SHA" | tar -x -C "$WORK/src"
    echo "building $NAME from $SHA with CPython $PY_VERSION"
    uv python install --quiet --no-bin --install-dir "$WORK/py" "$PY_VERSION" \
        || die "cannot install CPython $PY_VERSION"
    PY_SRC=("$WORK/py/cpython-$PY_VERSION-"*)
    [ ${#PY_SRC[@]} -eq 1 ] && [ -d "${PY_SRC[0]}" ] && [ ! -L "${PY_SRC[0]}" ] \
        || die "unexpected uv install layout under $WORK/py"
    mkdir -p "$DEST/bin"
    cp -a "${PY_SRC[0]}" "$DEST/python"
    ln -s ../python/bin/python3 "$DEST/bin/python"
    # pip's console scripts have an absolute shebang, which breaks if the release
    # is copied. Ship the trust, rules and tune CLIs as wrappers that find python next to them.
    cat > "$DEST/bin/phlegyas-trust" <<'EOF'
#!/bin/sh
exec "$(dirname "$0")/python" -I -m phlegyas.trust_cli "$@"
EOF
    cat > "$DEST/bin/phlegyas-rules" <<'EOF'
#!/bin/sh
exec "$(dirname "$0")/python" -I -m phlegyas.rules_cli "$@"
EOF
    cat > "$DEST/bin/phlegyas-tune" <<'EOF'
#!/bin/sh
exec "$(dirname "$0")/python" -I -m phlegyas.tune "$@"
EOF
    chmod 755 "$DEST/bin/phlegyas-trust" "$DEST/bin/phlegyas-rules" "$DEST/bin/phlegyas-tune"
    # The standalone build marks itself EXTERNALLY-MANAGED; this interpreter is ours.
    "$DEST/bin/python" -I -m pip install --quiet --disable-pip-version-check \
        --no-warn-script-location --break-system-packages "$WORK/src"
    # Precompile everything with hash-based, unchecked .pyc files, so no run
    # (and no copy with new mtimes) ever writes bytecode into the release.
    "$DEST/bin/python" -I -m compileall -q -f -j 0 --invalidation-mode unchecked-hash \
        "$DEST/python/lib" >/dev/null || true
    smoke_test
    "$MANIFEST_SH" create "$DEST"
    smoke_test
    "$MANIFEST_SH" verify "$DEST" || die "smoke tests changed the release (unexpected bytecode?)"
fi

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
