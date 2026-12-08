#!/bin/bash
# Inventory of a guard runtime release (DESIGN §4.1).
#
#   scripts/runtime-manifest.sh create <release-dir>
#   scripts/runtime-manifest.sh verify <release-dir>
#
# create writes, inside the release:
#   .phlegyas-manifest.sha256   `shasum -a 256` lines ("<hex>  ./<path>") for
#                               every regular file
#   .phlegyas-symlinks          "./<path><TAB><target>" for every symlink
# The release marker and these two files are not listed.
#
# verify fails on any changed, missing or unlisted file, and on any changed,
# missing or unlisted symlink. Both commands refuse a symlink that is absolute
# or leads out of the release, and any file that is not a regular file,
# directory or symlink. Paths containing a newline, tab or backslash are refused
# so the shasum format stays unambiguous.
#
# The format is plain `shasum`, so a copy can be checked with /usr/bin/shasum
# alone (`shasum -a 256 -c .phlegyas-manifest.sha256`), without running any
# code from the release itself.
set -euo pipefail
# Fixed PATH: the root installer runs this, and must not pick up a user's tools.
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
export LC_ALL=C

MANIFEST=.phlegyas-manifest.sha256
SYMLINKS=.phlegyas-symlinks
MARKER=.phlegyas-release-ok

die() { echo "runtime-manifest: $*" >&2; exit 1; }

[ $# -eq 2 ] || { echo "usage: $0 create|verify <release-dir>" >&2; exit 64; }
CMD=$1
DIR=$2
case "$CMD" in create | verify) ;; *) echo "usage: $0 create|verify <release-dir>" >&2; exit 64 ;; esac
[ -d "$DIR" ] && [ ! -L "$DIR" ] || die "not a directory: $DIR"
cd "$DIR"

# Regular files, sorted, excluding the bookkeeping files. NUL-separated.
list_files() {
    find . -type f ! -path "./$MANIFEST" ! -path "./$SYMLINKS" ! -path "./$MARKER" -print0 \
        | sort -z
}

# A symlink target must be relative and must stay inside the release.
check_link() {
    local link=$1 target=$2 part
    case "$target" in /*) die "absolute symlink: $link -> $target" ;; esac
    local -a stack=()
    local dir=${link#./}
    dir=${dir%/*}
    [ "$dir" = "${link#./}" ] && dir=""
    local IFS=/
    for part in $dir $target; do
        case "$part" in
            "" | .) ;;
            ..)
                [ ${#stack[@]} -gt 0 ] || die "symlink leaves the release: $link -> $target"
                unset 'stack[${#stack[@]}-1]'
                ;;
            *) stack+=("$part") ;;
        esac
    done
}

# "./path<TAB>target" for every symlink, sorted; checks each one.
list_links() {
    local link target
    while IFS= read -r -d '' link; do
        target=$(readlink "$link")
        check_link "$link" "$target"
        printf '%s\t%s\n' "$link" "$target"
    done < <(find . -type l -print0 | sort -z)
}

check_tree() {
    local odd
    # -quit, not `| head`: under pipefail, head exiting early could kill find
    # and abort the script without a message.
    odd=$(find . ! -type f ! -type d ! -type l -print -quit)
    [ -z "$odd" ] || die "not a regular file, directory or symlink: $odd"
    # The $'...' patterns must stay outside double quotes, or bash passes
    # them to find literally and a newline or tab is never matched.
    odd=$(find . \( -name '*'$'\n''*' -o -name '*'$'\t''*' -o -name '*\\*' \) -print -quit)
    [ -z "$odd" ] || die "unsupported character in path: $odd"
}

case "$CMD" in
create)
    check_tree
    # Build both lists outside the tree, so they can't list themselves.
    TMP=$(mktemp -d "${TMPDIR:-/tmp}/phlegyas-manifest.XXXXXX")
    trap 'rm -rf "$TMP"' EXIT
    list_links > "$TMP/links"
    list_files > "$TMP/list"
    # With no files, xargs would still run shasum, which would hash stdin.
    [ -s "$TMP/list" ] || die "no files to list in $DIR"
    xargs -0 shasum -a 256 < "$TMP/list" > "$TMP/files"
    cat "$TMP/links" > "$SYMLINKS"
    cat "$TMP/files" > "$MANIFEST"
    ;;
verify)
    [ -f "$MANIFEST" ] && [ ! -L "$MANIFEST" ] || die "no manifest in $DIR"
    [ -f "$SYMLINKS" ] && [ ! -L "$SYMLINKS" ] || die "no symlink list in $DIR"
    check_tree
    # Same symlinks first, so shasum never opens a file through a link that
    # isn't in the manifest (this runs as root in the installer)...
    links=$(list_links) || exit 1
    [ "$links" = "$(cat "$SYMLINKS")" ] || die "symlinks differ from the manifest"
    # ...then the same set of files...
    extra=$(comm -13 <(sed 's/^[0-9a-f]\{64\}  //' "$MANIFEST" | sort) \
        <(list_files | tr '\0' '\n')) || die "cannot list files"
    [ -z "$extra" ] || die "unlisted file(s): $(printf '%s' "$extra" | head -n 5 | tr '\n' ' ')"
    # ...with the same contents (also catches missing files).
    shasum -a 256 -c --quiet "$MANIFEST" >&2 || die "file contents differ from the manifest"
    ;;
esac
