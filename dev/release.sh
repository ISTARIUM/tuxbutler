#!/bin/sh
# Builds, signs and publishes a release for `tuxbutler update` (spec §12.1).
#   sh dev/release.sh [--dry-run] <version> <ssh-private-key>
# Needs: clean tree, tag v<version> (pushed), __version__ at the tag == <version>.
# Output: tuxbutler-<version>.tar.gz (git archive of the tag) + .sig (ssh-keygen -Y sign,
# namespace tuxbutler-release), verified against packaging/release-signers, then uploaded
# with `glab release create` as assets of the GitLab release v<version>.
# --dry-run stops before publishing and keeps the files; only then may
# TUXBUTLER_RELEASE_SIGNERS point to another signers file (for a test key).
set -eu

DRY=0
if [ "${1:-}" = --dry-run ]; then DRY=1; shift; fi
[ $# -eq 2 ] || { echo "usage: sh dev/release.sh [--dry-run] <version> <ssh-private-key>" >&2; exit 2; }
VERSION=$1
KEY=$2
TAG="v$VERSION"
REPO=mymuc/tuxbutler
NAMESPACE=tuxbutler-release
PRINCIPAL=release@istarium
MAX_BYTES=20971520  # the updater refuses anything larger

echo "$VERSION" | grep -Eq '^[0-9]+(\.[0-9]+){0,3}((a|b|rc)[0-9]+)?$' \
    || { echo "not a version: $VERSION (e.g. 0.1.0a2, 0.2.0rc1, 1.0.0)" >&2; exit 1; }
[ -r "$KEY" ] || { echo "key not readable: $KEY" >&2; exit 1; }
cd "$(git rev-parse --show-toplevel)"
[ -f src/tuxbutler/__init__.py ] || { echo "not the tuxbutler repo" >&2; exit 1; }

SIGNERS=packaging/release-signers
if [ -n "${TUXBUTLER_RELEASE_SIGNERS:-}" ]; then
    [ "$DRY" -eq 1 ] || { echo "TUXBUTLER_RELEASE_SIGNERS only with --dry-run" >&2; exit 1; }
    SIGNERS=$TUXBUTLER_RELEASE_SIGNERS
fi
grep -q '^[[:space:]]*[^#[:space:]]' "$SIGNERS" \
    || { echo "$SIGNERS has no key: add the release key first" >&2; exit 1; }

[ -z "$(git status --porcelain)" ] || { echo "working tree not clean" >&2; exit 1; }
git rev-parse -q --verify "refs/tags/$TAG^{commit}" >/dev/null \
    || { echo "tag $TAG does not exist" >&2; exit 1; }
TAGGED=$(git show "$TAG:src/tuxbutler/__init__.py" \
    | sed -n 's/^__version__ *= *["'\'']\([^"'\'']*\)["'\''] *$/\1/p')
[ "$TAGGED" = "$VERSION" ] || { echo "__version__ at $TAG is '$TAGGED', not $VERSION" >&2; exit 1; }

OUT=$(mktemp -d "${TMPDIR:-/tmp}/tuxbutler-release-XXXXXX")
TAR="$OUT/tuxbutler-$VERSION.tar.gz"
git archive --format=tar.gz --prefix="tuxbutler-$VERSION/" -o "$TAR" "$TAG"
[ "$(wc -c <"$TAR")" -le "$MAX_BYTES" ] || { echo "tarball larger than 20 MB" >&2; exit 1; }
ssh-keygen -q -Y sign -f "$KEY" -n "$NAMESPACE" "$TAR"
ssh-keygen -Y verify -f "$SIGNERS" -I "$PRINCIPAL" -n "$NAMESPACE" -s "$TAR.sig" <"$TAR" \
    || { echo "signature does not verify against $SIGNERS" >&2; exit 1; }

if [ "$DRY" -eq 1 ]; then
    echo "Dry run, nothing published: $TAR (+ .sig)"
    exit 0
fi
git ls-remote --exit-code --tags origin "refs/tags/$TAG" >/dev/null \
    || { echo "tag $TAG is not pushed to origin" >&2; exit 1; }
glab release create "$TAG" "$TAR" "$TAR.sig" -R "$REPO" --name "tuxbutler $VERSION" \
    --notes "Signed release $VERSION. Install or update: sudo tuxbutler update"
echo "Published $TAG with $(basename "$TAR") and its signature."
