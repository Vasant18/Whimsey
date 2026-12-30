#!/bin/sh
# Rebuilds a release from a tag or commit in a clean checkout and compares the
# result with the release's archives, SBOMs and provenance, byte for byte. Any
# difference makes it exit with a status other than 0. The archives are rebuilt
# with no network connection: the modules must already be in the module cache.
# The images are rebuilt with docker buildx, which pulls the base images and the
# modules; VERIFY_IMAGES=skip leaves the images out.
#
#   scripts/verify-release.sh REF RELEASE_DIR [REPO]
#
# REF is the tag, or the commit if the release was built without a tag. The
# checking program comes from the checkout this script is in; the build comes
# from REF. VERIFY_GOCACHE names a build cache to reuse; by default the cache is
# empty, so nothing from an earlier build is reused.
set -eu
GO=${GO:-go}
fail() { echo "verify-release: $*" >&2; exit 1; }
[ $# -ge 2 ] && [ $# -le 3 ] || { echo "usage: verify-release.sh REF RELEASE_DIR [REPO]" >&2; exit 2; }
ref=$1
release=$(cd "$2" 2>/dev/null && pwd) || fail "$2 is not a directory"
here=$(cd "$(dirname "$0")/.." && pwd)
repo=${3:-$here}
case $ref in
'' | -* | *[!A-Za-z0-9._/-]*) fail "the reference may hold only letters, digits and ._/-" ;;
esac

tmp=$(mktemp -d) || exit 1
trap 'rm -rf "$tmp"' EXIT INT TERM
export GOFLAGS=-mod=readonly GOCACHE=${VERIFY_GOCACHE:-$tmp/cache}

(cd "$here" && GOPROXY=off "$GO" build -o "$tmp/attest" ./scripts/attest) || fail "cannot build the checking program"
git clone --quiet --no-local "$repo" "$tmp/src" || fail "cannot clone $repo"
commit=$(git -C "$tmp/src" rev-parse --verify --quiet "$ref^{commit}") || fail "$ref is not a commit or tag of $repo"
tag=
if git -C "$tmp/src" rev-parse --verify --quiet "refs/tags/$ref" >/dev/null; then tag=$ref; fi
git -C "$tmp/src" -c advice.detachedHead=false checkout --quiet --detach "$commit" || fail "cannot check out $ref"

field() { "$tmp/attest" params -dir "$release" -field "$1"; }
version=$(field version) && ptag=$(field tag) && pcommit=$(field commit) && epoch=$(field epoch) && pgo=$(field goversion) ||
	fail "the release has no readable provenance"
[ "$pcommit" = "$commit" ] || fail "the provenance names commit $pcommit, but $ref is commit $commit"
[ "$ptag" = "$tag" ] || fail "the provenance names the tag '$ptag', but the reference gives the tag '$tag'"
have=$("$GO" env GOVERSION)
[ "$pgo" = "$have" ] || echo "verify-release: warning: the release was built with $pgo, this is $have; the digests will differ" >&2

echo "rebuilding $ref ($commit) with $have"
GOPROXY=off make --no-print-directory -C "$tmp/src" dist GO="$GO" VERSION="$version" TAG="$tag" SOURCE_DATE_EPOCH="$epoch" DIST="$tmp/out" >"$tmp/build.log" 2>&1 ||
	{ cat "$tmp/build.log" >&2; fail "the rebuild failed"; }

skip=
images=$(field images) || fail "the release has unreadable image statements"
if [ -n "$images" ]; then
	if [ "${VERIFY_IMAGES:-}" = skip ]; then
		skip=-no-images
		echo "verify-release: warning: the images were not rebuilt; their statements are checked against the release only" >&2
	else
		name=$(printf '%s\n' "$images" | awk 'NR == 1 { print $2 }')
		[ -n "$name" ] && [ "$(printf '%s\n' "$images" | awk '{ print $2 }' | sort -u | wc -l)" -eq 1 ] ||
			fail "the image statements do not name one image"
		echo "rebuilding the image $name for every Linux platform"
		make --no-print-directory -C "$tmp/src" image GO="$GO" VERSION="$version" TAG="$tag" SOURCE_DATE_EPOCH="$epoch" \
			DIST="$tmp/out" IMAGE_NAME="$name" >"$tmp/image.log" 2>&1 ||
			{ cat "$tmp/image.log" >&2; fail "the image rebuild failed"; }
	fi
else
	echo "verify-release: warning: the release holds no image statement; no image was checked" >&2
fi
"$tmp/attest" verify -root "$tmp/src" -dir "$release" -against "$tmp/out" $skip || fail "the release does not match $ref"
echo "verified: the archives, SBOMs and provenance in $release are what $ref builds"
