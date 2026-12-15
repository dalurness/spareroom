#!/usr/bin/env bash
# Export only the image exercised by the hosted synthetic-data drill.
set -euo pipefail
output=${1:?usage: bash tests/package-image.sh OUTPUT_DIRECTORY}
commit=$(git rev-parse --verify HEAD)
[[ $commit =~ ^[0-9a-f]{40}$ && $commit == "${GITHUB_SHA:-$commit}" ]]
source_image=spareroom:host
tag=spareroom:$commit
format='{{.Id}} {{.Os}}/{{.Architecture}}'
read -r image_id platform <<<"$(docker image inspect --format "$format" "$source_image")"
[[ $image_id =~ ^sha256:[0-9a-f]{64}$ && $platform == linux/amd64 ]]
# The runner is disposable, but avoid altering an existing local image tag.
if docker image inspect "$tag" >/dev/null 2>&1; then
    echo "Refusing to overwrite existing image tag: $tag" >&2
    exit 1
fi
mkdir -- "$output"
archive="spareroom-linux-amd64-$commit.tar.gz"
docker image tag "$source_image" "$tag"
(
    cd "$output"
    docker image save "$tag" | gzip -n > "$archive"
    sha256sum "$archive" > SHA256SUMS
    printf 'commit=%s\nimage=%s\nimage_id=%s\nplatform=%s\n' "$commit" "$tag" "$image_id" "$platform" > image.txt
    sha256sum -c SHA256SUMS
    docker image rm "$tag"
    docker image load --input "$archive"
    test "$(docker image inspect --format "$format" "$tag")" = "$image_id $platform"
    docker run --rm --network none --entrypoint /bin/sh "$tag" -ec '
        test -x /usr/local/bin/preflight
        test -x /usr/local/bin/spareroom-web
    '
)
echo "Verified loadable Docker archive for $tag ($platform, $image_id)"
