#!/usr/bin/env bash
# Load an archive from a trusted, successful SpareRoom CI run, without
# starting a service or modifying its volumes.
set -euo pipefail

die() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# == 2 ]] || die 'Usage: bash deploy/load-tested-image.sh ARCHIVE_DIRECTORY FULL_COMMIT'
bundle=$1
commit=$2
[[ $commit =~ ^[0-9a-f]{40}$ ]] || die 'Expected a full lowercase Git commit ID'
checkout=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
[[ $(git -C "$checkout" rev-parse --verify HEAD) == "$commit" ]] ||
    die 'Check out the expected commit before loading its image'

tag=spareroom:$commit
platform=linux/amd64
archive="spareroom-linux-amd64-$commit.tar.gz"
for file in image.txt SHA256SUMS "$archive"; do
    [[ -f $bundle/$file && ! -L $bundle/$file ]] || die "Missing or non-regular artifact file: $file"
done
mapfile -t metadata < "$bundle/image.txt"
[[ ${#metadata[@]} == 4 && ${metadata[0]} == "commit=$commit" &&
   ${metadata[1]} == "image=$tag" && ${metadata[3]} == "platform=$platform" ]] ||
    die 'Image metadata does not match the requested commit, tag and platform'
image_id=${metadata[2]#image_id=}
[[ ${metadata[2]} == "image_id=$image_id" && $image_id =~ ^sha256:[0-9a-f]{64}$ ]] ||
    die 'Invalid image ID in image.txt'
mapfile -t sums < "$bundle/SHA256SUMS"
actual=$(sha256sum < "$bundle/$archive")
checksum=${actual%% *}
[[ ${#sums[@]} == 1 && ${sums[0]} == "$checksum  $archive" ]] ||
    die 'Archive checksum does not match SHA256SUMS'

[[ $(docker version --format '{{.Server.Os}}/{{.Server.Arch}}') == "$platform" ]] ||
    die 'This CI archive requires a Linux x86-64 Docker engine; build locally on other platforms'

format='{{.Id}} {{.Os}}/{{.Architecture}}'
expected="$image_id $platform"
if installed=$(docker image inspect --format "$format" "$tag" 2>/dev/null); then
    [[ $installed == "$expected" ]] || die "Refusing to replace a different image already tagged $tag"
else
    docker image load --input "$bundle/$archive"
    [[ $(docker image inspect --format "$format" "$tag") == "$expected" ]] ||
        die 'Loaded image did not match the expected image ID and platform'
fi

printf 'Verified %s (%s, %s). Set SPAREROOM_IMAGE=%s to use it.\n' "$tag" "$platform" "$image_id" "$tag"
