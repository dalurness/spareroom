#!/usr/bin/env bash
# CI only: exercise the documented Compose entry point after archive reload.
set -euo pipefail
tag=${1:?Expected the loaded tag}
image_id=${2:?Expected the verified image ID}
[[ $tag =~ ^spareroom:[0-9a-f]{40}$ && $image_id =~ ^sha256:[0-9a-f]{64}$ ]]
root=$(git rev-parse --show-toplevel)
scratch=$(mktemp -d "${RUNNER_TEMP:-/tmp}/sr-image.XXXXXXXX")
scratch=$(realpath -- "$scratch")
trap 'rm -rf -- "$scratch"' EXIT
project="sr-rehearsal-${scratch##*.}"
project=${project,,}
umask 077
mkdir -m 755 "$scratch/backup"
# Allow the unprivileged node to traverse the bind mount on the runner.
printf 'disposable Compose archive probe\n' > "$scratch/backup/check.txt"
chmod 644 "$scratch/backup/check.txt"
code=$(openssl rand -hex 32)
cat > "$scratch/host.env" <<ENV
SPAREROOM_IMAGE=$tag
SPAREROOM_PORT=22080
SPAREROOM_PEER_PORT=22443
SPAREROOM_BIND=127.0.0.1
SPAREROOM_SOURCE=$scratch/backup
SPAREROOM_SETUP_CODE=$code
SPAREROOM_INTERVAL=0
ENV
unset SPAREROOM_IMAGE SPAREROOM_PORT SPAREROOM_PEER_PORT SPAREROOM_BIND SPAREROOM_SOURCE SPAREROOM_SETUP_CODE SPAREROOM_INTERVAL SPAREROOM_STORAGE SPAREROOM_QUOTA_BYTES
compose() {
    docker compose --env-file "$scratch/host.env" -p "$project" \
        -f "$root/compose.host.yaml" -f "$root/compose.volume.yaml" "$@"
}
cleanup() {
    local status=$? teardown=0
    if (( status )); then compose logs --tail 30 node >&2 || true; fi
    compose down -v || teardown=$?
    rm -rf -- "$scratch"
    if (( ! status && teardown )); then exit "$teardown"; fi
}
preflight() {
    compose config --format json |
        python3 "$root/tests/rehearsal_preflight.py" "$project" "$scratch" \
            --require-unused --tested-image "${tag#spareroom:}" "${1:-$image_id}"
}
if wrong_image=$(preflight "sha256:$(printf '%064d' 0)" 2>&1); then
    echo 'Preflight accepted an incorrect archive image ID' >&2
    exit 1
fi
if [[ $wrong_image != 'The local image does not match the verified Linux x86-64 archive.' ]]; then
    echo 'Preflight failed before reaching the wrong-image check. Run configuration preflight separately.' >&2
    exit 1
fi
preflight
[[ $(compose config --images) == "$tag" ]]
trap cleanup EXIT
compose up -d --no-build --pull never
cid=$(compose ps -q node)
[[ -n $cid ]]
[[ $(docker inspect --format '{{.Image}}' "$cid") == "$image_id" ]]
bash "$root/tests/wait-source-health.sh" 22080 setup
compose exec -T node sh -ec 'test -r /backup/check.txt && test -w /storage && test -w /state'
if check=$(preflight 2>&1); then
    echo 'Preflight accepted a project with an existing container' >&2
    exit 1
fi
if [[ $check != 'Existing Docker resources use the rehearsal project. Choose a new project name.' ]]; then
    echo 'Preflight stopped for a reason other than detecting the started project.' >&2
    exit 1
fi
echo "Compose started the pinned image $tag and reached the setup listener"
