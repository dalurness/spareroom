#!/usr/bin/env bash
set -euo pipefail
root=$(mktemp -d)
export SPAREROOM_SOURCE="$root/source" SPAREROOM_STORAGE="$root/storage"
export COMPOSE_PROJECT_NAME="spareroomtest$$"
mkdir "$SPAREROOM_SOURCE" "$SPAREROOM_STORAGE"
chmod 755 "$SPAREROOM_SOURCE"
sudo chown 10001:10001 "$SPAREROOM_STORAGE"
cleanup() {
    docker compose logs || true
    docker compose down --volumes
    rm -rf -- "$root"
}
trap cleanup EXIT
docker compose build node
if docker compose run --rm --entrypoint preflight node; then
    echo "Empty source accepted" >&2
    exit 1
fi
echo synthetic > "$SPAREROOM_SOURCE/sample"
docker compose run --rm --entrypoint preflight node
docker compose run --rm --entrypoint sh node -ec '
    test ! -w /backup/sample
    test -w /storage
    echo persisted > /state/probe
'
docker compose run --rm --entrypoint sh node -ec 'grep -qx persisted /state/probe'
docker compose up -d
# Laravel checks the HTTP Host against APP_URL in the image. Use its configured
# name while forcing the address to the published IPv4 loopback port.
curl -fsS --retry 10 --retry-delay 1 --retry-connrefused \
    --resolve localhost:8000:127.0.0.1 http://localhost:8000/healthz | grep -qx ok
grep -qx synthetic "$SPAREROOM_SOURCE/sample"
