#!/usr/bin/env bash
set -euo pipefail
root=$(mktemp -d)
export SPAREROOM_SOURCE="$root/source" SPAREROOM_INTERVAL=0
export SPAREROOM_PORT=18100 SPAREROOM_RECOVERY_PORT=18101
export COMPOSE_PROJECT_NAME="srdrill$(date +%s)$$"
mkdir "$SPAREROOM_SOURCE"
chmod 755 "$SPAREROOM_SOURCE"
cleanup() {
    docker compose logs --tail 20 || true
    docker compose down --volumes
    rm -rf -- "$root"
}
trap cleanup EXIT
docker compose build source
docker compose run --rm init
if docker compose run --rm init; then
    echo 'Reinitialization accepted' >&2
    exit 1
fi
if docker compose run --no-deps --rm --entrypoint preflight source; then
    echo 'Empty mount accepted' >&2
    exit 1
fi
mkdir -m 755 "$SPAREROOM_SOURCE/nested"
printf 'A real backup round trip' > "$SPAREROOM_SOURCE/nested/hello.txt"
printf 'not selected' > "$SPAREROOM_SOURCE/other.txt"
truncate -s 4194305 "$SPAREROOM_SOURCE/big.bin"
docker compose up -d
curl -fsS --retry 10 --retry-delay 1 --retry-connrefused \
    "http://localhost:$SPAREROOM_PORT/healthz" | grep -qx ok
docker compose exec -T source test ! -w /backup/other.txt
node tests/browser.mjs source
# The second snapshot must reuse the four original chunks on two workers each.
count_chunks() {
    for service in "$@"; do
        docker compose exec -T "$service" find /storage/chunks -type f
    done | wc -l
}
test "$(count_chunks worker1 worker2 worker3)" -eq 8
docker compose stop -t 2 source worker1
docker compose rm -f source
docker volume rm "${COMPOSE_PROJECT_NAME}_source-state"
rm -rf -- "$SPAREROOM_SOURCE"
docker compose restart -t 2 worker2 worker3
node tests/browser.mjs recovery
# Each survivor must regain a full set without the source or its private keys.
for _ in {1..70}; do
    if [[ $(count_chunks worker2 worker3) -eq 8 ]]; then
        exit 0
    fi
    sleep 1
done
echo 'Automatic repair did not finish' >&2
exit 1
