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
profile() {
    if [[ -n ${SPAREROOM_PROFILE_OUT:-} ]]; then
        python3 tests/container_profile.py "$@" | tee -a "$SPAREROOM_PROFILE_OUT"
    fi
}
SECONDS=0
docker compose build source
profile image spareroom:local "$SECONDS"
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
(
    cd "$SPAREROOM_SOURCE"
    sha256sum big.bin
    cd nested
    sha256sum hello.txt
) > "$root/restore-expected.sha256"
expected_chunks=4
if [[ ${SPAREROOM_PRESSURE:-0} == 1 ]]; then
    export SPAREROOM_PRESSURE_SHA
    export SPAREROOM_PRESSURE_CHUNKS=${SPAREROOM_PRESSURE_CHUNKS:-17}
    SPAREROOM_PRESSURE_SHA=$(python3 tests/pressure-fixture.py "$SPAREROOM_SOURCE/pressure.bin" \
        "$SPAREROOM_PRESSURE_CHUNKS")
    # Each small file adds one chunk. Keep the count a multiple of three
    # so rotating through the fixture leaves ordinary replica pairs intact.
    mkdir -m 755 "$SPAREROOM_SOURCE/zz-scrub"
    for n in {1..84}; do
        printf 'Distinct scrub fixture %03d\n' "$n" > "$SPAREROOM_SOURCE/zz-scrub/$n.txt"
    done
    expected_chunks=$((4 + SPAREROOM_PRESSURE_CHUNKS + 84))
fi
# Ordinary nested folders are fine. A separately mounted directory must
# fail closed until per-mount source identity tracking exists.
# Docker cannot create a mount point inside the read-only parent bind.
# Pre-create it on the host so the preflight binary actually runs.
mkdir "$root/injected" "$SPAREROOM_SOURCE/injected"
if output=$(docker compose run --no-deps --rm -v "$root/injected:/backup/injected:ro" --entrypoint preflight source 2>&1); then
    echo 'Unexpected nested mount accepted' >&2
    exit 1
fi
if ! grep -Fq 'unexpected nested mount at /backup/injected' <<<"$output"; then
    printf '%s\n' "$output" >&2
    exit 1
fi
rmdir "$SPAREROOM_SOURCE/injected"
docker compose up -d
bash tests/wait-source-health.sh "$SPAREROOM_PORT"
docker compose exec -T source test ! -w /backup/other.txt
docker compose exec -T source preflight --mount-token | grep -Eq '^[0-9a-f]{64}$'
profile idle 5 source recovery worker1 worker2 worker3
node tests/browser.mjs source
profile after_backup 0 source recovery worker1 worker2 worker3
# Assert the shape of the placement, not just its aggregate size. Three
# isolated worker volumes must each store a non-empty proper subset, and
# every object must have exactly two copies, each on a different worker.
inventory() {
    docker compose exec -T "$1" find /storage/chunks -type f | LC_ALL=C sort
}
for service in worker1 worker2 worker3; do
    inventory "$service" > "$root/$service.initial"
    copies=$(wc -l < "$root/$service.initial")
    test "$copies" -gt 0 && test "$copies" -lt "$expected_chunks" || {
        echo "Expected a split dataset on $service; found $copies chunks." >&2
        exit 1
    }
    # One object cannot be counted twice on the same worker.
    test "$(LC_ALL=C uniq "$root/$service.initial" | wc -l)" -eq "$copies"
done
LC_ALL=C sort "$root/"worker*.initial | LC_ALL=C uniq -c > "$root/replicas"
awk -v expected="$expected_chunks" '
    $1 != 2 || NF != 2 || split($2, path, "/") != 5 || path[2] != "storage" || path[3] != "chunks" ||
    path[4] !~ /^[0-9a-f]+$/ || length(path[4]) != 2 ||
    path[5] !~ /^[0-9a-f]+$/ || length(path[5]) != 64 ||
    substr(path[5], 1, 2) != path[4] { invalid=1 }
    END { exit (invalid || NR != expected) }
' "$root/replicas"
awk '{print $2}' "$root/replicas" > "$root/expected"
echo "Verified two copies of each of $expected_chunks chunks split across three workers."
if [[ ${SPAREROOM_PRESSURE:-0} == 1 ]]; then
    # Both survivors must discover these deficits in the same latest
    # snapshot. More than 64 unique deficits cannot fit in a single tick.
    lost=$(wc -l < "$root/worker1.initial")
    test "$lost" -gt 64 || { echo "Fixture only needs $lost repairs" >&2; exit 1; }
    echo "The offline worker held $lost distinct chunks; repair must span multiple ticks."
fi

# Recovery has only its own /state mount and a read-only root. Assert it
# never stores chunk files, including after the first fresh-browser restore.
gateway=$(docker compose ps -q recovery)
test "$(docker inspect --format '{{range .Mounts}}{{if ne .Type "tmpfs"}}{{println .Destination}}{{end}}{{end}}' "$gateway")" = /state
test "$(docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$gateway")" = true
assert_storage_less() {
    local files
    files=$(docker compose exec -T recovery find /storage /backup -type f)
    test -z "$files"
}
assert_storage_less
docker compose stop -t 2 source worker1
docker compose rm -f source
docker volume rm "${COMPOSE_PROJECT_NAME}_source-state"
rm -rf -- "$SPAREROOM_SOURCE"
docker compose restart -t 2 worker2 worker3
mkdir -m 700 "$root/restored"
SPAREROOM_SELECTED_OBJECTS="$root/selected" SPAREROOM_RESTORE_DIR="$root/restored" node tests/browser.mjs recovery
python3 tests/rehearsal_restore.py "$root/restore-expected.sha256" "$root/restored"
assert_storage_less
echo 'Fresh browser restored selected files through a gateway with no stored chunks.'
# Each survivor must regain every original object, not simply report the
# expected aggregate count, without the source or its private keys.
repaired() {
    inventory worker2 > "$root/worker2.current"
    inventory worker3 > "$root/worker3.current"
    cmp -s "$root/expected" "$root/worker2.current" &&
        cmp -s "$root/expected" "$root/worker3.current"
}
for _ in {1..260}; do
    if repaired; then
        break
    fi
    sleep 1
done
if ! repaired; then
    echo 'Automatic repair did not restore the exact inventory on both workers' >&2
    exit 1
fi
awk -F / '{print $NF}' "$root/expected" > "$root/baseline.ids"
for service in worker2 worker3; do
    docker compose exec -T "$service" find /storage/chunks -type f -exec sha256sum '{}' + \
        > "$root/$service.sha256"
    test "$(wc -l < "$root/$service.sha256")" -eq "$expected_chunks"
done
python3 tests/rehearsal_evidence.py "$root/baseline.ids" "$root/worker2.sha256" "$root/worker3.sha256"
echo "Verified ciphertext digests for all $expected_chunks chunks on both repaired workers."

if [[ ${SPAREROOM_PRESSURE:-0} == 1 ]]; then
    restarts=$(docker inspect --format '{{.RestartCount}}' "$gateway")
    docker update --memory 64m --memory-swap 64m "$gateway" >/dev/null
    test "$(docker inspect --format '{{.HostConfig.Memory}}' "$gateway")" -eq 67108864
    SPAREROOM_PRESSURE_READ=1 node tests/browser.mjs recovery
    test "$(docker inspect --format '{{.RestartCount}} {{.State.OOMKilled}}' "$gateway")" = "$restarts false"
    profile after_memory_capped_stream 0 recovery worker2 worker3
fi

# Fault injection is confined to the disposable worker in this random project.
# Restart the survivors to leave a full repair interval for browser fallback.
# Choose a chunk that the browser actually selected and whose original
# replicas were worker2 and worker3, in that order. Corrupting an unrelated
# object would prove repair, but not browser fallback.
LC_ALL=C comm -12 "$root/worker2.initial" "$root/worker3.initial" > "$root/survivor-pair"
object=$(LC_ALL=C comm -12 "$root/survivor-pair" "$root/selected" | sed -n '1p')
[[ $object =~ ^/storage/chunks/[0-9a-f]{2}/[0-9a-f]{64}$ ]]
digest=${object##*/}
docker compose exec -T worker3 sh -c 'test "$(sha256sum "$1" | cut -d" " -f1)" = "$2"' sh "$object" "$digest"
docker compose restart -t 2 worker2 worker3
# Flip one bit without changing the file length, so a length-only check
# could not reject it. Keep the digest to verify the quarantined evidence.
damaged=$(docker compose exec -T worker2 sh -ec '
    byte=$(od -An -N1 -tu1 "$1")
    printf "%b" "\\$(printf "%03o" "$((byte ^ 1))")" |
        dd of="$1" bs=1 count=1 conv=notrunc status=none
    sha256sum "$1" | cut -d" " -f1
' sh "$object")
[[ $damaged =~ ^[0-9a-f]{64}$ && $damaged != "$digest" ]]
SPAREROOM_CORRUPT_OBJECT="$digest" SPAREROOM_THROTTLE_READ=1 node tests/browser.mjs recovery
profile after_throttled_recovery 0 recovery worker2 worker3
assert_repair() {
    docker compose exec -T worker2 sh -c '
        test "$(sha256sum "$1" | cut -d" " -f1)" = "$2" &&
        test -d /storage/quarantine &&
        test "$(find /storage/quarantine -type f -name "$2" -exec sha256sum {} + | cut -d" " -f1)" = "$3"
    ' sh "$object" "$digest" "$damaged"
}
for _ in {1..260}; do
    if assert_repair; then
        break
    fi
    sleep 1
done
assert_repair || { echo 'Corrupt object was not repaired and quarantined' >&2; exit 1; }
profile after_repair 0 recovery worker2 worker3
echo 'Verified peer repair replaced corrupt ciphertext and retained the evidence.'

# Worker startup audits the volume before accepting peer traffic. A
# successful browser fallback alone would mask a worker that never reopened.
docker compose stop -t 2 worker2
# Add a digest-valid unjournaled object, one writer temporary, and a lookalike.
# Only this stopped worker's disposable volume is mounted into the one-off.
audit_orphan=$(docker compose run --rm --no-deps -T --entrypoint sh worker2 -ec '
    digest=$(printf "offline audit orphan" | sha256sum | cut -d" " -f1)
    dir=/storage/chunks/$(printf "%s" "$digest" | cut -c1-2)
    mkdir -p "$dir"
    (
        set -C
        printf "offline audit orphan" > "$dir/$digest"
        printf "partial" > "$dir/.tmpAbC123"
        printf "operator file" > "$dir/.tmpAuditFixture"
    )
    printf "%s/%s" "$dir" "$digest"
')
[[ $audit_orphan =~ ^/storage/chunks/[0-9a-f]{2}/[0-9a-f]{64}$ ]]
docker compose start worker2
audited() {
    docker compose logs --no-color worker2 |
        grep -E 'inventory: .* occupied bytes \([1-9][0-9]* quarantined\), 7 staging bytes; .* 1 orphan, [0-9]+ missing, [0-9]+ corrupt, 1 staged, 1 evidence, 1 unexpected'
}
for _ in {1..30}; do
    if audited; then
        break
    fi
    sleep 1
done
audited || { echo 'Worker restart did not report all disposable audit fixtures' >&2; exit 1; }
SPAREROOM_REPAIRED_OBJECT="$digest" node tests/browser.mjs recovery
assert_repair
staging_reclaimed() {
    docker compose exec -T worker2 sh -ec '
        test ! -e "${1%/*}/.tmpAbC123"
        test "$(cat "$1")" = "offline audit orphan"
        test "$(cat "${1%/*}/.tmpAuditFixture")" = "operator file"
    ' sh "$audit_orphan"
}
for _ in {1..120}; do
    if staging_reclaimed; then
        break
    fi
    sleep 1
done
staging_reclaimed || { echo 'Worker did not safely reclaim the reserved staging file' >&2; exit 1; }
assert_repair
echo 'Restarted worker reclaimed only reserved staging and kept the orphan, lookalike and quarantine evidence.'
