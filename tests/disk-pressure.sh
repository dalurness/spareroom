#!/usr/bin/env bash
# Creates a bounded, disposable filesystem. Never use a worker data volume.
set -euo pipefail
root=$(mktemp -d)
cleanup() {
    if mountpoint -q -- "$root"; then
        sudo umount -- "$root"
    fi
    rmdir -- "$root"
}
trap cleanup EXIT
sudo mount -t tmpfs -o "size=8M,mode=0700,uid=$(id -u),gid=$(id -g),nodev,nosuid,noexec" tmpfs "$root"
SPAREROOM_TEST_DISK="$root" cargo test --locked -p spareroom-storage --test disk_pressure -- --ignored --exact full_disk_does_not_acknowledge_or_damage_an_existing_object
