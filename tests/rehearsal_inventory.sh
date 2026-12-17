#!/bin/sh
# Run through the rehearsal node's stdin. The optional root is for local tests.
set -eu
export LC_ALL=C
root=${1:-/storage}
shard='[0-9a-f][0-9a-f]'
stage='.tmp[A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9][A-Za-z0-9]'
# Do not stat writer temporaries, which can disappear mid-scan. Keep other
# files in the report so verification still rejects unexpected paths.
find "$root/chunks" "$root/metadata" \
    \( -path "$root/chunks/$shard/$stage" -o -path "$root/metadata/$shard/$stage" \) \
    -prune -o -type f -exec sha256sum '{}' +
