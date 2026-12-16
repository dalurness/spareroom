#!/usr/bin/env bash
# Review input, not a bill of materials, attestation, or advisory scan.
set -euo pipefail
image=${1:?usage: bash tests/image-review-inventory.sh IMAGE_ID}
[[ $image =~ ^sha256:[0-9a-f]{64}$ ]] || { echo 'Pass the full Docker image ID.' >&2; exit 1; }
checkout=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
commit=$(git -C "$checkout" rev-parse --verify HEAD)
printf 'format=spare-room-review-input-v1\ncommit=%s\nimage_id=%s\n' "$commit" "$image"
for file in Cargo.lock rust-toolchain.toml web/package-lock.json tests/package-lock.json; do
    digest=$(git -C "$checkout" show "$commit:$file" | sha256sum)
    printf 'input_sha256=%s  %s\n' "${digest%% *}" "$file"
done
docker run --rm -i --pull never --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --entrypoint /bin/sh "$image" -s <<'CONTAINER'
set -eu
export LC_ALL=C
printf 'openssl_version='
openssl version
printf '\n[copied runtime files and binaries]\n'
sha256sum /usr/bin/openssl /usr/lib/libcrypto.so.3 /usr/lib/libssl.so.3 \
    /etc/ssl/openssl.cnf /usr/local/bin/preflight /usr/local/bin/spareroom-web
printf '\n[installed Debian packages: package version architecture]\n'
packages=$(dpkg-query -W -f='${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n')
printf '%s\n' "$packages" | awk -F '\t' '
    $4 ~ /^ii / {print $1 "\t" $2 "\t" $3; installed++}
    END {if (!installed) exit 1}
'
CONTAINER
