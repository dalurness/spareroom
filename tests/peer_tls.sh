#!/usr/bin/env bash
set -euo pipefail
export SPAREROOM_TLS_FIXTURE
SPAREROOM_TLS_FIXTURE=$(mktemp -d)
trap 'rm -rf -- "$SPAREROOM_TLS_FIXTURE"' EXIT
(
  cd "$SPAREROOM_TLS_FIXTURE"
  umask 077
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=test-ca -keyout ca.key -out ca.pem -addext basicConstraints=critical,CA:TRUE
  openssl x509 -in ca.pem -outform der -out ca.der
  for name in sender receiver stranger; do
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name" -keyout "$name.key" -out "$name.csr"
    printf 'subjectAltName=DNS:%s.test\nextendedKeyUsage=clientAuth,serverAuth\n' "$name" > extensions
    openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile extensions -out "$name.pem"
    openssl x509 -in "$name.pem" -outform der -out "$name.der"
    openssl pkcs8 -topk8 -nocrypt -in "$name.key" -outform der -out "$name.pk8"
  done
)
cargo test --locked -p spareroom-web --test peer_tls -- --ignored
