#!/bin/sh
# Run once, locally. Only this short-lived process can see all five private volumes.
set -eu
umask 077
nodes="source worker1 worker2 worker3 recovery"
for node in $nodes; do
    test -d "/$node" && test -z "$(ls -A "/$node")" || {
        echo "Refusing initialization. /$node must be an empty state volume." >&2
        exit 1
    }
done
cd "$(mktemp -d)"
mkdir public
openssl rand -out public/cluster 16
openssl rand -out public/account 16
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj /CN=SpareRoom -keyout ca.key -out ca.pem -addext basicConstraints=critical,CA:TRUE
openssl x509 -in ca.pem -outform der -out public/ca.der
for node in $nodes; do
    openssl rand -out "public/$node.id" 16
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$node" -keyout key.pem -out request.csr
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=clientAuth,serverAuth\n' "$node" > extensions
    openssl x509 -req -in request.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 825 -extfile extensions -outform der -out "public/$node.der"
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform der -out "/$node/tls.pk8"
    openssl genpkey -algorithm ed25519 -out signing.pem
    openssl pkey -in signing.pem -outform der -out signing.der
    tail -c 32 signing.der > "/$node/signing"
    openssl pkey -in signing.pem -pubout -outform der -out public.der
    tail -c 32 public.der > "public/$node.pub"
    printf '%s' "$node" > "/$node/role"
done
openssl genpkey -algorithm ed25519 -out authority.pem
openssl pkey -in authority.pem -outform der -out authority.der
tail -c 32 authority.der > /source/authority
openssl pkey -in authority.pem -pubout -outform der -out public.der
tail -c 32 public.der > public/authority.pub
for node in $nodes; do
    cp -r public "/$node/"
    mkdir "/$node/history"
done
openssl rand -out /source/cache-key 32
openssl rand -hex 32 > /source/setup
echo "Cluster initialized. Start the services and read the one-time code with docker compose exec source cat /state/setup."
