#!/bin/sh
set -eu
umask 077
if [ "$#" -eq 0 ]; then
    if [ ! -f /state/roster.json ] && [ -n "${SPAREROOM_SETUP_CODE:-}" ]; then
        preflight --bootstrap
        SR_WIZARD=1 exec spareroom-web
    fi
    preflight --startup
    exec spareroom-web
fi
certificate() {
    out=$1
    cd "$(mktemp -d)"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=SpareRoom-$name" -keyout ca.key -out ca.pem -addext basicConstraints=critical,CA:TRUE
    openssl x509 -in ca.pem -outform der -out "$out"/ca.der
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name" -keyout key.pem -out request.csr
    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=clientAuth,serverAuth\n' "$name" > extensions
    openssl x509 -req -in request.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 825 -extfile extensions -outform der -out "$out"/leaf.der
    openssl pkcs8 -topk8 -nocrypt -in key.pem -outform der -out "$out"/tls.pk8
}
if [ "$1" = prepare-move ]; then
    name=$3
    case "$name" in *[!a-z0-9-]*|'') exit 2 ;; esac
    mkdir -p /state/staged
    certificate /state/staged
fi
if [ "$1" = init ]; then
    name=${2:?Specify a lowercase username and a reachable address}
    case "$name" in *[!a-z0-9-]*|'') exit 2 ;; esac
    if [ ! -f /state/role ]; then
        test -z "$(ls -A /state)" || { echo "Refusing nonempty state." >&2; exit 1; }
        certificate /state
        for key in signing authority cache-key; do openssl rand -out "/state/$key" 32; done
        for id in device account; do openssl rand -out "/state/$id" 16; done
        mkdir /state/invites /state/history
        if [ "${SR_WIZARD_INIT:-}" = 1 ]; then
            printf '%s' "$SPAREROOM_SETUP_CODE" > /state/setup
        else
            openssl rand -hex 32 > /state/setup
        fi
        printf host > /state/role
    fi
fi
test "$(cat /state/role)" = host
exec spareroom-web "$@"
