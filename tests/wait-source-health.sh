#!/usr/bin/env bash
# Only probes a disposable node's loopback health route.
set -euo pipefail
port=${1:-}
expected=${2:-ok}
[[ $expected == ok || $expected == setup ]] || exit 2
if [[ ! $port =~ ^[1-9][0-9]{0,4}$ ]] || ((port > 65535)); then
    echo 'Expected a valid loopback port' >&2
    exit 2
fi

for attempt in {1..12}; do
    if result=$(curl -fsS --noproxy '*' --resolve "localhost:$port:127.0.0.1" \
        --connect-timeout 1 --max-time 2 "http://localhost:$port/healthz"); then
        if [[ $result == "$expected" ]]; then
            exit 0
        fi
        echo 'Unexpected node health response' >&2
        exit 1
    else
        status=$?
        case $status in
            7|28|52|56) ;; # Refused, timed out, closed, or reset during startup.
            *) exit "$status" ;;
        esac
    fi
    if (( attempt < 12 )); then sleep 1; fi
done
echo 'Node did not become healthy after 12 attempts' >&2
exit 1
