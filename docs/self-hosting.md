# Self-host behind your own domain

SpareRoom ships as one container image per host. This page covers how a member puts that host on their own network and domain, for example `spareroom.alice.example` for friends' peers and `restore.alice.example` for browser recovery. Follow [multi-host setup](multi-host.md) for enrollment; this page covers networking, the image and monitoring.

## The three ports

| Container port | Purpose | Who reaches it | How to expose it |
| --- | --- | --- | --- |
| 8000 | Private dashboard: setup, backups, group management | Only you, on the host | Loopback only. Use an SSH tunnel from another computer. **Never** put it behind a proxy. |
| 8443 | Peer traffic with pinned mutual TLS | Enrolled friends' hosts | Forward **raw TCP**. Do not terminate TLS in a proxy; peers check each other's exact certificates. |
| 8001 | Optional read-only recovery site | You or a friend on a borrowed computer | Through your HTTPS reverse proxy at a dedicated subdomain. |

The dashboard checks that the browser address is exactly `http://localhost:PORT`. From another computer run `ssh -N -L 8000:127.0.0.1:8000 you@your-server` and open `http://localhost:8000`.

## Use the published image

Images for `linux/amd64` and `linux/arm64` are published to the GitHub Container Registry after every check on `main` passes. Version tags such as `v0.2.0` publish `:0.2.0` and `:latest`.

```dotenv
# .env next to compose.host.yaml
SPAREROOM_IMAGE=ghcr.io/dalurness/spareroom:main
```

Run `docker compose -f compose.host.yaml up -d --no-build`. Every member of a group should run the same version; read the [upgrade procedure](upgrade.md) before changing it. Pin a digest (`ghcr.io/dalurness/spareroom@sha256:...`) for repeatable installs. You can check where an image came from with `gh attestation verify oci://ghcr.io/dalurness/spareroom:main --owner dalurness`. The amd64 image is the exact archive exercised by the multi-host drills; the arm64 image is built from the same commit and smoke-checked.

## Peer port: subdomain and TCP forward

1. Create a DNS name for the host, such as `spareroom.alice.example`. Dynamic DNS works: peers resolve the name on every connection.
2. On the router, forward TCP 8443 (or another external port) to the host. In `.env`, set `SPAREROOM_BIND` to the host's LAN address, or `0.0.0.0`, so Docker publishes the peer port beyond loopback.
3. Advertise the endpoint as `spareroom.alice.example:8443` during enrollment. Use lowercase. Include the port if it is not 8443.

Only enrolled peers with pinned certificates can complete the TLS handshake, but the port is still reachable by anyone. A private overlay such as WireGuard or Tailscale between members avoids publishing it at all; advertise the overlay address instead.

If a TCP proxy sits in front of the host, it must pass connections through untouched: HAProxy `mode tcp`, or a Traefik TCP router with `HostSNI(`*`)` and `tls.passthrough: true` on a dedicated entry point.

## Recovery subdomain behind a reverse proxy

Enable the [recovery listener](multi-host.md#optional-separate-recovery-listener) with `compose.recovery.yaml`:

```dotenv
SPAREROOM_RECOVERY_ORIGIN=https://restore.alice.example
SPAREROOM_RECOVERY_PORT=8001
SPAREROOM_CLIENT_IP_HEADER=X-Real-IP
```

The proxy must pass the original `Host` and `Origin` headers, must not cache responses, and must **overwrite** the client-address header with the address it observed. That lets SpareRoom limit sign-in attempts per visitor (10 per minute) instead of across all visitors. If you cannot guarantee the header is overwritten, leave `SPAREROOM_CLIENT_IP_HEADER` empty.

Caddy:

```caddyfile
restore.alice.example {
    reverse_proxy 127.0.0.1:8001 {
        header_up X-Real-IP {remote_host}
    }
}
```

nginx:

```nginx
server {
    listen 443 ssl;
    server_name restore.alice.example;
    # ssl_certificate ... as usual
    location / {
        proxy_pass http://127.0.0.1:8001;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_buffering off;
        proxy_cache off;
        limit_req zone=spareroom burst=20 nodelay;   # define the zone in http {}
    }
}
```

Traefik (Docker labels or file provider) passes `Host` through and sets `X-Real-IP` itself; add a `rateLimit` middleware keyed on the client IP. If Traefik runs behind another TCP forwarder, enable the PROXY protocol on its entry point so it sees real visitor addresses.

Keep the recovery site private if you can, for example limited to your home network or VPN. Anyone who knows a username can request that account's encrypted key bundle and try to guess the passphrase offline, so long random passphrases matter. The site never offers setup, backups or group administration.

## Monitor backups

The private listener serves two read-only monitoring endpoints. They contain no file names or error text.

- `GET /healthz/backup` answers `200` while backups are healthy and `503` after a failed or paused run, or when no run has succeeded within two scheduled intervals plus an hour. Hosts without a source, and manual schedules, only report failed runs. Point an uptime checker such as Uptime Kuma or a cron job on the host at `http://localhost:8000/healthz/backup`.
- `GET /metrics` serves Prometheus text: `spareroom_backup_healthy`, last success and failure timestamps, success and failure counters, consecutive failures, the schedule and the number and age of snapshots.

```sh
curl -fsS http://localhost:8000/healthz/backup || echo "SpareRoom backups need attention"
```

Requests must use the host name `localhost` with the dashboard port, as for the dashboard itself; a Prometheus running on the host can scrape the target `localhost:8000`. Counters reset when the container restarts. The dashboard remains the place to inspect peers, copies and storage.
