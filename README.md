# SpareRoom

SpareRoom backs up a read-only folder to encrypted storage on friends' servers. Each host can protect its own files, store ciphertext for others and restore a selected file through a browser. The private UI runs on Laravel Rust 0.3.0. The optional recovery-only listener uses its Axum integration.

**[Set up a multi-host group](docs/multi-host.md)** with [one container per machine](compose.host.yaml). Use 3–32 hosts across at least three independent zones, reachable on a private network. Enrollment requires signed invitations and fingerprint checks. Use [browser setup](docs/multi-host.md#set-up-in-the-browser) to choose three Raft voters in distinct zones before sealing. New snapshots need a voting majority. Existing certified backups can be read without the source or a leader if the objects survive.

**[Manage an existing group](docs/operations.md)** to add a host, move an intact device to new hardware, renew its TLS certificate, change a passphrase, drain contributed storage or retire a non-voter. Open **Manage** on your private host to invite members, distribute signed updates, check snapshot copies and change your storage quota and backup schedule. Applying a roster update restarts the service. Any active member can [replace one voter](docs/operations.md#replace-one-voter) with approval from both continuing voters. Owners can [rebalance contributed storage](docs/operations.md#rebalance-contributed-storage) and [expire older snapshots](docs/operations.md#expire-older-snapshots) once or on a recurring schedule, and set separate upload and download limits in Storage.

**Early release for disposable data.** Keep independent backups. Each host has one device. An owner can [pair more devices or replace a lost one](docs/devices.md) with their passphrase and approval from two voting machines. Every active member can invite friends, approve their own invitations and retire other non-voters. Each change requires agreement from voting machines. After losing two voting states, the group can resume publication through [offline majority recovery](docs/majority-recovery.md). [Key replacement](docs/operations.md#change-a-passphrase) protects subsequent captures. Independent security review and the [physical rehearsal](docs/four-zone-rehearsal.md) remain open.

Read the [upgrade procedure and measured limits](docs/upgrade.md) before changing images. For a first test with friends, use the [private trial checklist](docs/friend-trial.md). Four locations let you try a voter handoff and keep two remote storage zones available during one outage.

To run a host behind your own domain, use the [published amd64 and arm64 images and the self-hosting guide](docs/self-hosting.md) for ports, reverse proxy examples and backup monitoring. For an amd64 friend trial you can also [load the exact image tested in CI](docs/tested-image.md) instead of building it on each host.

For an operator-led test across independent machines, follow the [four-zone rehearsal](docs/four-zone-rehearsal.md).

## Try it on one machine

The separate `compose.yaml` runs one source, three storage workers and a recovery gateway. All copies live on the same physical machine. It has separate state and cannot join a multi-host group. Keep these listeners on loopback.

Use Docker Desktop in Linux mode or a Linux Docker host with Compose v2. Run these commands from the folder containing `compose.yaml`. If the cluster is already running, skip to the setup code.

1. Create `backup` in this directory and put a few disposable files in it. An empty folder pauses backup. To use a different directory, set `SPAREROOM_SOURCE` in a local `.env` file before startup. Use an absolute path such as `C:/Users/me/backup-test`. Do not mount the repository, a home directory or a live database.
2. Build the image, initialize the empty state volumes once and start the services.

```sh
docker compose build source
docker compose run --rm init
docker compose up -d
```

3. Get your one-time setup code locally.

```sh
docker compose exec source cat /state/setup
```

4. Open [the source](http://localhost:8000), check the address and accept the trust warning. Paste the code, choose a lowercase username and set a strong, unique passphrase of at least 16 characters. Save it securely. There is no reset. The code is removed after setup.
5. The first backup starts immediately. Select **Back up now** after adding files. Wait for **Complete**, then sign in at [the recovery gateway](http://localhost:8001) with the same credentials. Select a snapshot, open a folder and download a file to a separate location. Use the hostname `localhost` exactly. The browser uses a secure context, WebCrypto and host-only cookies.

Use a current Edge or Chrome for streaming saves. Browsers without a save picker buffer a verified download up to 64 MiB. Sessions expire after two idle minutes or ten minutes total. Sign out and remove downloaded files from borrowed computers.

## Operate

- Run `docker compose ps` and `docker compose logs --tail 50` to inspect the cluster. The source and gateway expose `/healthz` for liveness only. The source also serves [`/healthz/backup` and `/metrics`](docs/self-hosting.md#monitor-backups) for alerting.
- Run `docker compose stop` and `docker compose start` to pause and resume. Rebuild with `docker compose build source` followed by `docker compose up -d`. Never remove the named volumes or run `docker compose down -v` on a cluster you intend to keep. Initialization refuses nonempty state.
- The read-only bind must exist and be readable by UID 10001. Use stable directory trees. Missing, empty or unstable sources can pause a run. Links and special files are skipped. The multi-host service accepts [explicitly registered read-only mounts](docs/source-mounts.md) directly under the source. Other nested mounts are rejected. Changes on the host during a scan can still yield an inconsistent view. Use a filesystem snapshot or atomic export for changing data.
- Every completed snapshot stays in history by default. Unchanged chunks can be reused after workers verify the bytes and return signed receipts. New metadata, interrupted writes and abandoned reservations on disk can consume space. The single-machine deployment has no automatic deletion or quota drain. Storage usage includes filesystem blocks and staging files. State volumes are separate.
- After a worker outage, surviving workers check the history and repair missing encrypted copies approximately every 45 seconds, subject to quota. Verify with `docker compose logs worker1 worker2 worker3`. An offline worker, a full disk or corruption can still make an object unavailable. The worker repair counter resets on restart.
- For a local outage drill, wait for a completed backup, run `docker compose stop source worker1`, then restore through port 8001. Bring the services back with `docker compose start worker1 source`.

| Optional setting in `.env` | Default | Purpose |
| --- | --- | --- |
| `SPAREROOM_SOURCE` | `./backup` | Read-only source directory |
| `SPAREROOM_INTERVAL` | `3600` | Seconds between scheduled runs, minimum 60. Use 0 for startup and manual runs only |
| `SPAREROOM_QUOTA_BYTES` | `10737418240` | Per-worker cap in bytes. Each worker also leaves 15% disk headroom |
| `SPAREROOM_PORT` | `8000` | Local source UI |
| `SPAREROOM_RECOVERY_PORT` | `8001` | Local read-only recovery UI |

## Verify

```sh
docker build --target verify --progress=plain .
```

This runs formatting, Clippy, Rust workspace tests, Node tests, mutual TLS tests and cross-language recovery fixtures. For the [disposable browser drill](tests/container.sh), use Linux, Node 24, Docker Compose, and ports 18100 and 18101. The drill removes only its temporary project, volumes and files.

```sh
npm ci --prefix tests --ignore-scripts
tests/node_modules/.bin/playwright-core install --with-deps chromium
bash tests/container.sh
```

For the [five-host drill](tests/multihost.mjs), use the same browser dependencies, Docker and free loopback ports 18400–18404, 18500–18504 and 18600–18604. The vault fixture uses Python 3 on Linux or the Docker image `python:3.14-slim` on Windows. The drill enrolls four hosts, adds a fifth, exercises signed changes and tests recovery under failure. Independent Compose projects communicate through a TCP forwarder on separate bridges. The test creates disposable data and removes the test containers and volumes.

```sh
docker build -t spareroom:host .
node tests/multihost.mjs
```

Run `node tests/dashboard.mjs --zone-change` for [zone changes](docs/zone-changes.md) on ports 21700–21904. Run `node tests/dashboard.mjs` against the same image to [set up four separate hosts through the browser](tests/dashboard.mjs), select voters, test both recovery boundaries, check receipts, drain storage, roll out a TLS change, add a fifth host, replace a voter, migrate over-quota data and reclaim expired objects while restoring a shared chunk. Reserve loopback ports 18700–18704, 18800–18804 and 18900–18904. Run `node tests/dashboard.mjs --majority-loss` to exercise offline voter recovery and timed transfers, or add `--fresh-voter` to lose the founder and enroll a replacement during the drill. These variants use the same port ranges offset by 1000 and 2000 respectively.

See [local formats and limitations](docs/local-cluster.md), the [design](DESIGN.md), [roadmap](ROADMAP.md) and [development checks](AGENTS.md). The placement simulator remains a test and research tool. The running services use real files, sockets and receipts.

## License

[MIT](LICENSE). The [separate recovery bundle prototype](docs/recovery-bundle-v1.md) uses the npm version in the web lockfile. The self-hosted Argon2id and streaming SHA-256 modules are from hash-wasm 4.12.0. See its [license](web/assets/vendor/hash-wasm.LICENSE) and [notices](web/assets/vendor/NOTICES).
