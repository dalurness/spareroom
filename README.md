# SpareRoom

SpareRoom is an in-development, self-hosted backup service for people who want to exchange encrypted off-site storage with friends. The goal is to recover a file in a browser even after losing the source server and its local state.

**Prototype only.** The placement engine uses synthetic byte counts. The local worker storage crate is tested separately and is not yet connected to a distributed backup or recovery path. Do not point it at real backups or expose it publicly.

## Verify locally with Docker Desktop

From the repository root, use the Linux engine and BuildKit. The verification stage uses the pinned Rust toolchain, Node 24, temporary TLS credentials and synthetic input. It needs no host data mounts or published ports.

```sh
docker build --target verify --progress=plain .
docker build --tag spareroom:local .
```

The first command runs the workspace, browser, TLS and recovery interoperability tests, formatting and Clippy. The second builds the runtime image separately. Use `--no-cache-filter verify` with Docker Buildx to rerun the checks without cached test results.

## Run the prototype

With [rustup](https://rustup.rs/) installed, run from the repository root:

```sh
cargo test --workspace --locked
cargo run -p spareroom-web --locked
```

Open http://localhost:8000 to see synthetic replica coverage. The `/healthz` endpoint only checks that the process responds; it does not indicate that a backup is protected. The Laravel Rust web crate is separate from the placement simulator. If you change the listener port, set `SERVER_PORT` and `APP_URL` to match the URL you open.

## Linux container smoke test

Use only a stable, synthetic tree. The image runs the prototype and reports inventory counts at startup. It does not yet create backups. From the repository root on a Linux Docker host with Compose v2, run `bash tests/container.sh`. The test uses sudo to assign a disposable storage directory to UID 10001 and removes its own Compose project and volume on exit.

For a longer local trial, set `SPAREROOM_SOURCE` to an existing nonempty readable directory and `SPAREROOM_STORAGE` to a separate directory writable by UID 10001. Run `docker compose up --build`. The UI binds to host loopback on port 8000. Use `docker compose down` to stop it while retaining state.

The startup check requires three distinct Linux mounts with the expected modes. It rejects nested mounts for now, including additional source mounts. It cannot detect an underlying host disk disappearing behind a bind mount or prevent concurrent host path substitutions. Use a stable test tree. The scanner reports skipped links and special files without reading file contents.

## Continue development

- [Worker storage](storage/src/lib.rs) installs and verifies opaque ciphertext envelopes on a local Linux volume.
- [DESIGN.md](DESIGN.md) is the backup, deployment, and disaster recovery contract.
- [ROADMAP.md](ROADMAP.md) tracks verified implementation milestones.
- [AGENTS.md](AGENTS.md) lists development checks and invariants.
