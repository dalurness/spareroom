# SpareRoom

SpareRoom is an in-development, self-hosted backup service for people who want to exchange encrypted off-site storage with friends. The goal is to recover a file in a browser even after losing the source server and its local state.

**Prototype only.** The placement engine uses synthetic byte counts. The local worker storage crate is tested separately and is not yet connected to a distributed backup or recovery path. Do not point it at real backups or expose it publicly.

## Run the prototype

With [rustup](https://rustup.rs/) installed, run from the repository root:

```sh
cargo test --workspace --locked
cargo run -p spareroom-web --locked
```

Open http://localhost:8000 to see synthetic replica coverage. The `/healthz` endpoint only checks that the process responds; it does not indicate that a backup is protected. The Laravel Rust web crate is separate from the placement simulator. If you change the listener port, set `SERVER_PORT` and `APP_URL` to match the URL you open.

## Continue development

- [Worker storage](storage/src/lib.rs) installs and verifies opaque ciphertext envelopes on a local Linux volume.
- [DESIGN.md](DESIGN.md) is the backup, deployment, and disaster recovery contract.
- [ROADMAP.md](ROADMAP.md) tracks verified implementation milestones.
- [AGENTS.md](AGENTS.md) lists development checks and invariants.
