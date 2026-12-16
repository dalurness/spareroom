# Working on SpareRoom

Read [DESIGN.md](DESIGN.md) for the recovery contract and [ROADMAP.md](ROADMAP.md) for the next testable milestone. The repository is the source of truth across implementation sessions. Follow the roadmap milestone order and keep unfinished acceptance criteria visible.

## Development workflow

- Start with the smallest failing test for the requested behavior. Prefer a simulated clock, deterministic IDs and an in-memory network for placement and failure scenarios.
- Start the web layer in the Laravel Rust crate under `web/`. Laravel Rust is the preferred candidate, not yet a permanent framework decision: keep the plain Axum baseline and the streaming and footprint benchmark on the roadmap.
- Keep Rust domain logic independent of HTTP, SQLite and the chosen web framework. Inject time, storage and transport at the boundary. Keep the release deployment to one image with two user-managed paths.
- Make retries idempotent and persist enough state to resume after crashes. Version on-disk formats and network messages. Include compatibility fixtures when changing either.
- Install the Protocol Buffers compiler (`protoc`) for native Rust builds; the container build supplies it.
- Once the Rust workspace exists, run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`. Report skipped checks and why. For document-only changes check relative links and consistency with the recovery contract.
- Update the design when behavior changes. Check off roadmap items only with evidence from a corresponding test or benchmark.

## Invariants to protect

- Default each device to its owner's stable zone. Honor explicit shared zones across owners. Count distinct eligible remote zones, never devices or the source copy.
- Workers must be able to repair encrypted objects without owner keys. Browsing a directory must fetch zero file chunks. Keep the ordinary browser recovery path independent of the source device.
- A partition may cause excess copies. Never let it authorize destructive cleanup. Require verified durable replacements and a committed, generation-specific release. Preserve retained snapshots when a device disappears.
- Keep the source read-only. Treat missing mounts as faults. Enforce quotas at the receiver, including temporary writes and reservations.
- Keep public recovery separate from node administration. Show the gateway trust warning before credentials. Use synthetic data in tests and examples. Never commit keys, recovery bundles, real vaults or environment secrets.
- Use maintained libraries for cryptography and consensus. Document unresolved security assumptions before handling real data.
