# SpareRoom implementation roadmap

[Design and acceptance criteria](DESIGN.md) · Status: local storage and Laravel Rust prototypes

Run `cargo test --workspace` to reproduce the [placement scenarios](tests/placement.rs) and [receiver checks](src/tests.rs). The simulator assumes verified writes and uses synthetic byte counts. It prefers diverse owners and uses capacity-weighted rendezvous ranking with a synthetic cluster ID and stable quota and disk limits. Cluster-wide receipt reconciliation and safe release remain open.

## 0. Contracts and feasibility

- [x] Scaffold the Rust workspace and CI checks from [AGENTS.md](AGENTS.md).
- [x] Model accounts, devices, effective zones, quotas, reservations and immutable receipts. Test default zones, shared overrides and changes to existing assignments.
- [x] Simulate the 60 GB three-peer example in the design, including a returning peer and insufficient space.
- [x] Add a Laravel Rust web prototype that reads a synthetic coverage result from the framework-independent simulator.
- [ ] Compare Laravel Rust and plain Axum using identical streaming and UI workloads. Record image size, memory, CPU and build times.
- [ ] Select maintained consensus and cryptography dependencies. Document quorum recovery, browser interoperability and signed format test vectors.

## 1. Write a distributed snapshot

- [x] Verify [prototype container startup and persistent state](tests/container.sh) on Linux CI.
- [ ] Test nested read-only sources and host mount loss before enabling publication.
- [ ] Build the single-image deployment with read-only sources, contributed storage and persistent state. Detect missing mounts.
- [x] Implement and test local immutable ciphertext storage: bounded streaming, size and SHA-256 verification, atomic publication without replacement, and integrity checks after reopening.
- [x] Define and test a versioned Ed25519 worker receipt with independent verification fixtures.
- [x] Persist local pending transfers and signed receipts, and verify idempotent replay across restart.
- [ ] Implement [invitation-only membership](DESIGN.md#invitation-only-membership). Test closed signup, local bootstrap, unauthorized issuers, link previews, competing claims, forwarded links, approval, expiry, revocation, replay, quorum loss and independent device pairing.
- [ ] Enroll devices and authenticate peers. Gate the local transfer journal on quota reservations and authenticated uploads; reconcile staged and unreceipted objects on restart.
- [ ] Encrypt chunks and manifests, publish signed snapshot heads and distinguish pending, recoverable and protected states.
- [ ] Prove two-zone coverage with three remote workers and a dataset split across them.

## 2. Recover through a browser

- [x] Verify [single-use recovery proofs](docs/recovery-login-v1.md) and recheck the current key before browser reads.
- [x] Verify signed [account lookup records](docs/recovery-catalog-v1.md), revocations, version conflicts and bundle integrity in a local projection.
- [x] Persist signed records, revision high-water marks and quarantine atomically across a local gateway restart.
- [x] Pull exact signed account records and revocations over scoped mutual TLS; verify stale-key rejection across gateways.
- [x] Compose consent, signed catalog lookup, single-use proof and expiring scoped sessions in the gateway state machine.
- [x] Test the origin-pinned Laravel warning and consent routes without exposing admin or credential fields.
- [x] Verify bounded Laravel challenge, proof, session and logout routes against a synthetic signed catalog.
- [x] Connect same-origin browser challenge and proof calls without transmitting a passphrase or key.
- [x] Verify local [Argon2id recovery bundle unlock](docs/recovery-bundle-v1.md) and separate non-extractable browser keys.
- [ ] Replicate account recovery records. Implement the gateway warning, challenge authentication, session expiry and account isolation.
- [x] Fetch bounded, digest-verified objects over authenticated peer sessions given an exact trusted read grant.
- [x] Resolve recovery read grants against a published head inventory, a scoped session, and current signed worker receipts.
- [ ] Browse encrypted metadata without content reads. Stream and verify only the selected file, including retry on corruption.
- [ ] Destroy the source and restore through a gateway that holds none of the requested chunks. Verify bytes in a fresh browser.

## 3. Repair and rebalance

- [ ] Implement peer loss detection, additive repair, periodic scrubbing and reconciliation without owner keys.
- [ ] Support quota changes, draining, zone changes and bounded bandwidth. Report blocked migrations.
- [ ] Gate releases on committed placement decisions. Exercise partitions, lost voting majority, stale releases, interrupted writes and returning peers.

## 4. Operate the cluster

- [ ] Show logical coverage, replica locations, hosted bytes, reservations, progress and simulated zone loss.
- [ ] Add device management, snapshot history, retention preview and safe reclamation for shared chunks.
- [ ] Validate dashboard totals against fixtures and test large transfers under memory and disk pressure.

## 5. Prove disaster recovery

- [ ] Publish the atomic export contract and implement a reference vault exporter and read-only browser viewer.
- [ ] Recover one synthetic password with only cluster credentials. Verify behavior when a vault needs another secret.
- [ ] Run the four-zone disaster drill from DESIGN.md, including two unavailable voters, then reconcile and clean up.
- [ ] Complete the security review, publish deployment and recovery instructions and record pilot measurements before using real vaults.
