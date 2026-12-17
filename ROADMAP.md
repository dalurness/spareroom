# SpareRoom implementation roadmap

[Design and acceptance criteria](DESIGN.md) · Status: multi-host deployment with signed changes, guarded voter replacement and an offline majority recovery procedure

Run `cargo test --workspace` to reproduce the [placement scenarios](tests/placement.rs) and [receiver checks](src/tests.rs). The simulator assumes verified writes and uses synthetic byte counts. It prefers diverse owners and uses capacity-weighted rendezvous ranking with a synthetic cluster ID and stable quota and disk limits. The live service has opt-in quota migration, owner-approved one-time and recurring expiration, and per-host peer bandwidth limits. See [group operations](docs/operations.md). [Healthy balancing](docs/storage-reconciliation.md) is opt-in. Unexplained orphans remain quarantined or reported for investigation.

## Local pilot evidence

- [x] Run the [single-host deployment](docs/local-cluster.md) with a read-only source, persistent worker journals and separate recovery state. The [container drill](tests/container.sh) checks explicit provisioning, refusal of reinitialization and empty mount handling.
- [x] Use real worker TLS connections, quota checks and verified receipts. Check the exact two-copy inventory across three workers (none has the full dataset), including after a second snapshot reuses unchanged chunks.
- [x] Create and unlock a sealed browser account. The [account tests](web/assets/account.test.mjs) reject incorrect passwords and scopes.
- [x] Restore a selected file and a multi-chunk file through a [fresh browser](tests/browser.mjs) through a dedicated gateway with no storage mount, after deleting the source and taking a worker offline. Verify whole-file digests, metadata-only browsing and logout. Exercise verified worker-to-worker repair on the surviving pair.

These tests cover one owner in a single physical zone.

## Multi-host evidence

[Linux CI verified the full five-host Compose drill](https://github.com/dalurness/spareroom/actions/runs/49282051440), including the changed snapshot, source destruction, browser recovery and two-copy repair. The [TLS-terminated run](https://github.com/dalurness/spareroom/actions/runs/49305008730) repeated source-loss recovery through the dedicated HTTPS listener and verified cookie clearing on logout. These are simulated zones on one Docker machine.

The [five-host drill](tests/multihost.mjs) uses separate Compose networks and persistent volumes on one Docker machine. It exercises the same [host image and enrollment commands](docs/multi-host.md) used across machines. The TCP forwarder has no TLS keys. Run `node tests/multihost.mjs` after building `spareroom:host` as in CI. The minority-publication test verifies that both non-voting storage peers remain reachable before attempting a backup.

- [x] Bootstrap four hosts, add a fifth under quorum, change its TLS identity and endpoint, reject incorrect fingerprints, revoked invitations, roster tampering and rollback. Refuse retirement of a voter.
- [x] Replace the account login key and passphrase while retaining the original snapshot wrapping key. Restore from a remote gateway and reject the previous passphrase and session.
- [x] Drain published replicas on a zero-quota non-voter to two distinct eligible voters. Recheck signed replacements, commit generation-specific releases and prevent replay across worker restart. Retire the drained host, verify prior history and publish a new snapshot containing changed bytes.
- [x] [Enroll four hosts in a browser](tests/dashboard.mjs), choose a non-default set of initial voters, check signed copies, deny administration on both recovery paths, change quota and schedule, drain a non-voter and distribute a signed TLS change with persistent settings.
- [x] Replace one offline voter through the founder and both continuing voters. Publish with the promoted machine and one continuing voter while the other is offline.
- [x] Restore publication after permanent loss of two voters with an offline signed checkpoint, restore old files and publish new ones. The [Docker drills](tests/dashboard.mjs) cover existing and fresh replacements.
- [x] Admit a friend while the founder is offline, catch up on return, and retire a former voter. The [dashboard drills](tests/dashboard.mjs) also restore after permanent loss of a voting founder with a fresh replacement.
- [x] Verify [fresh wrapping keys](docs/operations.md#change-a-passphrase) on a populated group across an [image upgrade](docs/upgrade.md).
- [x] [Pair and replace](docs/devices.md) devices under one owner and recover each history after retiring the original source.
- [x] Back up three independent accounts. Deny a known object ID from another account. Keep the read-only listener separate from setup, private cookies and local backup controls.
- [x] Stop two voters including the original source, recover a file through a surviving gateway and block a new publication despite two eligible storage zones. Restart the voters, elect a leader and complete the pending snapshot.
- [x] Delete the disposable source files, private state and worker volume. Take another voter offline, restore a small file and a multi-chunk file byte for byte in a fresh browser and verify two surviving copies of every chunk.
- [ ] Run the [four-zone rehearsal](docs/four-zone-rehearsal.md) across independent physical hosts with real routing, storage outages and an HTTPS reverse proxy. Use the [evidence checker](tests/rehearsal_evidence.py) to verify that both survivors independently hold every baseline ID. Validate the rendered mounts and port bindings with the [rehearsal preflight](docs/four-zone-rehearsal.md#1-assign-roles-and-isolate-the-rehearsal) before starting. Verify both browser downloads against the off-source digests with the [restore checker](tests/rehearsal_restore.py). Repeat both checks after the stopped peer returns, while the source is still gone. Safe cleanup remains a separate test.

## 0. Contracts and feasibility

- [x] Scaffold the Rust workspace and CI checks from [AGENTS.md](AGENTS.md).
- [x] Model accounts, devices, effective zones, quotas, reservations and immutable receipts. Test default zones, shared overrides and changes to existing assignments.
- [x] Simulate the 60 GB three-peer example in the design, including a returning peer and insufficient space.
- [x] Add a Laravel Rust web prototype that reads a synthetic coverage result from the framework-independent simulator.
- [x] Add a [locked Laravel Rust and plain Axum adapter benchmark](docs/framework-benchmark.md) with identical synthetic streaming and UI routes.
- [x] Add [repeatable actual-image, idle CPU, memory and throttled-recovery measurements](docs/framework-benchmark.md) to the Docker drill.
- [x] [Stream a 68 MiB file through a 64 MiB gateway](https://github.com/dalurness/spareroom/actions/runs/49366861219) after an interrupted object request, with exact checksum and no restart.
- [ ] Repeat resource measurements over independent hosts before locking the framework decision.
- [ ] Select maintained consensus and cryptography dependencies. Document quorum recovery, browser interoperability and signed format test vectors.

## 1. Write a distributed snapshot

- [x] Verify [prototype container startup and persistent state](tests/container.sh) on Linux CI.
- [x] Refuse to publish if the validated mount identity changes during capture.
- [x] [Register independent read-only child mounts](docs/source-mounts.md) and test missing, empty, writable and shadowed sources.
- [ ] Test live mount loss on physical hosts.
- [x] Run one image per host with read-only sources, contributed storage and persistent state. [Mount checks](web/src/bin/preflight.rs) reject missing, nested, overlapping and incorrectly mounted paths.
- [x] Implement and test local immutable ciphertext storage: bounded streaming, size and SHA-256 verification, atomic publication without replacement, and integrity checks after reopening.
- [x] Define and test a versioned Ed25519 worker receipt with independent verification fixtures.
- [x] Persist local pending transfers and signed receipts, and verify idempotent replay across restart.
- [x] Enroll by signed invitation and fingerprint approval, including revocation, wrong fingerprints, tampering and rollback checks in the five-host drill.
- [x] Exercise competing and forwarded claims and reject expired claims and late approval in the [browser drill](https://github.com/dalurness/spareroom/actions/runs/50037257831). This does not test the instant a proposal commits across its deadline.
- [x] Authenticate peers with pinned mutual TLS, reserve quota on admission and verify interrupted transfers on retry.
- [x] Reclaim abandoned reserved staging names under the exclusive worker lock. The [restart drill](https://github.com/dalurness/spareroom/actions/runs/49979675573) keeps unexplained ciphertext, lookalikes and quarantine evidence. This is not reclamation of unknown installed ciphertext.
- [x] Encrypt chunks and manifests, publish signed heads, and block minority publication in the five-host drill.
- [ ] Keep pending, recoverable and protected status visible between verification scans.
- [x] Verify a split dataset with three remote workers and two remote copies per chunk in the [container drill](tests/container.sh).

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
- [x] Replicate signed account records and login revisions. Exercise the gateway warning, challenge authentication, [session expiry](web/src/recovery_flow.rs) and account isolation.
- [x] Fetch bounded, digest-verified objects over authenticated peer sessions given an exact trusted read grant.
- [x] Resolve recovery read grants against a published head inventory, a scoped session, and current signed worker receipts.
- [x] Browse encrypted metadata without content reads. [Stream only the selected file and retry a genuinely corrupt chunk](https://github.com/dalurness/spareroom/actions/runs/49391933885).
- [x] In the [single-machine Docker drill](https://github.com/dalurness/spareroom/actions/runs/49380110257), destroy the source and verify bytes in a fresh browser through a gateway with no chunk storage. The independent four-zone exercise remains open.

## 3. Repair and rebalance

- [x] [Reject damaged ciphertext and repair from a verified peer](https://github.com/dalurness/spareroom/actions/runs/49341921874) without owner keys. Preserve the corrupt inode outside the reachable object namespace.
- [x] [Verify rolling repair across multiple ticks](https://github.com/dalurness/spareroom/actions/runs/49424445669): both surviving workers finished with all 105 correct chunk digests.
- [x] [Catch up nine missed signed indexes in two background passes](https://github.com/dalurness/spareroom/actions/runs/49442915934) and restore the latest file. That run passed catch-up but stopped later at a drain.
- [x] [Restart a repaired worker with quarantine intact](https://github.com/dalurness/spareroom/actions/runs/49475628010). The startup audit accounts for evidence without making it reachable; a fresh browser restores the selected object from the restarted worker.
- [x] [Reconcile worker files and journal entries](docs/storage-reconciliation.md) and test interrupted publication, repair, orphan reporting and full-disk retry.
- [ ] Reconcile unknown objects across peers and prove safe reclamation after partitions. The [five-host Docker drill](https://github.com/dalurness/spareroom/actions/runs/50121864325) verified that two matching unjournaled copies survived voter loss, majority drain and worker restart without migration to voters; it did not authorize reclaiming them.
- [x] Enable quota-driven migration on a non-voter and verify a release after reducing its quota to a positive limit. Show the retry state and moved count in Storage. Bound the candidate scan and resume between passes.
- [x] Configure per-host upload and download limits and time real replicated writes and restores.
- [x] Verify [signed physical zone changes](docs/zone-changes.md) and historical reads in the dashboard.
- [x] [Balance healthy copies](docs/storage-reconciliation.md) from non-voters to eligible voters after sustained spare capacity. General balancing between arbitrary workers remains open.
- [ ] Gate releases on committed placement decisions. Exercise partitions, lost voting majority, stale releases, interrupted writes and returning peers. The [live network partition drill](https://github.com/dalurness/spareroom/actions/runs/50133906272) preserved every outgoing object with two still-running voters cut off; after reconnect it verified each release left two matching copies. Separate runs verified [stale release replay after re-upload](https://github.com/dalurness/spareroom/actions/runs/50144437824) and [overlapping drain retries](https://github.com/dalurness/spareroom/actions/runs/50157604566).
- [x] [Verify manual drain preserves on-disk ciphertext under a minority](https://github.com/dalurness/spareroom/actions/runs/49854666198), then completes once voters return. This does not authorize general post-partition cleanup.
- [x] [Verify every required chunk and metadata digest](https://github.com/dalurness/spareroom/actions/runs/49955559837) on both survivors, before and after a peer returns with the source still gone. The Docker zones share one machine.

## 4. Operate the cluster

- [x] Show [verified logical coverage and zone loss](docs/snapshot-health.md), replica locations, hosted bytes, reservations and scan progress. Test manifest dependencies and unknown coverage.
- [x] Preview a one-time snapshot expiration, reject a wrong passphrase, cancel during grace, commit a new plan, reclaim exclusive ciphertext and restore a shared chunk through another gateway.
- [x] Persist an owner-signed recurring retention policy and exercise two expiration batches across restart, then disable it.
- [x] Select a device history in the dashboard. Restrict capture and management to the local device.
- [x] [Restore renamed and deleted files from retained snapshots](https://github.com/dalurness/spareroom/actions/runs/50107527461). The latest snapshot omits the deleted file; a separate browser restores the prior paths and exact contents.
- [x] Read [paged manifests](docs/manifest-v2.md) and store [compressed voter logs](docs/consensus-storage.md).
- [ ] Validate dashboard totals against fixtures and run large transfers under disk pressure across independent machines. The [single-machine dashboard drill](tests/dashboard.mjs) compares storage charges with filesystem statistics under zero quota.
- The [worker disk-pressure drill](tests/disk-pressure.sh) uses an isolated 8 MiB Linux filesystem. It checks refusal when physical space is already low, a real out-of-space write after admission, receipt replay, and successful retry after space returns. This complements the memory-capped browser drill; it is not a multi-host full-disk test.

## 5. Prove disaster recovery

- [x] Implement the [atomic export contract, reference converter, and read-only viewer](docs/vault-export-v1.md) with synthetic fixtures and rejection tests.
- [x] [Recover one synthetic password with only cluster credentials](https://github.com/dalurness/spareroom/actions/runs/49330550709). An independently encrypted export is refused with its original-secret requirement.
- [ ] Run the four-zone disaster drill from DESIGN.md, including two unavailable voters, then reconcile and clean up.
- [ ] Complete the [independent release review](docs/release-review.md), publish deployment and recovery instructions and record pilot measurements before using real vaults.
