# Independent release review

**Status: not reviewed. Use disposable data only.** This checklist is for an independent reviewer and the operators preparing evidence. A green workflow is regression evidence for its exact checkout, not a security approval or a substitute for the four-zone rehearsal.

## Pin the review target

- Record the repository, full commit, workflow URL, platform and exact image ID. Start from a [tested host image](tested-image.md), or document the inputs for an independently rebuilt image. The archive checksum verifies transfer integrity, not third-party provenance.
- Record the locked Rust and JavaScript dependencies and the built image's base/runtime dependencies. For new CI archives, `review-inputs.txt` records the tested image ID, lockfile hashes, installed Debian packages, and OpenSSL version and hashes (these copied files are not tracked reliably by the runtime package database). Evaluate advisories and build provenance separately. This file is neither a full software bill of materials nor a signed attestation. Never share a rendered Compose config containing setup codes.
- Repeat the relevant review and tests after changes to the reviewed code, dependencies, image or proxy configuration. Track findings under the commit they refer to.

## Reproduce the lockfile advisory check

From a clean checkout of the candidate, use a verified binary from the official [OSV-Scanner release](https://github.com/google/osv-scanner/releases/tag/v2.7.1). Record the scanner version, UTC scan time, and commit alongside the report:

```sh
git rev-parse HEAD
date -u +%FT%TZ
osv-scanner --version
osv-scanner scan source --offline --download-offline-databases \
    --format=json -L Cargo.lock -L web/package-lock.json -L tests/package-lock.json \
    > /tmp/spareroom-lockfile-advisories.json
```

The first run downloads public advisory databases and matches packages locally. Treat an unavailable database or a failed scan as missing evidence, not a clean result. Findings in a lockfile can concern tools used only during build or tests; confirm what is actually shipped. Review vendored assets, copied OpenSSL files and Debian package versions separately with the archive inventory. Don't run automated dependency fixes on the candidate while collecting evidence.

### Raft decoder follow-up

The [protobuf advisory](https://rustsec.org/advisories/RUSTSEC-2024-0437.html) has no patched 2.x release. SpareRoom uses the [upstream Prost codec option](https://github.com/tikv/raft-rs/tree/v0.7.0) for incoming Raft frames, state-log reads and outgoing messages. The old `protobuf` crate still appears in the lockfile because raft-rs's adapter depends on its traits, so the advisory scan is not expected to go clean. Verify that data-bearing decode paths use Prost and that the old-format state survives the [upgrade drill](upgrade.md) before approving the candidate. The [fxhash maintenance notice](https://rustsec.org/advisories/RUSTSEC-2025-0057.html) also remains open through raft-rs. Neither result replaces independent review.

## Inspect the trust boundaries

| Boundary | What to verify | Where to start |
| --- | --- | --- |
| Enrollment and peer identity | A setup code or invitation does not bypass approval; a peer cannot select its own replacement identity, role or authorized scope. Review revision and rollback limits. | [Enrollment and membership design](../DESIGN.md#invitation-only-membership), [browser enrollment and voter tests](../tests/dashboard.mjs) |
| Browser and gateway | Verify what the browser sends during consent, unlock and proof; review expiry, revocation, account and origin binding, cookie settings, and proxy trust. A compromised gateway serving JavaScript can capture credentials or plaintext. | [Recovery login](recovery-login-v1.md), [recovery catalog](recovery-catalog-v1.md), [HTTPS browser test](../tests/multihost.mjs) |
| Cryptography and file identity | Review versioned parameters, key separation, nonce handling and authenticated data for the sealed recovery bundle and object envelope. Confirm that a verified head authenticates the data needed for a selected file and that reads stay within account scope. | [Recovery bundle](recovery-bundle-v1.md), [object envelope](object-envelope-v1.md), [snapshot head](snapshot-head-v1.md), [browser recovery tests](../web/assets/recover.test.mjs) |
| Storage, repair and deletion | Validate receipt durability, stale- or corrupt-copy handling, disk/stream bounds, generation-scoped deletion and the conditions needed for quorum to authorize expiration. Confirm that shared objects survive. | [Worker receipts](worker-receipt-v1.md), [transfer journal](worker-transfer-journal.md), [disk pressure](../tests/disk-pressure.sh), [retention test](../tests/dashboard.mjs) |
| Disaster and membership changes | Verify which privileges survive an outage, offline voter recovery prerequisites, and the limits if the founder or account keys are permanently lost. Check whether operators can recover without unsafe fallback. | [Offline majority recovery](majority-recovery.md), [operations](operations.md), [four-zone rehearsal](four-zone-rehearsal.md) |
| Vault import and exposure | Confirm the allowed export format, that any staging stays out of the backup root, and that no third-party code runs in the recovery origin. Review how plaintext is displayed, downloaded and removed from a borrowed computer. | [Vault export](vault-export-v1.md), [browser vault test](../tests/multihost.mjs), [export tests](../tests/vault-export.test.mjs) |

## Keep separate evidence for each gate

- **Automated:** Link the workflow for the exact candidate. Record actual pass/skip results for Rust and browser tests, cross-runtime fixtures, storage pressure, recovery without source state, two-copy repair, peer return and owner-approved retention. Containers on one machine are not independent zones.
- **Operator-run:** Record four independent machines' roles, isolation and tested routing, plus browser file checksum results, the synthetic vault outcome, voter reachability, both repaired inventories and the outcome after reconnect. Do not include private addresses, session traces, credentials, recovery bundles or real files. Distinguish optional live-source retention from cleanup for a permanently lost source; the former does not demonstrate the latter.
- **Independent review:** Record reviewer, date and candidate commit, scope, findings and unresolved risks, associated fixes/tests, and an explicit disposition for each blocking item. Do not substitute the author checking this list for independent review. Record exclusions too, including unsupported founder-loss cases and the fact that future-only key replacement cannot recall already exposed history.

Until these gates are resolved, do not use real credentials or vault exports as test inputs, put the private administration listener on the public internet, or treat SpareRoom as the only copy of any file.
