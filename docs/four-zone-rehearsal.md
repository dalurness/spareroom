# Four-zone SpareRoom rehearsal

This is a **disposable-data test**, not deployment for real backups. For a simpler healthy-cluster restore without deliberately isolating hosts, use the [friend smoke test](friend-trial.md) instead. The [five-host CI drill](../tests/multihost.mjs) uses one Docker machine. This rehearsal measures the same failure on four independent machines, storage devices and network paths. Separate containers or VMs on one physical box do not count as separate zones. Nobody should connect this test to an existing SpareRoom cluster or mount an existing backup.

## 1. Assign roles and isolate the rehearsal

| Host | Role | During source-loss test |
| --- | --- | --- |
| A | Founder, source and voter | Entire disposable host and its disks unavailable |
| B | Remote storage and voter | Stop its rehearsal service; keep its disks intact |
| C | Remote storage and voter | Remains online; only reachable voter |
| D | Remote storage and trusted HTTPS recovery gateway | Remains online |

All three remote hosts must have free space and quota for the entire small fixture, even though they need not hold every chunk initially. Every operator uses the same exact Git commit, a fresh checkout, a unique rehearsal-only Compose project name, and rehearsal-only source, storage and state. Record the project, paths and underlying disk for each host. Pick unused local ports and independent privileged access; no one needs to send another operator their private state, setup code, or passphrase.

Follow [multi-host setup](multi-host.md#prepare-each-machine) using four members and explicitly select A, B and C as voters before sealing. If the verified CI archive is still available for that commit, [load it](tested-image.md) instead of rebuilding on every Linux x86-64 host. Follow the [recovery listener instructions](multi-host.md#optional-separate-recovery-listener) on D with a hostname and certificate the browser trusts normally. Keep it on the private network and do not forward the administration port. Prefer the production proxy's usual configuration rather than the CI proxy or certificate flags. Use manual backups only. Leave B, C and D's sources empty if they are not testing their own account.

Before starting Docker, choose a new project name such as `sr-rehearsal-a` and a dedicated absolute directory containing only this host’s rehearsal data. Run the read-only configuration check from the fresh checkout on each Linux host. Use the same project, Compose files and environment when you actually start the node:

```sh
export COMPOSE_PROJECT_NAME=sr-rehearsal-a
# Any source/storage bind directories must already exist beneath this root.
REHEARSAL_ROOT=/srv/spareroom-rehearsal-a
sr_compose() { docker compose -p "$COMPOSE_PROJECT_NAME" -f compose.host.yaml "$@"; }
# If applicable add -f compose.volume.yaml and/or -f compose.recovery.yaml
# before "$@" in sr_compose. Set SPAREROOM_INTERVAL=0 in the rehearsal .env.
set -o pipefail
sr_compose config --format json |
    python3 tests/rehearsal_preflight.py "$COMPOSE_PROJECT_NAME" "$REHEARSAL_ROOT" --require-unused
```

When using the CI archive, add `--tested-image FULL_COMMIT VERIFIED_IMAGE_ID` to that command. Use the full commit from the successful run and the `sha256:…` image ID printed by the [loader](tested-image.md). This checks the rendered tag and the local image against that ID; it does not pull an image or verify what a container eventually starts. Use the loader’s no-build/no-pull startup instructions. If building locally from the same commit instead, omit the archive-specific flag and record that you used a local build.

Do not save or share the raw rendered configuration; it can contain the setup code. With `--require-unused`, the checker queries the local Docker engine for older project resources and conflicting volume or network names. It does not change or reserve them. Keep the shipped container user, entry point, read-only filesystem and capability restrictions. The checker rejects unrelated Compose service overrides. If it refuses, choose a new project name rather than deleting existing Docker resources. Run it only before the first startup, not on a running rehearsal. Confirm the underlying disks are dedicated, and test routing and the HTTPS certificate in a browser before disconnecting anything.

Stop if any bind points to real data, an existing Compose project appears in the configuration, another person must share their credentials, or you would need to bypass a browser certificate warning.

## 2. Establish a baseline

On A create a small text file, a file crossing the 4 MiB chunk boundary and a separate file that should not be downloaded. Use only a fresh rehearsal source, and record the SHA-256 digests **outside A** before starting. A compact fixture on Linux:

```sh
# Run from the fresh checkout. The backup directory must not exist yet.
mkdir backup && (
    set -eC
    mkdir backup/selected
    printf 'SpareRoom rehearsal\n' > backup/selected/check.txt
    python3 tests/pressure-fixture.py backup/selected/large.bin >/dev/null
    printf 'Do not download this file\n' > backup/not-selected.txt
    (cd backup/selected && sha256sum check.txt large.bin)
)
```

The 68 MiB fixture needs a current Chromium browser with its streaming save picker; use a shorter multi-chunk fixture if testing the buffered download path. Save those two checksum lines as `restore-expected.sha256` on a machine other than A. Do not recompute them after the outage. Also stage the repository's [synthetic vault export](vault-export-v1.md#publish-a-completed-version) in the same rehearsal source. Ensure UID 10001 can read these synthetic files, and keep any staging directory outside the source bind.

After A reports **Complete**, record the snapshot number. In **Manage → Overview → Check copies**, let the scan finish checking all encrypted objects. Require at least two distinct verified remote zones per object before disconnecting anything. Use **Download baseline IDs** after completing the check and save `baseline.ids` off A. The button only appears after a complete check with two observed zones per object and at most 4,096 distinct IDs; those observations were made at different times. If it does not appear after a full check, pause the rehearsal and resolve the coverage issue or use a smaller fixture. The file has one lowercase 64-character ID per line, with no headings or duplicates. Record the snapshot number and observed zone counts separately, and keep the file private. From the browser that will be used for the drill, confirm D's trusted HTTPS origin shows the recovery warning before credentials. Use a new browser profile for the actual restore.

## 3. Cut the source and restore

1. With the operators present, power off A's disposable host and make its rehearsal source, state and storage disks unavailable. Do not delete physical disks or run volume-prune commands. Record what was actually disconnected. A mere stopped container is weaker evidence than removing the entire test host and disk access.
2. On B run `sr_compose stop node` from the verified rehearsal project. Keep B's volumes intact. Keep A and B unavailable through both the restore and the repair checks. Record that only C is reachable among the three voters. A four-host test with both voters unavailable checks read and additive repair without quorum; it does not independently prove that quorum, rather than too few eligible storage hosts, blocks new publication. The separate five-host test covers that distinction.
3. In a new browser profile, sign in at D's recovery-only HTTPS origin using A's synthetic credentials. Select the recorded snapshot, open the test folder and download only the two selected files into a new empty directory outside the fixture source. Keep their original names. Open the synthetic vault and reveal the entry named **Pilot sample**, whose expected value is `not-a-real, password`. Sign out. Do not open the unrelated file; if recording a request trace, record object kinds and counts only, not request headers, session cookies or bodies.
4. Wait for additive repair; inspect repair logs on C and D. Collect a read-only checksum report on **each** survivor while A and B are still unavailable. Save the output outside the test source. An interrupted or failed command is not valid evidence: use a new filename when retrying.

```sh
# Run in Bash with sr_compose defined as in the host setup guide.
# On D use worker-d.sha256 instead.
(
    set -eC
    umask 077
    sr_compose exec -T node sh -s < tests/rehearsal_inventory.sh > worker-c.sha256
)
```

Run the plaintext check against the saved pre-outage digest file and the browser download directory. This requires exactly those two files and verifies both hashes; it does not prove that the browser avoided extra network requests or which snapshot it used. Record the browser and outage observations separately.

```sh
python3 tests/rehearsal_restore.py restore-expected.sha256 browser-downloads
```

Bring the two reports and `baseline.ids` together privately. Compare each survivor separately against the full baseline:

```sh
python3 tests/rehearsal_evidence.py baseline.ids worker-c.sha256 worker-d.sha256
```

The comparison requires every original ID in **both** reports, and requires every reported live file to hash to its name in the correct shard. The collector skips only reserved writer staging names in canonical shards; those are not installed copies. Quarantine does not count. Other verified objects are reported but do not substitute for missing ones. The checker cannot determine whether the reports came from separate machines; the operators must record that evidence, the browser checksum comparisons and the voter state separately. If repair stalls, record the missing object, available bytes, peer status and the error. Don't reset or re-enroll a host to get a passing result.

## 4. Reconnect and record the result

Bring B back with its original state, keeping A unavailable. In a fresh browser profile on D, repeat the two-file restore into a new empty directory and run the same plaintext check. Collect new checksum reports from C and D under different filenames and compare them with the same `baseline.ids`. Check both phases together without reusing any report:

```sh
python3 tests/rehearsal_evidence.py baseline.ids worker-c.sha256 worker-d.sha256 \
    --after-return worker-c-after.sha256 worker-d-after.sha256
```

Record the before and after outcomes separately. With cleanup disabled, the checker requires every previously verified path to remain on the same survivor, including objects outside the selected baseline. A new copy elsewhere does not excuse a disappearance. The checker detects reused reports or hard links, but cannot tell when or where the reports were collected. A returning peer is not permission to remove either repaired copy. If reconnecting A for a follow-up write test, use only the original intact rehearsal disks and identity; a new installation cannot replace a lost voter. Record the commit, zones, storage and proxy configuration, time to restore, time to repair, digests, verified object counts before and after, and any certificate or routing issue. Save notes without credentials or private addresses.

Stop the disposable group after collecting evidence. Extra replicas after reconnect are expected. Keep owner-signed expiration, quota migration and healthy balancing disabled during this test. The software does not automatically remove arbitrary extra replicas after reconnect; do not manually delete ciphertext to make the test pass. Rehearsal teardown is separate from proving safe per-object cleanup. Record that part of the [design gate](../DESIGN.md#automated-scenarios) as pending. The [dashboard drill](../tests/dashboard.mjs) exercises a different case on one Docker host: an owner-signed expiration waits past grace without quorum, and after voters return only unreferenced ciphertext is reclaimed. That requires a live source with the signed plan; it does not authorize cleanup for the lost source in this rehearsal. No result from this test authorizes the use of real vaults; that requires independent review.

## 5. Optional separate retention check with a live source

This checks owner-approved cleanup, **not** automatic removal of the lost source's redundant copies. Run it only after recording the intact disaster-drill evidence. Leave A offline. Keep B and C available as voters and the only eligible remote workers for a new, small synthetic backup on D. Use an unused D account with no previous snapshots. Leave recurring retention and quota migration off.

1. On D publish exactly two snapshots. Use a shared synthetic file plus one synthetic file that changes between snapshots. Download complete coverage baselines for snapshot 1 (`old.ids`) and snapshot 2 (`retained.ids`). If the second snapshot has no shared IDs with the first, stop; the test needs reuse. Verify that both snapshots can be restored. Collect complete live checksum reports on B and C before any expiration (`b-before.sha256`, `c-before.sha256`). The reports must cover both snapshots on both hosts.
2. On D, [preview and sign a one-time expiration](operations.md#expire-older-snapshots) that keeps one snapshot, confirming **only** snapshot 1 will expire. To also test quorum gating, stop B before grace ends using the rehearsal Compose project. On D wait for the expiration to show it is waiting for the voting majority, then verify the old version is still listed and record C's inventory without restarting C. Reconnect B with its original state. If you missed the grace window, record the minority check as untested. Do not change the system clock or manually remove storage.
3. Once D reports snapshot 1 expired, wait for the workers' normal reclamation pass. Collect full fresh inventories (`b-after.sha256`, `c-after.sha256`) using the same read-only command as above. In a new browser profile at C's recovery gateway, restore the latest D snapshot and compare the selected-file digests. If C was not configured with a trusted recovery listener, set that up before this optional check; do not bypass TLS.

```sh
python3 tests/rehearsal_evidence.py old.ids b-before.sha256 c-before.sha256 \
    --cleanup retained.ids b-after.sha256 c-after.sha256
```

This checks both reports for retained objects, absence of expired-only objects and no other unexplained losses. Keep the before/after files separate and private. A passing comparison does not establish the timing of reclamation or prove erasure from old disks, quarantine or third-party copies. Record the browser and quorum results separately.
