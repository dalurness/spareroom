# Four-zone SpareRoom rehearsal

This is a **disposable-data test**, not deployment for real backups. The [five-host CI drill](../tests/multihost.mjs) uses one Docker machine. This rehearsal measures the same failure on four independent machines, storage devices and network paths. Separate containers or VMs on one physical box do not count as separate zones. Nobody should connect this test to an existing SpareRoom cluster or mount an existing backup.

## 1. Assign roles and isolate the rehearsal

| Host | Role | During source-loss test |
| --- | --- | --- |
| A | Founder, source and voter | Entire disposable host and its disks unavailable |
| B | Remote storage and voter | Stop its rehearsal service; keep its disks intact |
| C | Remote storage and voter | Remains online; only reachable voter |
| D | Remote storage and trusted HTTPS recovery gateway | Remains online |

All three remote hosts must have free space and quota for the entire small fixture, even though they need not hold every chunk initially. Every operator uses the same exact Git commit, a fresh checkout, a unique rehearsal-only Compose project name, and rehearsal-only source, storage and state. Record the project, paths and underlying disk for each host. Pick unused local ports and independent privileged access; no one needs to send another operator their private state, setup code, or passphrase.

Follow [multi-host setup](multi-host.md#prepare-each-machine) using four members and explicitly select A, B and C as voters before sealing. Follow the [recovery listener instructions](multi-host.md#optional-separate-recovery-listener) on D with a hostname and certificate the browser trusts normally. Keep it on the private network and do not forward the administration port. Prefer the production proxy's usual configuration rather than the CI proxy or certificate flags. Use manual backups only. Leave B, C and D's sources empty if they are not testing their own account.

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
    sha256sum backup/selected/check.txt backup/selected/large.bin
)
```

The 68 MiB fixture needs a current Chromium browser with its streaming save picker; use a shorter multi-chunk fixture if testing the buffered download path. Save browser downloads outside the fixture source. Also stage the repository's [synthetic vault export](vault-export-v1.md#publish-a-completed-version) in the same rehearsal source. Ensure UID 10001 can read these synthetic files, and keep any staging directory outside the source bind.

After A reports **Complete**, record the snapshot number. In **Manage → Overview → Check copies**, page through all encrypted objects. Save each full ID (the abbreviated ID's tooltip), verified host names and zone count in the rehearsal notes. Require at least two distinct remote zones per object before breaking anything. From the browser that will be used for the drill, confirm D's trusted HTTPS origin shows the recovery warning before credentials. Use a new browser profile for the actual restore.

## 3. Cut the source and restore

1. With the operators present, power off A's disposable host and make its rehearsal source, state and storage disks unavailable. Do not delete physical disks or run volume-prune commands. Record what was actually disconnected. A mere stopped container is weaker evidence than removing the entire test host and disk access.
2. On B run `sr_compose stop node` from the verified rehearsal project. Keep B's volumes intact. Keep A and B unavailable through both the restore and the repair checks. Record that only C is reachable among the three voters. A four-host test with both voters unavailable checks read and additive repair without quorum; it does not independently prove that quorum, rather than too few eligible storage hosts, blocks new publication. The separate five-host test covers that distinction.
3. In a new browser profile, sign in at D's recovery-only HTTPS origin using A's synthetic credentials. Select the recorded snapshot, open the test folder and download only the two selected files. Compare both SHA-256 values. Open the synthetic vault and reveal the entry named **Pilot sample**, whose expected value is `not-a-real, password`. Sign out. Do not open the unrelated file; if recording a request trace, record object kinds and counts only, not request headers, session cookies or bodies.
4. Wait for additive repair; inspect repair logs on C and D. On **both** survivors verify that all original object IDs are present and that every corresponding file hashes to its name, not just that copy totals increased. Run the read-only inventory below on each survivor. Keep any inventory private to the rehearsal group.

```sh
# In a Bash shell with sr_compose defined as in the host setup guide.
set -o pipefail
sr_compose exec -T node find /storage/chunks /storage/metadata -type f -exec sha256sum '{}' + |
    awk '{ n=split($2,p,"/"); if ($1 != p[n]) bad=1; else print $1 }
         END { exit (bad || NR == 0) }' |
    LC_ALL=C sort -u
```

The verified lists must each contain the full recorded set. Quarantined files are not verified copies. If repair stalls, record which object is missing, available bytes, peer status and the error; don't reset or re-enroll a host to get a passing result.

## 4. Reconnect and record the result

Bring B back with its original state and confirm the recovered snapshot still reads. If reconnecting A for a follow-up write test, use only the original intact rehearsal disks and identity; a new installation cannot replace a lost voter. Record the commit, zones, storage and proxy configuration, time to restore, time to repair, digests, verified object counts before and after, and any certificate or routing issue. Save notes without credentials or private addresses.

Stop the disposable group after collecting evidence. Extra replicas after reconnect are expected. Keep retention disabled during the outage. After reconnecting and checking hashes, use the [expiration procedure](operations.md#expire-older-snapshots) on a disposable older snapshot. Verify that shared chunks and all retained versions remain readable. Record released bytes separately from any remaining excess replicas. Rehearsal teardown is separate from proving safe per-object cleanup. Record that part of the [design gate](../DESIGN.md#automated-scenarios) as pending. No result from this test authorizes the use of real vaults; that requires independent review.
