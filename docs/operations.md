# Operating a multi-host group

Start with [multi-host setup](multi-host.md). Use the same checkout and Compose files on every machine. These procedures apply to the multi-host service only. Protect state and maintain an independent backup. Run commands locally on the indicated host. Never send private keys, setup codes or passphrases to the initiating member.

## Manage in the browser

Open your own private dashboard, unlock your local account and choose **Manage**. A remote account on the same host and the separate recovery listener have read-only access to their backups. Each machine controls its own storage and schedule. Every active member manages membership after sealing. The member who issued an invitation must approve or revoke it from the same host. A newly admitted member immediately gains these rights. Only voting machines commit decisions. An invitation grants no access until the claim and roster change are accepted. To change the files being backed up, change the read-only Docker bind mount during maintenance.

- **Overview** shows host addresses, zones, roles, observed reachability and worker usage. Reachability does not prove a majority has agreed. The main workspace counts eligible remote zones under their reported quota, not guaranteed write destinations. An online host can still refuse new writes at its quota or disk reserve; previously verified copies stay readable. Select a snapshot and choose **Check copies** for [logical coverage, verified replicas and zone-loss estimates](snapshot-health.md). The browser automatically requests pages of up to 16 encrypted objects from the same signed snapshot and roster revision. After 12 seconds the host stops starting new peer checks; an in-flight call can extend that time. A shorter page counts only objects for which all eligible peers were attempted. Changing snapshots or refreshing starts over. Pages are checked at different times, so verify a real restore as well.
- **Storage** lets you set the local quota in bytes up to `SPAREROOM_QUOTA_BYTES` and the backup interval in seconds. Choose 60–31536000 seconds or 0 for startup and manual backups only. Changes apply to new admissions and future schedules. In-flight writes keep their reservations. Overrides persist in the private state volume. **Use Docker defaults** clears the overrides, including automatic rebalancing. Lowering the quota alone leaves existing files in place.
- **Storage → Preview drain** lists totals for a non-voter. Set the quota to zero, save it, type the local username and select **Drain this host**. Refresh for progress. Verify the preview again before retirement. See [drain guarantees and retries](#drain-contributed-storage).
- **Membership** issues or revokes invitations and accepts [signed claims](multi-host.md#set-up-in-the-browser). Save a one-time invitation immediately. Use **Get signed roster** to retrieve the current roster. An existing host can prepare a TLS move. The initiating member verifies the move fingerprint separately and approves the signed request. Follow [the hardware cutover steps](#move-a-host-or-renew-its-tls-certificate) for physical moves. To retire a drained non-voter, verify recovery, stop that host, select it on a different active member and type its username. Another member can retire a non-voter. Replace a voter first. After the founder retires, the surviving voter coordinates [offline majority recovery](majority-recovery.md).

Active hosts periodically request newer signed rosters from known peers over pinned TLS. A verified update restarts the service. If all known addresses or certificates changed, transfer the signed roster manually. A retired machine can retain a stale local view, so take it offline and confirm the remaining members have applied the retirement.

### Roll out a signed change

Finish running backups and drains before editing membership. Change one thing at a time. If an edit awaits quorum, restore voter connectivity and use **Retry change**. Refresh after an interrupted request before repeating it.

1. Save the new roster. Give any newly enrolled host the signed file for **Install roster**.
2. On the initiating member choose **Send to existing hosts** before reloading the initiating member. The initiating member sends the file over the current authenticated peer connections. Each recipient checks the initiating member signature, voting certificates, previous edits, local identity and staged key. An accepted newer roster triggers a service restart and ends browser sessions. Acknowledgement means the recipient accepted the file. Verify reachability after restart.
3. Retry for busy or offline hosts, or transfer the file privately and use **Import a signed update** on each affected machine, then **Reload this host**. An offline host can retain old permissions. Block obsolete endpoints and update offline hosts before reconnecting them. Keep the old address reachable until cutover.
4. **Reload this host** on the initiating member. Sign in and verify the saved and running revisions, then test backup and recovery before another edit.

Docker installation, network access, mount changes, moving volumes, upgrading the image and recovery from a failed startup still require access to the machine. The command-line alternatives follow.

## Replace one voter

Use this for a planned change or for one lost voting machine. You need the **two continuing voters** with intact state and an active member that has never voted. The resulting three voters must occupy different zones. If needed [add a host](#add-a-host-after-initial-setup) first. Upgrade every host before the handoff. Any active member can initiate the change.

1. Pause backups and drains. Check the last successful recovery and keep independent copies. Isolate a lost machine at the network boundary.
2. On the initiating member, open **Manage → Membership → Replace a voter**. Select the outgoing and incoming machines and type the outgoing name. The equivalent command is `sr_live replace-voter dan eve > next.roster`. The two continuing voters must each commit and sign the change. If either is unavailable, restore it and retry the pending change.
3. [Distribute the new roster](#roll-out-a-signed-change). A disconnected outgoing host may appear in the failure list. Keep it isolated until updated. The incoming voter learns the existing log from a continuing voter. Wait for all three to be online, then publish and restore a new test snapshot. Verify an older snapshot as well.
4. The outgoing identity remains enrolled as an ordinary member. Drain it before planned retirement. If it was lost, check the surviving copies and allow additive repairs before retiring its identity. Never copy another voter's database or run a stale copy of a voter. A former voter cannot be promoted again.

A replacement preserves the three-voter group size. It does not restore lost data. After permanent loss of two voters, follow the [offline recovery procedure](majority-recovery.md).

## Rebalance contributed storage

A separate [healthy copy setting](storage-reconciliation.md#healthy-copies-and-excess-replicas) allows a non-voter within quota to move a copy to a less full voter or release an extra copy after at least six hours of matching observations. It is off by default.

In **Manage → Storage**, set the quota and opt into **Automatically rebalance when over quota**. The default is off. On a non-voter, a background pass attempts one published allocation at a time when occupied bytes exceed the quota. At zero, enabling the option requests a full drain. The worker waits at least ten seconds between attempts and uses the [same replacement checks as a manual drain](#drain-contributed-storage). Refresh to see the count since startup and any blocking condition. Disable the option to stop future attempts.

**Manage → Storage → Local contribution** shows this host’s exact disk charges separately from logical backup size: stored files and directories plus temporary writes, alongside the quota and filesystem space available. Charges account for logical or allocated size, whichever is greater for each entry. Available space is for the whole filesystem, not a promise of writable quota. The active reservation total includes allocation overhead and can overlap temporary writes. Do not add it to the displayed storage charge. It can be unavailable while admission is scanning the filesystem and does not measure upload progress. A zero quota stops new storage admission; it does not remove existing bytes. The snapshot is taken when the screen loads or you select Refresh.

Current voters keep protected copies. If a voter needs to shrink, first replace it or add storage. Unverified files, quarantine, staging and filesystem overhead can leave a host over quota. Quota migration checks at most eight snapshot pages and 64 allocation references per pass, attempting at most one move. Full-volume accounting and network checks can still take time. Spare capacity on a new host also affects where new uploads go. Healthy balancing moves non-voter allocations to eligible voters. It cannot equalize utilization across every host.

## Limit peer bandwidth

In **Manage → Storage**, set the upload and download limits for this machine in KiB/s. Each direction accepts 0 for unlimited (the default) or 128–1048576. All concurrent remote object and snapshot-index transfers share each limit, including backups, restores, repairs and drains. Control messages, local reads and browser HTTP traffic are outside the limits. **Use Docker defaults** clears both limits.

## Expire older snapshots

By default **all snapshots are retained**. The default preview covers one expiration on the local owner's history. It never follows a directory deletion automatically.

1. Restore and verify a version you intend to keep. Open **Manage → Storage → Snapshot retention**. Enter how many newest snapshots to keep and the grace period in minutes. The default grace period is seven days. The accepted range is one minute to 365 days.
2. Select **Preview expiration**. Check the exact snapshot range and the ciphertext size of objects unique to those versions. This estimates bytes before replication. It excludes shared objects and does not predict filesystem space recovered.
3. Confirm your username and enter your passphrase within 30 seconds, or preview again. Your browser signs that exact range locally. At least one snapshot must remain. Backups made later remain protected. Refresh to check progress. **Cancel expiration** works until commitment starts. Finish or cancel the plan before changing your passphrase.
4. At the deadline the source waits for any pending capture, then asks voters to commit the signed expiration. Keep the source available. Once commitment begins the decision is irreversible and new captures may wait for quorum. Restore voter connectivity to resume. Do not remove the private plan or transaction files.
5. Verify the remaining versions through a second gateway. Reclamation is asynchronous. An isolated gateway may still list older history until it learns the decision. The signed index chain, release records and quarantined bytes remain. Expiration cannot guarantee erasure from disconnected machines, third-party copies or prior downloads.

To keep a fixed number of recent snapshots automatically, check **Repeat automatically as new backups arrive** before previewing. Your browser signs the count and grace period. You can enable it before any versions qualify. Each newly eligible batch receives its own deadline. The policy persists across restart. **Disable policy and cancel pending expiration** stops future batches. If commitment is underway, wait for that batch to finish and then disable the policy. Disable it before changing your passphrase. A source operator with access to a previously signed policy could replay it until the credential revision changes.

## Before making changes

The group has three voting machines. A majority must be reachable to approve changes. If the founder was retired or is one of two permanently lost voters, the surviving voter coordinates offline recovery. If two voters permanently lose state, preserve the remaining copies and recover files through a surviving gateway. Use [offline majority recovery](majority-recovery.md) to resume publication when its prerequisites hold.

For CLI operations use the shell functions from the setup guide. Add this helper for commands inside the running node. The distinction matters because a one-off container cannot reach the running process through its own loopback interface.

```sh
sr_live() { sr_compose exec -T node sh /app/host.sh "$@"; }
```

In PowerShell 7 use `function sr_live { sr_compose exec -T node sh /app/host.sh @args }`. For a command with input redirection, pipe `Get-Content -Raw FILE` directly into `docker compose -f compose.host.yaml exec -T node sh /app/host.sh COMMAND` with your usual Compose overrides. Replace FILE and COMMAND with the indicated file and arguments.

Upgrade all machines before using any new command. Schedule a maintenance window. Stop new captures and wait for running jobs to finish. Keep each worker's storage and private state together. Use `sr_compose build node` and `sr_compose up -d --no-build` with the existing volumes. Verify status and test recovery. The journal migrates to [schema 2](worker-transfer-journal.md). Older images cannot open that schema.

## Add a host after initial setup

Here Eve joins as an ordinary member. The limit is 32 slots including retired devices. The original roster and slot numbers stay intact.

1. On Eve's new machine follow the [preparation steps](multi-host.md#prepare-each-machine). Run `sr_node init eve 10.33.0.15:8443` and save the device fingerprint. Include the appropriate shared zone as a final argument if needed.
2. On any running member run `sr_live invite eve > eve.invite`. Share the invitation privately and verify the cluster fingerprint on an independent channel. The ticket expires in 24 hours by default; `sr_live invite eve 15` sets a 15-minute lifetime. To cancel before approval use `sr_live revoke INVITATION_ID`. The invitation alone grants no access. The issuer rechecks the deadline after confirming issuance and again after committing consumption, before proposing the roster addition. If consumption finishes after expiry, the ticket is spent but the recipient is not admitted; issue a new ticket. These checks do not guarantee when an already submitted roster decision commits.
3. On Eve's machine run `sr_node claim CLUSTER_FINGERPRINT < eve.invite > eve.claim`. Send the signed claim back. The initiating member verifies the 64-character device fingerprint with Eve separately.
4. On the initiating member run `sr_live approve DEVICE_FINGERPRINT < eve.claim > next.roster`. The command records the claim, commits the roster addition and installs it on the initiating member. Keep the command's diagnostic output separate from the roster.
5. [Apply the roster](#apply-the-roster) to existing members. On Eve's machine use `sr_node install < next.roster` and `sr_compose up -d --no-build`. Use her private setup code to create a new account or [pair with an existing one](devices.md).

## Apply the roster

After **each** approval, move or retirement, distribute the initiating member's signed `next.roster` to all remaining members through a trusted channel. On each existing member except the initiating member run

```sh
sr_live update < next.roster
```

If the node is stopped, use `sr_node update < next.roster`. The installer checks the original issuer and genesis, the complete signed prefix and two voter signatures per extension. Rollbacks, altered entries and roster forks are rejected. Restart the updated services, including the initiating member, with `sr_compose restart node`. Do this one voter at a time. A relocated host needs the cutover procedure below. Bring offline hosts up to date before letting them reconnect. Check the peer list and complete a backup and a restore before the next edit.

The CLI sequence rolls the change out manually. A voter aware of a committed roster edit pauses other approvals until it loads the new roster. An isolated machine can still trust old pins. Block obsolete endpoints at the private network boundary. Never assume an offline peer has received a revocation.

If a command lost its output after committing, recover the current roster on the initiating member with `sr_live export > next.roster`. If an edit was staged and awaiting a majority, bring back the original voters and run `sr_live retry > next.roster`. Do not discard pending state or issue a conflicting edit. If approval was interrupted before staging, repeat the same claim with the same verified fingerprint while the ticket is valid.

## Move a host or renew its TLS certificate

This is a planned replacement with intact state. The device retains its account, signing identity, history, zone and voting role. The old device signs a new endpoint and a freshly generated TLS pin. Use the same endpoint to renew an expiring certificate. Do this before expiry.

```sh
# On the machine being moved
sr_live prepare-move 10.33.0.25:8443 eve > eve.move
# On the initiating member after independently verifying the move fingerprint
sr_live move MOVE_FINGERPRINT < eve.move > next.roster
```

Apply the roster everywhere. The moving host needs its staged private key. For hardware replacement, stop the old service before copying the **current, complete** state volume and storage directory to the replacement over a secure channel. Preserve ownership and permissions. Restore the read-only source mount, configure the new bind address and start the replacement with its transferred volumes. Never run both copies, restore an earlier voter database or initialize the replacement from scratch under an existing identity. Use the separate [signed zone change](zone-changes.md) for a physical site change. The move stages fresh key material before approval. Older private keys can remain in the state volume, which must stay protected. After cutover verify that only the new host is running.

A lost state volume cannot sign a move. [Pair a replacement](devices.md) under a fresh device name with the original owner's passphrase and a voter majority. For a lost voting machine, [replace its voting role](#replace-one-voter) first.

## Change a passphrase

Sign in on the account's private source dashboard. Open **Change passphrase**. Enter the current phrase and a different new phrase of at least 16 characters twice. The browser replaces the login signing key and re-encrypts the unchanged wrapping key. On success the dashboard signs out and reports how many remote caches were updated. Check the new login and download an older file from a different host. Keep both passphrases until you verify the outcome of an interrupted request.

An updated gateway rejects the old login and old sessions. An isolated gateway may still have only the old record. Someone with an old encrypted bundle and the old phrase can still recover the wrapping key. For suspected key compromise, upgrade every host first. Select **Replace backup encryption keys for future snapshots** during the change. Finish pending snapshots and disable scheduled expiration first. Keep both phrases until you have verified the outcome. Run a backup immediately, then restore an old and a new file through another updated host. An interrupted request can finish during the next backup. The browser keeps earlier private wrapping keys sealed in the new bundle for historical restores. Up to 16 wrapping keys can coexist. A fresh cache forces a complete upload even of unchanged files, so allow enough remote storage. Past ciphertext and old bundles remain exposed to anyone with the earlier keys. A compromised source machine must be secured separately. Forgotten credentials cannot be reset by friends. See [recovery login](recovery-login-v1.md).

## Drain contributed storage

This is a voluntary, explicit release of published replicas on **non-voters**. Draining does not expire snapshots. The preview reports verified allocations reachable from published indexes. It excludes unknown, corrupt, unreceipted and staging files. It does not promise that all bytes on the volume can be reclaimed.

```sh
sr_live drain preview
# Set SPAREROOM_QUOTA_BYTES=0 in this machine's .env, then recreate the service.
sr_compose up -d --no-build
sr_live drain apply
sr_live drain preview
```

The worker requires two eligible voting hosts in different remote zones. Each verifies its existing replica or fetches the ciphertext, checks the digest, persists it and signs a receipt. A majority commits a release binding the roster revision, source, worker allocation and both receipts. The worker rechecks both receipts before fencing the outgoing generation and removing its file. Voters cannot drain or retire, so concurrent drains never count each other as survivors. Ensure those voters have spare capacity before draining.

An interrupted drain may have completed some releases. Check space, connectivity, logs and the roster. Rerun preview and apply. If a generation is already fenced it cannot be allocated again. A crash after fencing can leave extra bytes. Keep the volume intact when the result is uncertain. Draining leaves snapshot history, abandoned writes and source files intact.

## Retire a non-voter

For a planned departure complete the drain first. Verify retained files through another gateway. On the initiating member run `sr_live retire eve > next.roster`. Stop the departing service and apply the roster to all remaining hosts. Retirement removes the device from active transport and future placement. It never orders file deletion. Its old signing key and slot remain available for validating past snapshots. The original login remains usable for recovery if its signed history, credential chain and required objects survive.

Never remove a service's volumes merely because a roster edit succeeded.

### Damaged ciphertext

A read verifies ciphertext size and digest and tries another peer when it cannot obtain the exact object. The repair scan can rebuild an already receipted file from a verified survivor, without owner keys. It stages and verifies the replacement before moving the live name, and preserves the bad inode under `/storage/quarantine`. This does not authorize a release or change an allocation generation. If the donor cannot be verified or the worker lacks quota, the old file is left in place and no valid repair is reported. Quarantine is not served to peers or browsers and its bytes count against storage quota. Worker startup reports aggregate counts in the node log for receipted, pending, orphaned, missing, corrupt, staged, quarantined and unexpected files. It reports logical staging and quarantine bytes separately and does not log object IDs or inspect quarantine contents. These are point-in-time local findings, not a coverage check or a cleanup plan. A digest-valid orphan has no matching active journal record; a pending file has a claim but no completed receipt. The audit neither promotes these files nor removes them. Preserve the volume and check current replica coverage before taking action. There is no automatic quarantine deletion; treat entries as evidence of a disk or filesystem problem and keep an independent backup while investigating.
