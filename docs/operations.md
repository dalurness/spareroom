# Operating a multi-host group

Start with [multi-host setup](multi-host.md). Use the same checkout and Compose files on every machine. These procedures apply to the multi-host service only. Protect state and maintain an independent backup. Run commands locally on the indicated host. Never send private keys, setup codes or passphrases to the founder.

## Before making changes

The original three voters remain fixed. A majority must be reachable to approve changes. The founder handles the roster. Keep its state safe. If two voters permanently lose state, preserve the remaining copies and recover files through a surviving gateway. This release cannot reconstruct the voting group.

Use the shell functions from the setup guide. Add this helper for commands inside the running node. The distinction matters because a one-off container cannot reach the running process through its own loopback interface.

```sh
sr_live() { sr_compose exec -T node sh /app/host.sh "$@"; }
```

In PowerShell 7 use `function sr_live { sr_compose exec -T node sh /app/host.sh @args }`. For a command with input redirection, pipe `Get-Content -Raw FILE` directly into `docker compose -f compose.host.yaml exec -T node sh /app/host.sh COMMAND` with your usual Compose overrides. Replace FILE and COMMAND with the indicated file and arguments.

Upgrade all machines before using any new command. Schedule a maintenance window. Stop new captures and wait for running jobs to finish. Keep each worker's storage and private state together. Use `sr_compose build node` and `sr_compose up -d --no-build` with the existing volumes. Verify status and test recovery. The journal migrates to [schema 2](worker-transfer-journal.md). Older images cannot open that schema.

## Add a host after initial setup

Here Eve joins as an ordinary member. The limit is 32 slots including retired devices. The original roster and slot numbers stay intact.

1. On Eve's new machine follow the [preparation steps](multi-host.md#prepare-each-machine). Run `sr_node init eve 10.33.0.15:8443` and save the device fingerprint. Include the appropriate shared zone as a final argument if needed.
2. On the running founder run `sr_live invite eve > eve.invite`. Share the invitation privately and verify the cluster fingerprint on an independent channel. The ticket expires in 24 hours. To cancel before approval use `sr_live revoke INVITATION_ID`. The invitation alone grants no access.
3. On Eve's machine run `sr_node claim CLUSTER_FINGERPRINT < eve.invite > eve.claim`. Send the signed claim back. The founder verifies the 64-character device fingerprint with Eve separately.
4. On the founder run `sr_live approve DEVICE_FINGERPRINT < eve.claim > next.roster`. The command records the claim, commits the roster addition and installs it on the founder. Keep the command's diagnostic output separate from the roster.
5. [Apply the roster](#apply-the-roster) to existing members. On Eve's machine use `sr_node install < next.roster` and `sr_compose up -d --no-build`. Create her account privately with her own setup code.

## Apply the roster

After **each** approval, move or retirement, distribute the founder's signed `next.roster` to all remaining members through a trusted channel. On each existing member except the founder run

```sh
sr_live update < next.roster
```

If the node is stopped, use `sr_node update < next.roster`. The installer checks the original issuer and genesis, the complete signed prefix and two voter signatures per extension. Rollbacks, altered entries and roster forks are rejected. Restart the updated services, including the founder, with `sr_compose restart node`. Do this one voter at a time. A relocated host needs the cutover procedure below. Bring offline hosts up to date before letting them reconnect. Check the peer list and complete a backup and a restore before the next edit.

The update is a manual rollout. A voter aware of a committed roster edit pauses other approvals until it loads the new roster. An isolated machine can still trust old pins. Block obsolete endpoints at the private network boundary. Never assume an offline peer has received a revocation.

If a command lost its output after committing, recover the current roster on the founder with `sr_live export > next.roster`. If an edit was staged and awaiting a majority, bring back the original voters and run `sr_live retry > next.roster`. Do not discard pending state or issue a conflicting edit. If approval was interrupted before staging, repeat the same claim with the same verified fingerprint while the ticket is valid.

## Move a host or renew its TLS certificate

This is a planned replacement with intact state. The device retains its account, signing identity, history, zone and voting role. The old device signs a new endpoint and a freshly generated TLS pin. Use the same endpoint to renew an expiring certificate. Do this before expiry.

```sh
# On the machine being moved
sr_live prepare-move 10.33.0.25:8443 eve > eve.move
# On the founder after independently verifying the move fingerprint
sr_live move MOVE_FINGERPRINT < eve.move > next.roster
```

Apply the roster everywhere. The moving host needs its staged private key. For hardware replacement, stop the old service before copying the **current, complete** state volume and storage directory to the replacement over a secure channel. Preserve ownership and permissions. Restore the read-only source mount, configure the new bind address and start the replacement with its transferred volumes. Never run both copies, restore an earlier voter database or initialize the replacement from scratch under an existing identity. A change of physical zone requires a different migration and is unsupported. The move stages fresh key material before approval. Older private keys can remain in the state volume, which must stay protected. After cutover verify that only the new host is running.

A lost state volume cannot sign a move. For a lost non-voter, recover its old snapshots through another trusted host and enroll a fresh device under a new name. Preserve old history. The new account has separate credentials and history. A lost voter cannot be reassigned in this version.

## Change a passphrase

Sign in on the account's private source dashboard. Open **Change passphrase**. Enter the current phrase and a different new phrase of at least 16 characters twice. The browser replaces the login signing key and re-encrypts the unchanged wrapping key. On success the dashboard signs out and reports how many remote caches were updated. Check the new login and download an older file from a different host. Keep both passphrases until you verify the outcome of an interrupted request.

An updated gateway rejects the old login and old sessions. An isolated gateway may still have only the old record. Someone with an old encrypted bundle and the old phrase can still recover the wrapping key. A suspected compromise needs separate data-key migration. Forgotten credentials cannot be reset by friends. See [recovery login](recovery-login-v1.md).

## Drain contributed storage

This is a voluntary, explicit release of published replicas on **non-voters**. Every snapshot stays retained. The preview reports verified allocations reachable from published indexes. It excludes unknown, corrupt, unreceipted and staging files. It does not promise that all bytes on the volume can be reclaimed.

```sh
sr_live drain preview
# Set SPAREROOM_QUOTA_BYTES=0 in this machine's .env, then recreate the service.
sr_compose up -d --no-build
sr_live drain apply
sr_live drain preview
```

The worker requires two eligible voting hosts in different remote zones. Each verifies its existing replica or fetches the ciphertext, checks the digest, persists it and signs a receipt. A majority commits a release binding the roster revision, source, worker allocation and both receipts. The worker rechecks both receipts before fencing the outgoing generation and removing its file. Voters cannot drain or retire, so concurrent drains never count each other as survivors. Ensure those voters have spare capacity before draining.

An interrupted drain may have completed some releases. Check space, connectivity, logs and the roster. Rerun preview and apply. If a generation is already fenced it cannot be allocated again. A crash after fencing can leave extra bytes. Keep the volume intact when the result is uncertain. No history expiration, automatic deletion of abandoned writes or deletion of source files is performed.

## Retire a non-voter

For a planned departure complete the drain first. Verify retained files through another gateway. On the founder run `sr_live retire eve > next.roster`. Stop the departing service and apply the roster to all remaining hosts. Retirement removes the device from active transport and future placement. It never orders file deletion. Its old signing key and slot remain available for validating past snapshots. The original login remains usable for recovery if its signed history, credential chain and required objects survive.

The three voter slots, original zone assignments and founder cannot be changed. Never remove a service's volumes merely because a roster edit succeeded.
