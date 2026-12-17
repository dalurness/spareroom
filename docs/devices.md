# Add a device or replace a lost one

Use this procedure when a second machine should back up its own files under your existing login. If you have the original state volume and are moving the same device, use [Move a host](operations.md#move-a-host-or-renew-its-tls-certificate) instead.

## Before pairing

- [Upgrade the group](upgrade.md) together. Confirm you can sign in with your original login and restore a published snapshot through a surviving host. Pairing requires the original signed account record, its committed history and two of the three voting machines.
- Isolate lost hardware. If it was a voter, [transfer its vote](operations.md#replace-one-voter) before retiring it. After losing two voters, [recover the majority](majority-recovery.md) first. If you will still have the old machine, drain contributed storage before retirement.
- [Enroll the new host](operations.md#add-a-host-after-initial-setup) with its own unique name and empty state. Stop before creating an account. A machine with an independent account cannot merge its backups into another account. Retired identities still count toward the 32 slots.

## On the new host

1. Open the private dashboard on the new machine. Choose **Pair with an existing account**. Enter this machine’s setup code, the original account login and the current owner passphrase.
2. Leave **Lost device name** empty to keep both devices active. To replace a lost non-voter, enter its exact roster name. Pairing and retirement commit together. A previously retired device needs no further retirement.
3. Submit and wait for the service to restart. Sign in with the original login. Verify the roster has reached the other hosts and check the first completed backup. Devices without a zone override share their owner’s default zone. [Set an explicit zone](zone-changes.md) for a separate location. Voters must stay in distinct zones.
4. On a trusted recovery gateway, sign in and use **Backup device** to select each history. Download a known file from each and check its contents. Restore any missing source files to the new machine separately. Pairing does not copy files into a source mount or recover lost replicas.

Each device signs a separate snapshot sequence. Schedules, expiration and storage limits are local. Switching to another device gives read-only recovery, including retained versions from retired devices. [Changing the passphrase](operations.md#change-a-passphrase) on an active source changes the login for all devices. Let pending captures finish across devices before replacing wrapping keys. A disconnected gateway may accept an old credential until updated. Retirement cannot invalidate copies someone already has.

## Approval and interrupted setup

The browser unlocks the account locally and signs a proof covering the cluster, account, new device, roster revision, credential revision and optional replacement. The new host also signs the roster edit. Voters check the account key against committed history and check that the new slot has no published snapshots. Two voting machines must certify the edit. Administrators cannot substitute a vote for the owner proof. The recovery listener never accepts pairing.

After an interruption, check the installed roster before trying again. Restart the new machine to finish an installed pairing. For a staged edit, restore voter connectivity and follow the [retry and export procedure](operations.md#apply-the-roster). Export the current roster after retry before distributing it. Keep the state volume intact.

Run `node tests/dashboard.mjs --devices` with the [dashboard test prerequisites](multi-host.md). The drill uses five disposable hosts, takes the original source offline, pairs its replacement and verifies recovery through a different host.
