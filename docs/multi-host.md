# Run SpareRoom on separate hosts

Use a fresh group of 3–32 hosts in at least three independent locations. Each runs one Linux container with a read-only source, an encrypted store for other people and a private Docker state volume. Owners can [share one login across devices](devices.md). Every participant can recover through a surviving host with access to the required objects.

**Use disposable data and keep independent backups.** Choose the founder, initial voters and physical zones before sealing. Use [group operations](operations.md) for later additions, planned host moves, TLS renewal, login changes, voluntary drains and non-voter retirement. A single-machine pilot cannot migrate in place. Loss of two voting states pauses new snapshots until the original quorum returns or the operators complete [offline recovery](majority-recovery.md). The recovery path can still read previously certified history. Do not use this for real vaults.

## Prepare each machine

Install Docker with Compose v2. Use the same checkout on all hosts. The commands below use Bash from the repository root. Use a trusted private network with bidirectional connections on TCP 8443. Use stable IPs or DNS names reachable from **inside the containers**. Synchronize clocks. Only the peer port should be accessible to the other machines.

In this example Alice, Bob and Carol have private addresses 10.33.0.11, 10.33.0.12 and 10.33.0.13. Each creates their **own** local `.env` using [the example](../deploy/host.env.example). For Alice that could be

```dotenv
SPAREROOM_BIND=10.33.0.11
SPAREROOM_PEER_PORT=8443
SPAREROOM_SOURCE=./backup
SPAREROOM_STORAGE=./storage-data
SPAREROOM_QUOTA_BYTES=10737418240
SPAREROOM_INTERVAL=3600
SPAREROOM_PORT=8000
```

If the single-machine cluster already uses ports 8000 and 8001, choose different local ports such as 8100 and 8101. Use the machine's own interface address for `SPAREROOM_BIND`. It defaults to loopback. If using a nondefault peer port, include it in the advertised endpoint below. The two directories must exist and be separate. Only [registered read-only source mounts](source-mounts.md) may be nested. The storage filesystem must support hard links, durable writes and directory sync. Keep state, storage, enrollment files and the repository out of the source.

```sh
mkdir -p backup
(set -C; printf 'SpareRoom recovery check\n' > backup/check.txt)
# On Linux, create a fresh dedicated storage directory.
sudo install -d -o 10001 -g 10001 -m 0700 storage-data
```

The source must be readable by UID 10001. Alternatively use an empty source directory on a storage-only host and skip creating its browser account. To contribute zero space set the quota to 0. Every backup still needs two eligible remote storage zones.

## Set up in the browser

On each new host, use a password manager to generate **a different random 64-character hexadecimal code**. Set `SPAREROOM_SETUP_CODE` to that value in the private local `.env`. Keep the code out of the source folder, shared files, shell history and Git. Anyone with the code and access to the private dashboard can configure the host until you create the account. Docker administrators can read environment values. Use only a trusted machine.

Start the service once. On Linux with a dedicated storage directory run

```sh
docker compose -f compose.host.yaml up -d --build
```

On Docker Desktop, or to let Docker manage storage instead, use

```sh
docker compose -f compose.host.yaml -f compose.volume.yaml up -d --build
```

1. Open [the private dashboard](http://localhost:8000) on each host using its configured port. Check the origin, acknowledge the warning and enter the code. Choose a permanent lowercase username, the reachable peer address including its port and an optional shared zone. Hosts in the same failure domain must enter the same zone. Blank means an independent owner zone.
2. On exactly one host choose **Create cluster**. Make one invitation per username. Save each immediately and send it privately to the intended friend. Send the cluster fingerprint through a separate authenticated channel. Invitations expire after 24 hours by default. A shorter lifetime can be chosen when issuing them. Revoke a lost invitation and issue another.
3. On each joining host, import the invitation JSON, check the cluster fingerprint and create a signed claim. Send that claim back. Confirm the device fingerprint with the founder independently. The founder enters it when approving the claim. The invited username is not enough to identify the device: someone with the invitation can make a competing claim using the same name. Never approve a fingerprint you have not confirmed. An exact retry is safe; a different device cannot replace the approved claim for the same invitation.
4. The founder chooses exactly three reliable machines in distinct zones and seals the roster. The founder can be a non-voter. The founder can later [replace a single voter](operations.md#replace-one-voter) with both continuing voters online. Two of the three machines must agree to commit new decisions. Keep the founder available for membership changes.
5. Send the signed roster to every approved host. Each joining host imports it. Click **Start host** on each machine. Once the hosts are online, accept the warning again, use the **same local installation code** and choose a separate strong passphrase. Finish the [backup and recovery check](#start-back-up-and-recover).
6. Remove the setup variable from each local `.env` after account creation. The saved roster disables browser enrollment and creating the account consumes the setup file. Recreating the container at the next maintenance window removes the old variable from its environment. Keep state intact. Use **Manage** on your own private dashboard for [ongoing operations](operations.md#manage-in-the-browser).

Setup locks after ten minutes without a successful action. Unlock again to resume. A lost roster can be exported again. A lost claim can be recreated from the original valid invitation. Never share a code, passphrase or private state. Use the CLI below instead if you prefer to keep setup disabled or operate a storage-only host without a browser account.

## Command-line setup

Leave `SPAREROOM_SETUP_CODE` unset for this workflow. Define these functions on each machine for the current shell. On Docker Desktop or to use Docker-managed storage, include `-f compose.volume.yaml` after `-f compose.host.yaml` in the function and skip creating `storage-data`. Keep the same files for every command on that machine.

```sh
umask 077
sr_compose() { docker compose -f compose.host.yaml "$@"; }
sr_node() { sr_compose run --rm --no-deps -T node "$@"; }
sr_compose build node
```

### Using PowerShell on Windows

Use PowerShell 7.4 or later and Docker Desktop in Linux mode. Create the source directory with `New-Item -ItemType Directory -Path backup` and put a disposable file inside. Use Docker-managed storage. These functions replace the Bash functions above.

```powershell
function sr_compose { docker compose -f compose.host.yaml -f compose.volume.yaml @args }
function sr_node { docker compose -f compose.host.yaml -f compose.volume.yaml run --rm --no-deps -T node @args }
sr_compose build node
```

The commands below that use input redirection with `<` need a pipeline in PowerShell. Use these equivalents on the relevant host for each participant. Use the same Compose files for every command.

```powershell
Get-Content -Raw bob.invite | docker compose -f compose.host.yaml -f compose.volume.yaml run --rm --no-deps -T node claim CLUSTER_FINGERPRINT > bob.claim
Get-Content -Raw bob.claim | docker compose -f compose.host.yaml -f compose.volume.yaml run --rm --no-deps -T node approve BOB_DEVICE_FINGERPRINT
Get-Content -Raw friends.roster | docker compose -f compose.host.yaml -f compose.volume.yaml run --rm --no-deps -T node install
```

## Form the group once

Run only the line corresponding to the local host. The login starts with a lowercase letter, allows lowercase letters, digits and internal hyphens, and has a 32-character maximum. An optional final argument such as `parents-house` groups hosts at the same location even when their owners differ. Omit it for a separate owner zone. Names and zones are public within the group.

```sh
sr_node init alice 10.33.0.11:8443
sr_node init bob   10.33.0.12:8443
sr_node init carol 10.33.0.13:8443
```

Save each **device fingerprint**. Recover it later with `sr_node fingerprint`. Only the founder, Alice, runs

```sh
sr_node found
sr_node invite bob > bob.invite
sr_node invite carol > carol.invite
```

Share each private invitation only with its recipient. The invitation expires after 24 hours by default. For a shorter lifetime, pass minutes (1–1440) after the recipient’s name, for example `sr_node invite bob 15`. Record the invitation ID printed separately. Before sealing, Alice can cancel it with `sr_node revoke INVITATION_ID`. The **cluster fingerprint** from `found` is also available via `sr_node cluster-fingerprint`. Verify the full fingerprint independently, for example on a call. Use the 64 hexadecimal characters without surrounding quotes.

Bob runs the first claim and Carol runs the second on their respective hosts. Replace `CLUSTER_FINGERPRINT` with the verified value. Send the resulting signed claim back to Alice. Never transfer any contents of `/state`, personal setup codes or passwords.

```sh
sr_node claim CLUSTER_FINGERPRINT < bob.invite > bob.claim
sr_node claim CLUSTER_FINGERPRINT < carol.invite > carol.claim
```

Alice verifies the two device fingerprints independently with Bob and Carol and runs

```sh
sr_node approve BOB_DEVICE_FINGERPRINT < bob.claim
sr_node approve CAROL_DEVICE_FINGERPRINT < carol.claim
sr_node seal > friends.roster
```

Include all initial voters **before** sealing. Later additions join as non-voters until explicitly promoted. To choose three voters explicitly, replace the last command with `sr_node seal alice bob carol > friends.roster` using your preferred names from three distinct zones. Without names, the CLI chooses the first three distinct zones, starting with the founder and continuing in login order. Existing rosters keep their original voters. The founder installs the signed roster at seal time. Recover the public file with `sr_node export > friends.roster`. Send it privately to the other participants. Each non-founder runs

```sh
sr_node install < friends.roster
```

## Start, back up and recover

Start every enrolled host before setting up the first account. Browser installations can skip this command block.

```sh
sr_compose up -d --no-build
sr_compose ps
sr_compose logs --tail 30 node
sr_compose exec node cat /state/setup
```

For an additional or replacement device, [pair before creating an account](devices.md). Otherwise each owner opens [the private dashboard](http://localhost:8000) on their own host, verifies the address, accepts the warning and uses their one-time code. On a headless Linux server use a trusted SSH tunnel with the same local port, for example `ssh -N -L 8000:127.0.0.1:8000 alice@10.33.0.11`. Use the exact hostname `localhost`. Pick a unique high-entropy passphrase of at least 16 characters. There is no reset. Wait for **Complete**. Record a checksum for a test file and verify a recovered download on another machine.

On a surviving host choose **Recover a different account** if prompted to set up a new account. Enter the original login and passphrase. Check the snapshot date. The gateway can have stale history. Browse to a file, download it and sign out. Only the original account on its private host can trigger a backup. The [browser formats and trust assumptions](local-cluster.md#browser) apply here too. A malicious gateway can replace the JavaScript. A stolen bundle permits offline password guessing.

## Optional separate recovery listener

Leave this disabled unless you operate a trusted HTTPS reverse proxy. Add these settings to the gateway's local `.env` and append `-f compose.recovery.yaml` to the `sr_compose` function before `"$@"`. Run `sr_compose up -d --no-build` again.

```dotenv
SPAREROOM_RECOVERY_ORIGIN=https://restore.example.org
SPAREROOM_RECOVERY_PORT=8001
```

Use your actual lowercase HTTPS origin without a trailing slash. Reverse proxy that dedicated hostname to `http://127.0.0.1:8001` on the same machine. Preserve the original Host and Origin, disable caching and body logging, and apply request limits per client, including header and body timeouts. The application bounds concurrent recovery API body reads; this does not replace connection or rate limits at the proxy. Keep it private to trusted users. Never proxy port 8000. The listener uses separate tickets and a read-only route list. It omits the cluster dashboard and denies setup and backup commands even to the local owner. An exact `http://localhost:PORT` origin is also supported for local testing. Cookies can be sent across ports on the same hostname, so keep other local services trusted.
The [five-host CI drill](https://github.com/dalurness/spareroom/actions/runs/49305008730) uses an ephemeral loopback TLS certificate, distinct hostname and HTTP upstream. It tests fresh-browser HTTPS recovery without publishing any ports beyond loopback. Use a publicly trusted certificate for a real deployment, and do not copy the test proxy or browser flags.

## Failure behavior

- The source signs each snapshot. Publication requires signed receipts from two distinct remote zones per object, a committed Raft decision with two voter signatures and two remote history acknowledgments before the source reports completion. Zone labels are self-reported. Check physical separation yourself.
- A minority cannot publish. Keep the pending state and bring back the **original** voters. Retry **Back up now** to finish the pending snapshot, then run again to capture subsequent changes. A completed snapshot still depends on surviving readable ciphertext. Metadata targets three copies when available.
- Repairs copy verified ciphertext without owner credentials, including during a partition. Excess replicas can remain. Lowering a quota limits new writes. Use [automatic quota rebalancing](operations.md#rebalance-contributed-storage) or [set one-time or recurring retention](operations.md#expire-older-snapshots) in Storage. Both default to off. Monitor free space on the separate state volume too. Each source keeps history summaries and its latest index in memory. [Consensus storage](consensus-storage.md) compresses committed blocks. History and compressed data continue to grow.
- Use `sr_compose stop` and `sr_compose start` to pause and resume. Keep the state volume and storage together. Never clone a voter, delete its journal, rerun initialization to recover, or use `down -v`. Protect local state like the original files. It contains identity keys and local reuse keys.
- TLS leaf certificates expire after 825 days. There is no automatic renewal. Use [the signed move procedure](operations.md#move-a-host-or-renew-its-tls-certificate) to renew a pin before expiry. Members and voters must be trusted to follow the protocol. Raft assumes crash failures and partitions. Malicious voters are outside its threat model.

## Protocol and compatibility

This deployment has a distinct on-disk roster and network protocol. Never mix it with legacy single-machine volumes. The original signed roster remains the trust anchor. [Administrative decisions](operations.md#apply-the-roster) extend it in order. Each connection authenticates both peers against the enrolled CA certificates and exact leaf pins. The request starts with ASCII `SRP2`, the 16-byte cluster ID and a one-byte source slot in the signed roster. After offline majority recovery the prefix becomes `SRP3` followed by the 32-byte recovery fingerprint, cluster ID and source slot. Each host requires its own active recovery fingerprint. The service then uses the [length-prefixed frames](local-cluster.md#worker-operations). Only the source for that slot can upload, replay a transfer, request publication votes or publish an index. Every active member can propose membership changes and send an `Update` request with a signed roster of at most 1 MiB. The receiver validates the entire signed chain against its own root, genesis, edit prefix and device identity, then persists the new revision atomically. The `ok` acknowledgement precedes restart. Repeating a current revision is safe. Device-specific decisions use the signing key for their own slot. Retired slots remain reserved, with their signing keys retained for historical verification. Pinned members can read published encrypted objects for recovery and repair. Treat account names, object sizes, timing and the membership list as visible to peers.

Allocation identifiers derive from SHA-256 over ASCII `SpareRoomAllocation`, byte 1, the account and device IDs and the ciphertext digest. The transfer uses the first 16 bytes and the generation uses the next eight in big-endian order. The index retains its source signature and adds a map from voter slots to Ed25519 signatures. Each attestation covers ASCII `SpareRoomPublication`, bytes 1 and 1 and the compact JSON decision in [quorum.rs](../web/src/node/quorum.rs). Source proposals use bytes 1 and 0. The decision binds the cluster, source slot, sequence, predecessor, head and hash of the source's signed index message. Each voter stores the log and hard state in SQLite before sending replies. Restart replays committed entries. The browser trusts the gateway to provide the correct public keys and verify the majority certificate.

### Administrative decision streams

Existing snapshot decisions omit `data` and use source slots 0 through 31. Administrative decisions use the same signed framing with a compact JSON string in `data`. Both digest fields contain SHA-256 of the UTF-8 bytes of that string. A voter handoff changes one slot at a time. A decision needs two distinct voter signatures. The Raft projection rejects a sibling at a previously committed sequence.

| Stream | Signer | Meaning |
| --- | --- | --- |
| 32 | Active member | Ordered, hash-linked roster edits bound to the founding roster fingerprint |
| 33–64 | Active source belonging to the account | Ordered [login changes](recovery-login-v1.md#running-application), starting with sequence 1 for revision 2 |
| 65–96 | Outgoing worker | A [drain release](operations.md#drain-contributed-storage) for one exact allocation and roster revision |
| 97 | Inviting member | Issuance of a signed invitation containing a challenge public key |
| 98 | Inviting member | Acceptance of one signed device claim or cancellation of that invitation |
| 99–130 | Account’s source | Owner-signed prefix expiration, sequenced by the final snapshot to retire |

The independent release and invitation decisions use the first eight bytes of the transfer ID or challenge public key as an unsigned big-endian sequence, mapping zero to one. A collision blocks a conflicting change. Complete identities and signature checks remain mandatory. With explicit selection, the signed founding data contains `voters`, an array of three zero-based member slots in different zones. Omitting it preserves the original signed representation and deterministic selection. Upgrade every host before using explicit selection. The old on-disk roster has no edits. Later versions append signed changes and voter certificates. The roster size limit is 1 MiB. Keep a current copy, including after TLS moves.

See [the browser setup drill](../tests/dashboard.mjs), [the five-host drill](../tests/multihost.mjs) and [the roadmap](../ROADMAP.md) for tested behavior and remaining work.
