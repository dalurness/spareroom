# SpareRoom — encrypted off-site backups with friends

**Opensource Cluster · DESIGN.md · Draft 0.1 · 16 December 2026 · Multi-host build with signed roster changes**

A group of friends contributes disk space on home servers. Each member chooses what to protect by mounting directories. Each server stores encrypted pieces for other members. A member who loses every device should be able to borrow a computer, call a friend for their domain, and recover a file in a browser using a simple username and one remembered passphrase.

**Release criterion.** Destroy the source and its local state, disconnect one storage peer, then recover a selected file byte for byte through a surviving gateway. The browser must download no unrelated file contents. Restore redundancy without bringing the source back.

**Implementation boundary, 16 December 2026.** The [running local cluster](docs/local-cluster.md) provisions one owner, one source, three fixed workers and a gateway on a single Docker host. It uses real disk writes, signed receipts, mutual TLS, a sealed account bundle and client-side selective restore. It keeps two chunk copies and targets three metadata copies. All local containers share a failure domain, so they provide zero independent off-site zones. Each role mounts only its required paths. Explicit initialization prepares the private roster and a one-time local setup code. The warning precedes the credential form. A missing or empty source blocks capture while leaving existing recovery available. Worker repair is additive and never authorizes a release. The remaining sections describe the target distributed contract.

The [multi-host deployment](docs/multi-host.md) runs one container per machine with one device per host and a shared login across an owner’s devices. A signed founding roster fixes the initial identities and zones. A sequence of certified edits admits new non-voters, moves existing devices to new TLS pins and endpoints and retires non-voters while retaining their history. The founder selects three initial voters in distinct zones when sealing the signed roster. Legacy rosters and the CLI without names use the first three distinct zones. The bootstrap founder can be a non-voter. Every active member administers the sealed roster. Offline majority recovery requires all surviving active hosts. The surviving voter coordinates if the founder was retired or lost as a voter. A three-voter Raft group serializes source-signed snapshot decisions. Recovery verifies two voter signatures on each index without contacting a leader. A separate opt-in listener handles read-only browser access. [Group operations](docs/operations.md) cover signed roster rollout, planned hardware moves using intact state, browser login-key rotation and explicit drains. A fresh host can opt into code-protected private browser setup. Once enrolled, the local owner can check signed snapshot copies, set quota and schedule, initiate a protected drain and manage signed files. Any active member can send certified edits to reachable enrolled peers over pinned TLS. Returning members poll pinned peers for certified extensions and can manually import an update if no known peer is reachable. Public recovery has no management routes. With both continuing voters online, any active member can replace one voter. Multi-host owners can opt into quota migration and one-time or recurring expiration of older snapshots. A fresh wrapping key starts a new chunk cache for future captures. Earlier keys stay sealed for historical reads. [Device pairing](docs/devices.md) links a fresh enrolled identity to an existing owner and can retire a lost non-voter in the same certified edit. Large inventories use [paged manifests](docs/manifest-v2.md). Voters store [compressed committed blocks](docs/consensus-storage.md). See [worker reconciliation](docs/storage-reconciliation.md).

## 1. Contract with the user

| User action | System behavior |
|---|---|
| Mount a folder | Capture versioned snapshots of ordinary files, regardless of type or layout. |
| Register another device | Add a separate source tree and device credentials under the same account. |
| Leave zone blank | Group all of that user's devices in one failure domain. |
| Specify a zone | Use the selected cluster-wide physical location for this device. |
| Contribute 0 GB | Back up data without accepting incoming storage. A node with no source can instead contribute storage only. |
| Reduce a quota | Stop admissions above the new cap immediately. Move existing objects safely in the background. |
| Lose a peer | Start repair as soon as loss is detected. Delay deletion of excess copies until stable. |
| Sign in through a friend | Show a trust warning before login. Reveal only the signed-in account's files and settings. |

The default target is **two independent remote copies of every required object**. The original local files never count. Copies may be spread over many peers. Restoring a snapshot requires one valid copy of every referenced object, including the keys and metadata needed to find it. Two copies are a target, never a guarantee of uninterrupted availability.

This is a backup service. Deleting a source file must leave retained snapshots recoverable. Live multi-writer synchronization, public file sharing, erasure coding, native clients, token economies and running a password manager inside the backup process are outside v1.

## 2. Deployment and boundaries

One Linux container per server, two user-managed paths and one automatic persistent volume. See [compose.host.yaml](compose.host.yaml) for the implemented interface. This example specifies the proposed interface. The image has not been published.

```yaml
services:
  cluster:
    image: opensource-cluster:dev
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"
      - "8443:8443"
    environment:
      CLUSTER_NAME: friends
      DEVICE_NAME: home-server
      # CLUSTER_ZONE: parents-house
    volumes:
      - /mnt/important:/backup:ro
      - /mnt/contributed:/storage
      - cluster-state:/state

volumes:
  cluster-state:
```

Ordinary subdirectories such as /backup/git and /backup/documents work. The multi-host deployment can [register separate read-only mounts](docs/source-mounts.md) at direct children. Each gets its own directory descriptor and participates in the mount fingerprint. Reject overlapping source, storage and state paths. Check expected mounts on startup and before scans. Missing or unexpectedly empty sources pause publication and raise an alert. Never interpret a lost mount as intentional mass deletion. Restore into a browser download or a separately authorized empty destination, never through the read-only mount.

- **/backup** is readable only by the local source process. Scan regular files and directories. Preserve empty directories and relative paths. Skip special files and symlinks in v1 with a visible report. Reject traversal and absolute paths on restore.
- **/storage** holds only encrypted peer objects, temporary writes and rebuildable inventory. Shard paths by opaque object ID under metadata/ and chunks/. Never derive disk paths from user filenames.
- **/state** holds restricted device keys, SQLite indexes, job journal, settings and durable coordination state. Losing this volume means re-enrollment. Account recovery must work without it.

Expose the peer listener only to enrolled peers over mutually authenticated TLS, initially via an existing private overlay or reachable peer addresses. Bootstrap with an expiring single-use invitation and a pinned cluster identity. NAT traversal and public relays are deferred. The browser UI binds to loopback on the host by default. Opt in to public recovery through an HTTPS reverse proxy. Keep local node administration private even when recovery is public.

## 3. Components and implementation choices

```mermaid
flowchart TD
  S[Mounted source] --> A[Local backup agent]
  P[Optional export container] --> S
  A --> M[Encrypted manifests]
  A --> C[Encrypted chunks]
  M --> W[Peer storage workers]
  C --> W
  R[Placement and repair] <--> W
  R <--> I[Placement inventory]
  B[Browser] <--> G[Member gateway]
  G <--> W
  G <--> I
```

The agent sees its own source. The worker handles ciphertext without user keys. The gateway authorizes requests and streams encrypted responses. The browser unlocks the account and interprets files. These are modules in the same image. A compromised host can read its own mounted sources and change the web client it serves.

Use a Rust workspace with separate crates for domain types, snapshot format, placement, worker storage, coordination, browser crypto and web transport. Ship static assets in the image and use server-rendered HTML for the shell, small JavaScript modules and a browser-compatible crypto implementation. Keep decrypted views client-side. Use SQLite locally and avoid external databases, queues and required cloud infrastructure.

**Framework decision.** Benchmark Laravel Rust and Axum on the same login shell, streaming object route and event feed before choosing. Prefer Laravel Rust if it meets the footprint and streaming requirements without extra services. Keep the engine framework-independent. Measure stripped image size, idle RSS and CPU, peak RAM during repair, cold build and incremental build on a documented machine. Initial goals are under 100 MB compressed image, 50 MB idle RSS and 1% of one idle core. These are targets, not measurements.

The distribution requirement calls for independent object placement. Start with a narrow object store over files and an explicit versioned manifest format. Reuse maintained cryptographic, consensus and chunking libraries. Do not treat a Restic repository as a set of independently movable files. No separate backup UI or storage daemon is required.

## 4. Identity, devices and zones

Use stable random IDs for cluster, account and device. A short cluster-unique lowercase login such as dallin maps to an account ID. A display name is separate. Renaming an account cannot change placement. Each device has a unique signing identity, an owner, an optional source, a contribution limit, a zone and a revocation state. New devices authenticate, receive explicit account approval and publish their own snapshot history. Revoking a device blocks future writes while retaining its snapshots.

**Effective zone** is the explicit cluster zone ID when set, otherwise the stable default zone attached to the owner. Resolve labels to IDs at registration. Offer existing zones before creating a new one. An explicit zone is shared across users. Two different owners at one house should select the same zone. Let users select an existing default zone as well. The UI must explain that the cluster cannot verify physical separation.

| Device | Owner | Zone selection | Eligible for Dallin's home backup? |
|---|---|---|---|
| Home server | Dallin | Default | No, source |
| Basement NAS | Dallin | Default | No, same zone |
| Off-site NAS | Dallin | parents-house | Yes, explicitly separate |
| Alex's server | Alex | Default | Yes |
| Alex's second server | Alex | Default | Yes, but cannot count alongside Alex's first |
| Ryan's server | Ryan | parents-house | Yes, but cannot count alongside the off-site NAS |

Exclude the source device and its zone. Choose distinct destination zones. Prefer different owners when otherwise comparable. An explicitly remote device belonging to the source owner is eligible. Never quietly relax zone separation. If only one remote zone exists, store one copy, display degraded protection and request another zone.

A device has one active physical zone. Treat a zone change as a placement event for both its hosted objects and its own retained backups. Bind each snapshot to its source device and record the original zone for audit. Re-evaluate using the current source zone while enrolled, then preserve the last known zone after removal. Changing a label alone does not move data. Restrict cross-device chunk reuse in v1 so different source-zone policies cannot conflict.

### Invitation-only membership

The private dashboard and CLI exchange signed JSON invitations and claims. After bootstrap any active member requests quorum approval for issue, cancellation, claim acceptance and the roster edit. A signed update must be applied on remaining hosts and services restarted. One certification can replace one voting machine. Login and device creation are paired for one host per account. The following browser enrollment flow is the target for future releases.

There is no open registration, including on the private network. Only an explicit local initialization on a fresh node can create a new cluster and its founding administrator. Missing state never triggers initialization or a public first-user setup page. Rejoining an existing cluster requires enrollment.

1. **Invite.** From private administration, any active member creates a revocable invitation for one ordinary account. Record issuer, cluster, expiry (24 hours by default; the issuer can choose a shorter lifetime), status and a digest of a cryptographically random 32-byte secret. Show the secret once as a link or pasteable code. Never log it or replicate it in plaintext. The invitation alone conveys no rights. Admission grants membership administration. Becoming a voter requires a separate handoff.
2. **Claim.** Share the link privately. Use an HTTPS enrollment page with a pinned cluster identity, separate from recovery and admin routes. Put the secret in the URL fragment, clear it from browser history immediately, load no third-party resources and submit it only on explicit confirmation via POST. Opening or previewing a link must not consume it. Rate-limit requests and return generic failures. The browser creates an account key and proves possession against a fresh cluster-bound challenge. Atomically bind the first valid claim to that public key. A retry by the same key is idempotent. A different key cannot take over the claim.
3. **Confirm.** A forwarded link can reach the wrong person. The issuer verifies the pending account key fingerprint with the intended recipient through a separate trusted channel and explicitly approves it. Until approval, the claimant has no membership, peer list, storage or recovery access. Recheck issuer authority, expiry, revocation and login availability at commit. Atomically consume the invitation and activate exactly one account. Reject outstanding invitations if their issuer loses permission. Audit decisions without recording secrets.
4. **Enroll a device.** An authenticated account owner approves each device separately using a short-lived, single-use pairing challenge bound to the cluster, account and device public key. Verify possession of the device key before issuing peer credentials. Require mutual TLS and active device membership for peer operations. An invitation cannot authenticate a peer, reset credentials or unlock backups.

Use the replicated membership log for invitation issuance, claims, approvals, revocations and device enrollment. After initial local bootstrap, require the configured voting quorum for every transition. Fail closed during partitions. Existing browser recovery follows section 7 independently. Revoking an unused or pending invitation cancels it. Removing an active member is a separate membership decision that preserves retained snapshots.

## 5. Snapshot and retrieval protocol

### Write path

1. Scan on startup, on a configurable schedule (hourly by default), and on demand. Debounce filesystem notifications. Recheck size and modification time after reading each file. Reject a capture if a file changes while it is read. Linux opens paths relative to a pinned root descriptor, refusing symlinks and filesystem crossings; it compares file identity, length, modification time and change time before signing. This is not an atomic filesystem snapshot. Use an immutable filesystem snapshot or an exporter for transactional consistency.
2. Start with fixed 4 MiB chunks and a shorter final chunk. Reuse authenticated unchanged chunks within one source across snapshots. Compare content-defined chunking later using real Git and database workloads. Never publish plaintext hashes to peers.
3. Encrypt new chunks locally with a vetted authenticated encryption library. Address immutable objects by the SHA-256 digest of the complete versioned ciphertext envelope. Use randomized encryption and a private local reuse index. Never reuse a nonce under the same key. Bind object type, format and owner context to authentication.
4. Write encrypted directory pages and file manifests containing names, file sizes, times, ordered object references, decryption material and integrity information. Sign a per-device snapshot head with a sequence, predecessor and encrypted root reference. Publish an opaque list of required object IDs for repair and retention, without names or file boundaries.
5. Obtain durable receipts for every object. Publish the snapshot as recoverable only after at least one complete remote set exists. Mark it protected only after two qualifying copies of every dependency exist. Preserve the prior complete snapshot throughout interrupted writes. Show pending uploads separately. The pilot’s private [Snapshot health](docs/snapshot-health.md) scan distinguishes a published version from observed recoverability and protection. Its timestamped results are historical, not live guarantees.
6. Replicate encrypted recovery records, snapshot heads and manifest pages to three eligible remote zones when available, with two as the protection threshold. Keep a discoverable signed account directory and snapshot index on participating gateways. Never require the destroyed source's local index.

### Read path

A gateway locates the latest signed account and device heads. The browser decrypts the root list, then requests just the directory pages being viewed. Support fetching all metadata for small accounts. Cache ciphertext by immutable ID and compare signed head versions on refresh. Browsing and search must never prefetch file chunks. Global search can load additional encrypted metadata on explicit request.

Selecting a file requests only its ordered chunk IDs. Stream from available replicas through the gateway, verify each envelope and authenticated plaintext, retry another peer on failure, and assemble in order. Use a small bounded window and backpressure. Validate final size and digest before showing success. Test browser download support and disclose size limits on browsers without a streaming save path. A corrupt chunk must never yield a successful partial restore.

| Proposed route | Caller and responsibility |
|---|---|
| GET /v1/me/devices | Authenticated browser lists its signed device heads |
| GET /v1/metadata/{id} | Read an authorized encrypted manifest or page |
| GET /v1/chunks/{id} | Stream one authorized ciphertext object |
| GET /v1/events | Account-scoped server-sent progress events |
| PUT or HEAD /peer/v1/{kind}/{id} | Enrolled worker stores or verifies a reserved immutable object |
| POST /peer/v1/inventory | Exchange paginated inventory differences and receipt versions |
| POST /peer/v1/transfers | Request a scoped, idempotent worker-to-worker copy |
| POST /peer/v1/releases | Apply a committed release for one exact replica generation |

Object IDs are never bearer credentials. Enforce owner scope, membership, method, limits and expiry. A worker may learn object size, type, ownership, co-occurrence and access patterns. It receives no plaintext file tree or decryption key.

## 6. Placement, quotas and recovery

### Who makes decisions?

Every node can detect loss, propose a copy and serve verified ciphertext. A small replicated placement log serializes membership, zone changes, committed snapshot references and destructive decisions. Use a maintained consensus implementation with three voting peers in separate zones for the first fault-tolerant deployment. Other nodes can contribute without voting. A leader is temporary. No permanent central host is required.

**Split the availability rules.** With no voting majority, allow existing snapshot reads under the recovery policy below and additive repairs under previously signed replication policies. Record provisional receipts locally and reconcile on reconnect. Pause destructive operations, new membership, credential changes and authoritative head updates. In a two-member trial require both for changes and warn that two remote zones are impossible with one server each. Test loss of two voters explicitly. A fresh login must not require a live leader.

Workers write to a temporary file on the destination volume, check expected size and ciphertext digest, flush contents, atomically install without replacement, sync the directory and persist a receipt before acknowledging. A worker must use a filesystem that supports hard links and directory sync. A local install is not an acknowledgment: a crash can leave an unreceipted object or staging file that restart reconciliation must account for. A [versioned Ed25519 receipt](docs/worker-receipt-v1.md) binds cluster, transfer, worker, object kind and digest, zone revision, byte count and a unique allocation generation. The [local transfer journal](docs/worker-transfer-journal.md) records the authorized claim before reading bytes and replays the same durable receipt after restart. Retry by transfer ID. The pilot verifies ciphertext on reads and repair scans. When a published allocation has a corrupt ciphertext file, a repair may reserve quota, stage an exact copy from a verified survivor and preserve the corrupt inode under a worker-local quarantine before atomically replacing the serving path. The receipt remains valid only after the exact bytes are durable again. Startup counts quarantined bytes against storage and keeps evidence out of live-object verification; it never deletes or promotes evidence. Each background tick checks at most 64 published object references and visits at most eight snapshot indexes per source. It resumes the same in-memory sweep on the next tick, then starts again at the latest known tip. Background catch-up also attempts at most eight missing snapshot indexes per source and resumes from the durable verified prefix. These limits do not bound explicit recovery synchronization, startup disk inventory, or elapsed time. Orphan scrubbing and quarantine retention remain separate work. A receipt is evidence of a completed write, not proof of perpetual availability.

### Placement rule

1. Compute usable bytes as the lesser of remaining quota and physical free space above the disk safety floor, less outstanding reservations. Default safety floor is 15% of disk capacity, configurable per volume. Count temporary files and metadata. A grant is an upper bound, never an obligation to fill it.
2. Filter by membership, source and zone exclusions, reachability, disk headroom and selected peer allowlist. Explicitly pinned destinations are additional requirements. Warn if pins cannot satisfy two independent zones. Never send outside the allowlist to hide a deficit.
3. Rank eligible destinations using weighted rendezvous hashing over cluster, object and device IDs with stable capacity weights. Choose a valid pair, preferring owner diversity. Preserve healthy placements unless quota pressure or a sustained imbalance justifies movement. Avoid changing weights on every upload.
4. Reserve space atomically at the receiver with an expiry. On refusal try the next candidate. Limit concurrent transfers, throttle background balancing and apply jittered retries. If no valid target remains, show the blocking constraint and missing bytes.
5. Reconcile actual receipts against desired placements on membership, quota, zone, heartbeat and inventory events and on a periodic full pass. Use deterministic repair ordering and idempotent writes to reduce duplicate work. Extra copies are safer than premature deletion.

### Failure and return

| Trigger | Action |
|---|---|
| Hard disconnect | Mark suspect immediately, probe alternate routes and start additive repair from surviving replicas. No cleanup. |
| Silent peer | Initial heartbeat every 15 seconds. After three missed intervals start repair and corroborate with other peers. |
| One reachable valid copy | Highest transfer priority. Copy ciphertext directly from a survivor even if the owner is offline. |
| No reachable copies | Report unavailable, distinguish offline from confirmed corruption, search inventories and retry. Do not manufacture an empty replacement. |
| Quota decrease or drain | Apply admission limit immediately. Evacuate enough verified bytes before releasing old allocations. A zero cap initiates a full drain. |
| Peer returns | Compare inventory and verify receipts. Adopt good copies. After six stable hours, schedule safe excess cleanup. |
| Quota increase | Advertise availability, repair deficits first, then smooth imbalance under a bandwidth budget. |

Example: split 60 GB into three illustrative 20 GB groups. Alex holds A+C, Jake A+B and Ryan B+C. Losing Jake leaves A and B at one copy each. Alex sends A to Ryan and Ryan sends B to Alex. Each needs 20 GB free. On return there are three copies of A and B. Retain a valid pair per group after reconciliation. If Ryan lacks capacity, B can still be repaired at Alex while A remains degraded.

**Safe release.** Serialize releases per object. Require current verified receipts from at least two distinct eligible remaining zones, a current placement revision and a majority-committed decision. Remove the outgoing receipt from the counted set before authorizing deletion. Bind the release to its exact allocation generation. Never count a pending release as a survivor or reuse its generation. Revalidate before execution and reject stale, replayed or conflicting instructions. If uncertain, retain the bytes. A voluntary drain may skip the stability delay after verified migration, never the safety checks.

**Voter handoff.** A member-signed roster change names the outgoing and incoming slots. Require two committed votes from the continuing machines. The new member must already be active, have never voted and occupy a zone distinct from the continuing pair. The outgoing slot keeps its history and membership. The handoff closes the old configuration to new approvals. Each continuing machine locates the exact signed barrier in its committed SQLite log. At first activation it retains that common prefix, discards any later uncertified tail and stores the new generation and Raft state atomically in the existing database with an additive `raft_epoch_v1` table. Only a pristine incoming voter can start without the barrier. It must learn the prefix from a continuing member. A new majority necessarily contains one of the two continuing voters. Raft traffic names the generation after the first replacement. Historical certificates require a quorum from a single verified configuration. Never mix generations to satisfy a certificate. After permanent loss of two voters, operators can fence the old group and establish a new Raft configuration from the surviving committed prefix. Each remaining active host verifies its certified history and signs the same checkpoint offline. Replacement voters may be fresh devices. The service retains the old database and isolates the new group with a checkpoint-specific transport header. Founder succession remains open. See [majority recovery](docs/majority-recovery.md).

**Implemented release policy.** A zero-quota non-voter can explicitly drain published replicas. With automatic rebalancing enabled, an over-quota non-voter attempts one allocation per pass, separated by at least ten seconds. Its scan visits up to eight signed snapshot pages and checks up to 64 allocation references per pass, resuming from the next unchecked position. New captures prefer eligible hosts with the most reported headroom, debiting successful writes against the estimate. The receiver enforces live quotas. Current voters keep protected copies. Two eligible voters must verify surviving copies in distinct zones. Each attesting voter checks the exact generation, signed receipts and roster revision. The draining worker rechecks both copies after commit, fences the outgoing generation in [journal schema 2](docs/worker-transfer-journal.md) and syncs the directory after removal. Per-host upload and download limits pace remote object and index payloads across connections. A [signed zone change](docs/zone-changes.md) updates current placement and preserves historical zone evidence. Smoothing existing healthy copies remains open.

**Retention is separate.** Keep all snapshots by default. The local owner previews a prefix while keeping at least one version. The browser signs the cluster, account, current credential revision, exact cutoff, preview tip, creation time and grace period. A durable plan can be canceled until the source starts commitment. After grace, serialize with capture, refuse pending publications, remove expired-only IDs from the reuse cache and durably record the exact request before proposing it. New captures wait for that request to finish. Voters check the credential chain, owner signature, deadline and committed snapshot head. Workers require matching evidence from two current voters and the corresponding verified chain before releasing expired-only allocations through the generation journal. Later backups of previously expired content use fresh encryption. Surviving references always win, even across several expired versions. Keep signed index links for historical verification and hide expired versions from browsing. Offline gateways can remain stale. For recurring retention the owner signs the count to keep, initial tip, authorization time, credential revision and grace period. Each eligible batch gets a fresh deadline. Voters check its cutoff against the signed count and the certified preview tip. Ordinary upload credentials cannot authorize history deletion. Do not promise protection against colluding hosts or physical disk destruction.

## 7. Browser-only recovery and trust

Public access is opt-in. Show the actual browser origin and a warning before rendering the credential field on unfamiliar or shared endpoints. A fresh browser cannot prove which device is yours, so warn by default.

> You are signing in through another server. Its operator or someone who compromised it could change this page and capture your passphrase or files. Continue only if you trust the operator, the domain and this computer.

Design the login so an honest gateway never receives the passphrase. Recommended prototype: generate a random account key and signing identity in the browser. Protect the private recovery bundle with a passphrase-derived key using a versioned, salted Argon2id configuration and authenticated encryption. Replicate that sealed bundle and the public verification key. After username lookup the browser retrieves the sealed bundle, unlocks it locally and proves possession by signing a fresh, short-lived, single-use challenge bound to the gateway, account, session and protocol. Use a reviewed authentication protocol or library before release. This sketch is not an approved cryptographic specification.

- The public recovery lookup creates offline guessing risk. Require a strong memorable passphrase, benchmark memory cost on modest browsers, rate-limit attempts and minimize account enumeration. A leaked bundle remains guessable despite online limits. Evaluate OPAQUE separately if it preserves recovery after loss of the authentication host.
- Give source agents only device-scoped secrets and the account public wrapping key. Wrap each snapshot's data keys for the account. A locked browser must not stop scheduled backups. Keep signing, encryption and peer transport keys separate.
- Cache signed recovery records on multiple gateways. On login compare reachable signed versions and use the newest consistent view. If a majority is unavailable, allow read-only recovery with a stale-state warning. Conflicting signed heads require explicit resolution. An isolated gateway cannot guarantee immediate revocation or prove freshness to a brand-new browser. Never allow a known revoked key.
- Changing a passphrase on a multi-host source [rotates the login key](docs/recovery-login-v1.md#running-application) and rewraps the retained snapshot key. Old offline copies cannot be recalled. [Compromise rotation](docs/operations.md#change-a-passphrase) uses fresh encryption keys for future captures and preserves historical recovery. Forgotten credentials with no optional recovery code mean permanent loss. Friends cannot reset encryption.
- Use HTTPS, self-hosted assets, restrictive content security policy, short idle expiry, scoped sessions and no persistent plaintext keys. Cap body size, concurrent body reads and body-read time on the separate recovery listener; use connection and per-client request limits at the HTTPS proxy. Clear application state on logout. Warn that downloads remain on a borrowed computer. No native app is required.

**Release gate.** Review identity bootstrap, challenge binding, recovery bundle format, nonce handling, key rotation and stale-record risks independently before using real vaults. Use synthetic fixtures until then. Password-only recovery is conditional on a trusted browser and gateway, surviving recovery records, and reachable copies of all requested objects.

## 8. Dashboard and integrations

Display logical protected bytes separately from physical bytes hosted. A 10 GB snapshot with two remote replicas represents 10 GB of personal data. Never add the two replicas to show 20 GB protected.

| View | What the member sees |
|---|---|
| Overview | Latest complete snapshot, fully replicated bytes, single-copy bytes, unavailable bytes, last scrub and repair progress |
| My files | Device, snapshot date, folder tree, selective download and available replica locations |
| Devices | Owner, zone, last contact, backup status, add, revoke and preserve history |
| Contribution | Used, reserved, quota, physical headroom, proposed change, bytes to evacuate and blocked reason |
| Network | Peer status, zone diversity and a simulation of losing each zone, separating immediate readability from capacity to rebuild |
| Plugins | Export freshness, last successful snapshot, compatibility and recovery action |

Count logical file ranges using the minimum verified coverage of their chunks and required metadata. Report missing manifests as unknown coverage when sizes cannot be established. Show current reachability and last verification independently. Broadcast account-scoped changes over server-sent events with polling fallback. Never expose another user's filenames.

The private source dashboard implements an on-demand [snapshot health check](docs/snapshot-health.md) and one-zone loss estimates using verified object placements and browser-decrypted manifests.

**Plugin v1 is a directory contract.** An optional container writes a consistent export to a staging path, flushes it and atomically renames a completed version into a mounted source. The core reads only completed exports. A plugin may publish a versioned manifest with format ID, export time and relative entry point. Reject traversal and executable content. No Docker socket, account master key or access to unrelated mounts.

**First integration.** The [reference vault export](docs/vault-export-v1.md) supports a limited synthetic Bitwarden CSV pilot. Run a password manager separately. Its exporter produces a portable vault snapshot using its supported export mechanism. A reviewed browser viewer requests only that snapshot and renders a read-only search view. Test retrieval of one synthetic password. An independently encrypted vault may require a second secret. To meet the one-passphrase goal, select a compatible export or explicitly opt into wrapping its recovery key under the account key. Do not silently store vault credentials. A generic file download alone does not pass the password recovery test. Arbitrary third-party JavaScript in the login origin is out of scope.

## 9. Implementation plan and tests

| Milestone | Deliverable | Exit test |
|---|---|---|
| 0 — Contracts | Rust workspace, framework benchmark, versioned test vectors, placement simulator | Repeatable placement across runs, documented framework choice and reviewed threat model |
| 1 — Distributed write | Container, enrollment, quotas, two-zone object placement, signed snapshots | Three remote workers store a split dataset. No single worker holds all content. Restart and verify receipts. |
| 2 — Browser recovery | Shared identity, encrypted index, streaming selective restore, warning | Empty browser and destroyed source recover a chosen file through a gateway holding none of its chunks. |
| 3 — Autonomous repair | Peer transfer, replicated decisions, reconciliation, quota drain and scrub | Hard cut, partition, corruption, quota decrease and reconnect tests below pass without owner participation. |
| 4 — Operational UI | Dashboard, device lifecycle, events, retention preview, disk safeguards | UI byte counts match fixture inventory. A missing mount cannot erase history. |
| 5 — Plugin and release | Export contract, reference vault viewer, resource report, deployment guide | Retrieve a synthetic password with only cluster credentials. Complete independent review and full disaster drill. |

### Automated scenarios

- **Zones.** Two devices of one default owner count once. An off-site override counts separately. Shared explicit zones across different users count once. Renaming a user changes nothing. Remove an override and observe repair.
- **Capacity.** Shrink 342 GB used to a 200 GB cap. Block new admission and evacuate at least 142 GB. Repeat without enough space and verify existing data remains. Concurrent reservations cannot oversubscribe quota.
- **Partitions.** Split voters, propose conflicting releases, replay an old release after re-upload, and crash during transfer. No two decisions may remove the final required pair. A minority can create provisional copies only.
- **Selective access.** Record object requests. Listing folders issues zero chunk reads. Downloading one file fetches only its referenced chunks and retries. Reject cross-account requests even with known IDs.
- **History.** Modify, rename and delete a file. Restore each retained version. Expire one snapshot and verify shared objects survive. Reject forged manifests and tampered ciphertext.
- **Disaster drill.** Use four separate zones, one source and three storage peers with enough headroom. Destroy the source including state, then disconnect one peer. Recover via a remaining gateway in a clean browser. Compare hashes, verify the vault entry and observe two-zone repair. Repeat with two voters unavailable. Reads and additive repair must work while releases wait. Reconnect, advance the test clock and verify cleanup.
- **Resource limits.** Transfer a file larger than available process memory, interrupt the connection, resume or retry and check bounded memory. Simulate a full disk and stale progress events.

### Decisions to record before the first real deployment

1. Choose the framework and maintained consensus library from measured prototypes. Exercise offline majority recovery on independently operated physical hosts.
2. Freeze the binary envelope and signing format only after cross-browser test vectors and security review. Document rollback limits during offline recovery.
3. Pick the first supported vault export and prove it can be opened independently of the original service. Publish any additional secret requirements.
4. Set retention, bandwidth and heartbeat defaults from a multi-household pilot. Keep a separate known-good backup through the pilot.

## Reference material

- [RFC 9106 — Argon2](https://www.rfc-editor.org/rfc/rfc9106.html) for password-based key derivation and test vectors.
- [RFC 9807 — OPAQUE](https://www.rfc-editor.org/rfc/rfc9807.html) for evaluating password-authenticated login.
- [OWASP — Third-party JavaScript management](https://cheatsheetseries.owasp.org/cheatsheets/Third_Party_Javascript_Management_Cheat_Sheet.html) for browser script trust boundaries.
- [Laravel Rust](https://laravel.com/rust) for the framework evaluation.

The placement policy, operating defaults, API routes and milestones are project proposals. No implementation or production safety claim is implied.
