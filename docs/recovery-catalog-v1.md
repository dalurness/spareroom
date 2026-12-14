# Signed recovery catalog prototype

The running group retains the signed founding record in each snapshot. [Login revisions](recovery-login-v1.md#running-application) form a separate quorum-certified chain above it. The local catalog preserves the original authority signature.

The gateway projects trusted account state by stable account ID and canonical
login. A login is 1–32 ASCII characters, starts with a lowercase letter, and
contains only lowercase letters, digits and hyphens. Active records carry a
non-weak Ed25519 verification key and an opaque sealed bundle (1–16,384 bytes).
A tombstone keeps the account ID and login reserved but serves neither a bundle
nor a key. A higher revision can rename or rotate an active record. Revoking an
account is terminal in this format; changing an active account's recovery key
uses an ordinary higher active revision instead.

The Ed25519 signature covers these concatenated bytes, in order:

1. ASCII `SpareRoomRecoveryRecord` followed by version byte `01`.
2. Nonzero cluster and account IDs (16 bytes each) and nonzero revision (u64 BE).
3. Login byte length (u8), then the exact ASCII bytes.
4. Status byte: `00` for a tombstone; `01` for an active credential.
5. Active only: raw Ed25519 public key (32 bytes), bundle byte length (u32 BE),
   and SHA-256 of the complete sealed bundle (32 bytes).

The wire frame appends the sealed bundle bytes (active only) and the 64-byte
signature to the signed message above. The decoder rejects unknown versions,
truncation, trailing bytes and bundles with a mismatched digest. Only catalog
ingestion against the pinned authority authenticates the decoded record.

The test suite verifies an independent OpenSSL signature over the synthetic
version-one fixture.

The replica cannot choose its own trust root. The gateway pins the authority
at bootstrap and verifies every input, including cluster scope and bundle
integrity. The prototype signing method assumes the caller has already
performed an authorized membership commit; no service should sign
request-provided records directly. A deployment must define how quorum
commits authorize certificates without a permanently required signing host.

A batch applies only if every input verifies. An older record cannot replace
a newer one. Two different signed records for a current revision, conflicting
records in a batch, duplicate current logins, or an attempted resurrection
quarantine the catalog. Recovery must then stop until an explicitly reconciled
trusted checkpoint is installed. The projection does not retain historical
versions. The in-memory projection alone has no persistent
high-water marks, durable quarantine, peer synchronization or quorum status.
Do not create a public route based on this projection alone. The gateway must
bound network batches before deserialization and hold one consistent catalog
while serving a request. It must resolve the current key again before accepting
a proof and on each authorized read, not reuse the key from initial lookup.

Next: replicate authenticated committed records, wire freshness
and conflict state into the gateway, add the browser bundle codec and private
recovery flow, then verify a source-loss restore on multiple real processes
with only synthetic data.

## Local SQLite cache

The private SQLite cache adds durable local high-water revisions, terminal
revocations and quarantine to the in-memory projection. Initialization is
explicit. Normal startup opens an existing file, checks its schema and pinned
identity and revalidates the signed records before exposing them. An exclusive
lock prevents two instances from serving different cached views from one state
database. The cache accepts up to 128 records per update and 4,096 total records
in this prototype. It operates only inside a service-owned state directory.

Batches become visible only after an atomic commit. A write error stops reads
from that instance. If persisting quarantine fails, operators must stop serving
the affected gateway until the underlying error and trusted state are resolved.
An older copy of the whole database, lost state or local deletion is not
detectable independently of trusted replication. This cache does not implement
replication or allow the gateway to claim that its records are fresh.

## Scoped replica pull

An already enrolled gateway can pull one signed account record from an
authorized replica over TLS 1.3 (`spareroom-peer/1`). The caller supplies an
unexpired local export scope for the exact account and both device identities,
sets network deadlines, and closes the connection after one exchange. Serving
requires the active enrolled client certificate and a matching account scope;
fetching requires the active enrolled server certificate. Neither trust in the
CA alone nor possession of a known account ID authorizes disclosure.

The 36-byte request is ASCII `SRR1`, cluster ID, then account ID. The response
is a u32 big-endian frame length followed by one signed record frame. Zero
means the replica has no record, not that the account is unused, revoked, or
current. Receivers reject oversized allocations and wrong cluster/account
substitutions. The pinned authority, not the TLS peer, authenticates the
returned record. Reconciliation checks signatures independently before applying
valid records from up to three replicas in one ingestion. A forged candidate
cannot suppress a valid revocation, and genuine forks stop the gateway. A known revocation
wins over an old record, even when the source is unavailable.

This does not install a listener, choose eligible replicas, prove freshness or
authorize a membership change. Next: drive pull from the committed topology
and publish a stale-state warning until freshness can be established.
