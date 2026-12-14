# Local cluster v1

For separate machines use the [multi-host deployment](multi-host.md). This single-machine deployment implements one statically provisioned account and one source. It has no signup endpoint, online issuer, voting protocol, membership updates or deletion authority. The dedicated gateway has no source or storage mount. Only the source accepts the local setup code and backup requests. Both browser origins must be trusted. Cookies are host-scoped, so other services on localhost can receive cookies despite the different ports. Use a dedicated trusted computer. Never proxy these listeners to the public internet.

## Provisioning

The one-time initialization job has exclusive access to five empty state volumes. OpenSSL creates a temporary CA, distinct TLS key pairs, random cluster, account and device IDs, signing keys, an enrollment authority and a random 32-byte setup code. CA private material stays in a temporary filesystem. Each node retains only its own private identity and the public roster. Certificates expire after 825 days. Renewal and live revocation are outstanding. The source signs the founding recovery record after the operator enters the setup code, then removes the code and the authority key. The account key bundle stays encrypted. The source holds local chunk keys in its private reuse index. Protect that state like the source.

## Browser

An explicit same-origin consent POST creates the two-minute ticket for [recovery login](recovery-login-v1.md). The browser uses Ed25519 for login and P-256 ECDH for wrapping, with separate keys. The sealed bundle contains a byte of value 1, 16 random salt bytes, 12 random IV bytes and AES-256-GCM ciphertext with a 16-byte tag. Argon2id derives 32 bytes using 65,536 KiB, three iterations and one lane. Plaintext is a UTF-8 JSON array of two lowercase hex PKCS#8 keys, signing first. Associated data is the UTF-8 string `SpareRoomAccount1:` followed by the lowercase cluster and account IDs in hex.

For each signed head, the writer generates a fresh ephemeral P-256 key. HKDF-SHA256 over the shared secret uses the 32-byte head ID as salt and ASCII `SpareRoomRoot1` as info. The resulting 32-byte key encrypts the root key with AES-GCM and the head ID as associated data. The wrapper contains byte 1, the 65-byte uncompressed ephemeral point, a random 12-byte IV, 32 ciphertext bytes and a 16-byte tag. The browser checks the signed predecessor chain and selected inventory before unwrapping. The local origin supplies its own trust anchors. A compromised gateway can replace the client, and offline bundle guessing remains possible.

## Worker operations

TLS 1.3 uses the private CA and exact leaf pins. Each request starts with ASCII `SRP1`, followed by a JSON command and binary payload. Each field and the single binary reply is prefixed with its four-byte unsigned big-endian length. Commands are capped at 256 bytes. Only the source can send Put, Resume and Publish. Pinned workers and the gateway can request Status, Page, Check and Get. Reads require a signed index entry at the requested sequence. All devices belong to one account in this deployment.

Chunks rotate over pairs of workers, with the third available on failure. Metadata targets all three. The immutable transfer ID and generation come from the first 16 and next eight bytes of the ciphertext digest. A collision fails journal admission. No reallocation or release is allowed. Source-only SQLite cache entries bind plaintext digest, object ID and key with HMAC-SHA256. Cache hits require two current receipt replays. Missing replicas can be repaired from verified surviving ciphertext without the source. The [Docker drill](../tests/container.sh) flips a bit in a selected ciphertext chunk without changing its length, requires the browser to retry the same object, and verifies the finished download. Additive repair stages the verified replacement and preserves the damaged inode in quarantine; if no eligible verified donor or spare capacity is available, repair remains blocked.

The version 1 index includes time, logical size, skipped count, signed recovery record, public wrapping key, signed head, wrapped root and unique object descriptors with signed receipts. The source signs ASCII `SpareRoomIndex`, byte 1 and compact serde_json serialization of the Index struct in declaration order. A history page is installed without replacement after verification. Workers reject forks. Source publication waits for two confirmations and a durable ready marker. On restart it retries any pending tip before capturing another. The gateway can read a signed page from a single survivor. This is single-writer replication with stale-read risk, without distributed consensus.

Worker journals upgrade to [schema 2](worker-transfer-journal.md#generation-fences-in-schema-2) in both deployments. The single-machine service has no drain command. The implementation holds history indexes in memory. One index is capped at 32 MiB and one encrypted metadata page at 4 MiB of plaintext. File and directory pagination, account rotation, per-client public ingress controls, full independent security review, and safe garbage collection are still open. Do not rely on this pilot as your only backup.


### Source mount safety

Each backup checks the required mounts and a nonempty source before capture.
It rechecks after capture and compares an identity token derived from the
Linux mount table, including mount IDs. A changed source, storage or state
mount stops that attempt before authorizing its new snapshot. Resuming a
pending snapshot also requires valid mounts. Earlier complete snapshots are
retained. This does not detect an unmount and remount that happens entirely
between the two checks, and does not replace an immutable source snapshot.

Ordinary nested directories are supported. A separate mount inside
`/backup` is rejected, even if read-only, until every nested source has its
own pinned identity. The Linux container drill checks refusal.

On Linux, the source scanner uses [openat2](https://kernel.googlesource.com/pub/scm/docs/man-pages/man-pages/%2B/refs/tags/man-pages-6.12/man/man2/openat2.2) (Linux 5.6 or newer) to anchor reads to the preflighted source. Use a container profile that permits this syscall and keep the normal procfs mount; the source fails closed when the capability is unavailable. Ordinary nested folders work. Separate nested mounts and symbolic links are not followed. This prevents following a changed path outside the source; it does not make a live tree transactionally consistent.
