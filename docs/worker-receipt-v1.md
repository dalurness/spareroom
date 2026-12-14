# Worker receipt v1

Receipt encoding stays unchanged in the [version 2 worker journal](worker-transfer-journal.md#generation-fences-in-schema-2). The multi-host release decision binds the complete outgoing claim and both surviving signed receipts.

A receipt attests that a specific enrolled worker published a verified ciphertext envelope. Sign with the worker device's Ed25519 signing key. The receiver of a receipt obtains the expected cluster ID, worker ID, and public key from trusted enrollment state. Never trust a key carried by an upload response.

## Canonical encoding

The receipt has exactly 186 bytes. The first 122 are signed verbatim with pure Ed25519 (not Ed25519ph), followed by the 64-byte signature. Offsets are zero-based and all integer fields are unsigned big-endian.

| Offset | Bytes | Field |
| ---: | ---: | --- |
| 0 | 16 | ASCII domain `SpareRoomReceipt` |
| 16 | 1 | Version: 1 |
| 17 | 16 | Cluster ID |
| 33 | 16 | Worker device ID |
| 49 | 16 | Transfer ID |
| 65 | 1 | Object kind: 1 chunk, 2 metadata |
| 66 | 32 | SHA-256 of the full ciphertext envelope |
| 98 | 8 | Stored byte count |
| 106 | 8 | Effective zone revision |
| 114 | 8 | Allocation generation |
| 122 | 64 | Ed25519 signature |

Reject other lengths, domains, versions and kinds. Verification uses the enrolled worker key with strict signature checking. Implementations use the returned claim only after checking it against the request, active membership, allocation and zone revision. Replaying a valid old receipt must not create another allocation or authorize a release.

A storage worker may sign only after the object is verified and durably installed, and may acknowledge only after durably recording the signed bytes with the transfer ID. A retry with identical parameters should return the same recorded receipt. Those rules belong to the receiver and its journal; the format crate does not enforce them. Neither a durable object without a receipt nor a signed receipt without a currently valid allocation can count toward protected coverage. A receipt is not proof that the data is still available.

The [receipt fixture](../protocol/tests/fixtures/worker-receipt-v1.bin) was signed independently using OpenSSL with an ephemeral test key. The repository contains only the signed fixture and its [raw test public key](../protocol/tests/fixtures/worker-receipt-v1.pub). Run `cargo test --locked -p spareroom-protocol` to verify the fixture and test modified messages, wrong keys and wrong cluster/worker scopes.
