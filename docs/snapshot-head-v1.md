# Signed snapshot head v1

The [multi-host runtime](multi-host.md#protocol-and-compatibility) preserves these bytes when hosts are added, moved or retired. Login changes and replica releases are separate decisions. Neither operation modifies signed history.

A device signs the first 169 bytes with Ed25519. The complete 233-byte record, including the signature, is identified by its SHA-256 digest. All ranges are half open. Integers are unsigned big endian.

| Bytes | Value |
| --- | --- |
| 0..16 | ASCII `SpareRoomSnpHead` |
| 16..17 | Version 1 |
| 17..33 | Cluster ID |
| 33..49 | Account ID |
| 49..65 | Source device ID |
| 65..73 | Sequence, starting at 1 |
| 73..105 | Previous signed head ID, all zero for the first entry only |
| 105..137 | Encrypted root manifest object ID |
| 137..169 | SHA-256 of canonical object inventory |
| 169..233 | Ed25519 signature |

Include every ciphertext chunk and encrypted manifest, including the root. Sort by ascending raw object ID. Concatenate the 32-byte ID, one byte for kind (1 chunk, 2 metadata) and eight bytes for ciphertext length per object. Collapse identical duplicates. Reject zero-length envelopes, conflicting claims for the same ID and a missing or non-metadata root. This inventory excludes the head itself and independent account recovery records. The publication check must also confirm remote coverage for those dependencies. Keep decryption keys, names and file boundaries out of the head and inventory.

Resolve scope and signing key from trusted enrollment. Verify the strict signature, inventory digest and exact format. When publishing, check current authorization and remote coverage and compare the candidate against the current committed tip within one serialized quorum decision. An identical tip is a no-op. Otherwise require an exact increment and predecessor match. Never choose by highest sequence alone. Preserve the prior head and all retained versions during an interrupted upload. A signature cannot establish that the inventory is complete, the objects are present, or the candidate is the newest version.

The independent_node_ed25519_vector test includes a Node-generated public key, signed record and expected ID. The fixture uses repeated bytes 1, 2 and 3 for cluster, account and source, metadata ID 4 repeated 32 times (256 bytes), and chunk ID 5 repeated 32 times (1000 bytes).
