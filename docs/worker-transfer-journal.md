# Local worker transfer journal

The Linux worker keeps a SQLite journal under its existing, worker-only state directory, separate from the object volume. The v1 database is bound to a single cluster, worker, and signing public key. Changing the key requires an explicit migration; silently opening another worker's journal is rejected.

1. After admission by the caller, record the transfer ID, allocation generation and exact unsigned receipt claim as pending. Commit that row before reading the upload.
2. Stream the ciphertext to the object store. Verify its length and digest, then durably publish it without overwriting an existing object.
3. Sign the claim and commit the receipt bytes to the journal before returning them. A retry under an identical transfer ID replays the committed bytes after verifying the object. A different claim or reused generation is rejected.

After restart, an authorized retry can resume a known pending transfer without re-uploading if its installed object verifies. That path re-syncs the object and directory chain before issuing a receipt. If the object is missing or corrupt, the journal keeps the transfer pending. It never infers trust from an orphaned file, never deletes an object and cannot return a successful acknowledgment for corrupt bytes. The journal uses rollback-journal DELETE mode with SQLite EXTRA synchronization; both mounted filesystems must honor sync operations.

This component is not exposed to the network. The future authenticated receiver must validate the sender, quota, active allocation and zone revision before entering this path. It must also serialize in-flight uploads for a transfer so concurrent retries cannot double-spend a staging reservation. Whole-volume startup reconciliation, expiration, safe garbage collection and key rotation remain separate work. The local test suite models the lost-ack and object-installed-before-receipt boundaries; it does not simulate power loss on a production filesystem.
