# Local worker transfer journal

The Linux worker keeps a SQLite journal under its existing, worker-only state directory, separate from the object volume. The v1 database is bound to a single cluster, worker, and signing public key. Changing the key requires an explicit migration; silently opening another worker's journal is rejected.

1. After external authorization and local quota admission, record the transfer ID, allocation generation and exact unsigned receipt claim as pending. Commit that row before reading the upload.
2. Stream the ciphertext to the object store. Verify its length and digest, then durably publish it without overwriting an existing object.
3. Sign the claim and commit the receipt bytes to the journal before returning them. A retry under an identical transfer ID replays the committed bytes after verifying the object. A different claim or reused generation is rejected.

After restart, an authorized retry can resume a known pending transfer without re-uploading if its installed object verifies. That path re-syncs the object and directory chain before issuing a receipt. If the object is missing or corrupt, the journal keeps the transfer pending. It never infers trust from an orphaned file, never deletes an object and cannot return a successful acknowledgment for corrupt bytes. The journal uses rollback-journal DELETE mode with SQLite EXTRA synchronization; both mounted filesystems must honor sync operations.

The public upload method requires a shared in-process admission gate and a fresh usage sample. Reserve ciphertext and allocation overhead before inserting a pending claim. The gate counts staged bytes, installed objects, metadata, other reservations and a configurable free-space floor (15% by default). Staged bytes may temporarily count twice. A lower quota stops new admissions above the limit while existing streams retain their grants. Dropping a permit releases the reservation. A completed retry verifies the installed object without reserving space again.

This component is not exposed to the network. The caller must authenticate the sender, validate allocation and zone revision, supply accurate volume usage and share one gate across every writer on that volume. A production volume sampler, startup reconciliation, stream deadlines, safe garbage collection and key rotation remain open. The local tests model lost acknowledgments and installed objects without receipts. They do not simulate power loss on a production filesystem.
