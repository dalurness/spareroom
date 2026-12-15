# Local worker transfer journal

The Linux worker keeps a SQLite journal under its existing, worker-only state directory, separate from the object volume. The database is bound to a single cluster, worker, and signing public key. Changing the key requires an explicit migration; silently opening another worker's journal is rejected.

1. After external authorization and local quota admission, record the transfer ID, allocation generation and exact unsigned receipt claim as pending. Commit that row before reading the upload.
2. Stream the ciphertext to the object store. Verify its length and digest, then durably publish it without overwriting an existing object.
3. Sign the claim and commit the receipt bytes to the journal before returning them. A retry under an identical transfer ID replays the committed bytes after verifying the object. A different claim or reused generation is rejected.

After restart, an authorized retry can resume a known pending transfer without re-uploading if its installed object verifies. That path re-syncs the object and directory chain before issuing a receipt. If the object is missing or corrupt, the journal keeps the transfer pending. It never infers trust from an orphaned file, never deletes during receipt replay and cannot return a successful acknowledgment for corrupt bytes. The journal uses rollback-journal DELETE mode with SQLite EXTRA synchronization; both mounted filesystems must honor sync operations.

The public upload method requires a shared in-process admission gate and a fresh usage sample. Reserve ciphertext and allocation overhead before inserting a pending claim. The gate counts staged bytes, installed objects, metadata, other reservations and a configurable free-space floor (15% by default). Staged bytes may temporarily count twice. A lower quota stops new admissions above the limit while existing streams retain their grants. Dropping a permit releases the reservation. A completed retry verifies the installed object without reserving space again.

## Generation fences in schema 2

Opening a schema 1 journal adds a `released` table and advances the version in one SQLite transaction. The original identity, pending claims and signed receipts remain intact. New workers initialize the same schema. Older binaries cannot safely reopen an upgraded journal.

A manual [drain](operations.md#drain-contributed-storage) at quota zero or opt-in [automatic rebalancing](operations.md#rebalance-contributed-storage) over quota requires a non-voter, a majority decision for that exact claim and roster revision, and two reverified surviving voter receipts. [Expiration](operations.md#expire-older-snapshots) separately releases obsolete allocations under an owner-signed and committed tombstone. That path requires a fresh voting majority and a verified index prefix with no retained references. The receiver checks the complete generation, stored receipt and bytes. Another journal claim referencing the same digest prevents deletion. The worker durably records the transfer ID as released before unlinking the exact object and syncing its shard directory. Its original generation and transfer ID remain reserved. Receipt replay, a second release and re-upload under that allocation fail. A crash between the fence and unlink may leave an orphan. The worker never infers permission to erase it.

The peer adapter authenticates the sender, applies socket deadlines, samples the Linux volume and shares the admission gate across writers. A startup inventory audits retained rows. Automatic orphan removal and general reclamation of unreferenced history remain open. Test coverage includes lost acknowledgments, journal upgrade and restart with a released generation. Physical power-loss behavior still needs validation.
