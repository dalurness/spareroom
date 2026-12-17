# Consensus storage and voter upgrades

The [SQLite adapter](../web/src/node/quorum/blocks.rs) serves ordinary Raft entry ranges from disk. A voter can catch up from index one over the existing protocol. Startup validates the prefix and replays committed entries in batches. The adapter removes the second full in-memory copy of the serialized Raft log. The decision map still grows with history, and offline recovery still materializes a complete list of signed proposals.

## Durability and compatibility

A version 1 database initially has one protobuf entry per row of `raft_log`. Opening a voter adds `raft_blocks_v1`. Once a group of 64 consecutive entries is committed, the voter stores them in order in the entries field of a Raft protobuf Message, compressed with zlib, keyed by the last index and protected by SHA-256 of the compressed bytes. Readers cap decompression at 8 MiB per block. The digest detects corruption. It does not authenticate local storage.

Each block insert and deletion of its 64 original rows share one SQLite transaction. A crash before that transaction leaves the original durable entries available. Startup resumes from the last complete block. A completed pass leaves at most 63 committed rows in the ordinary log plus any uncommitted tail. The SQLite file can retain space for reuse. Allow space for the journal and new block during migration.

Before upgrading, preserve a consistent stopped copy of the state volume. Older images detect missing rows after the first block and cannot reopen the voter. Never bring back an outdated copy of a voting database after further votes or writes. Use [majority recovery](majority-recovery.md) if the voting group is lost.

Handoff can cut through a block. The epoch transaction unpacks the retained part of that block into ordinary rows, deletes the later suffix and updates generation and hard state together. Offline export includes committed nonempty proposals in index order across both tables. It excludes every uncommitted entry.

## Limits and checks

Compressed blocks retain every original index and term. This bounds the committed tail and saves space on repetitive payloads. Total disk usage, startup time and the number of blocks grow with activity. Monitor the state volume separately from worker quotas. Removing historical entries would require a compatible snapshot transfer and a way to validate historical decisions during offline recovery.

Run `cargo test --locked -p spareroom-web --bin spareroom-web quorum -- --nocapture` on Linux. The rollback test migrates synthetic legacy rows, aborts the second transaction during deletion, reopens the database, retries, checks export, truncates at index 75 and verifies that corruption prevents export.

In this fixture 128 legacy entry blobs occupied 21,629 bytes. Their two compressed payloads and digests occupied 8,145 bytes. These figures exclude table and page overhead and use synthetic strings with per-entry SHA-256 values. Production savings depend on payloads.
