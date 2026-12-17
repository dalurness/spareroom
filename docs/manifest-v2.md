# Paged snapshot manifests

[Capture](../web/src/snapshot.rs) keeps the inline v1 JSON format for up to
1,024 directory entries or file chunks, including empty lists. Larger lists
use a v2 index with up to 4,096 pages of 1–1,024 records each. The writer
fills all but the last page. Each index and page is a separately sealed
metadata object with the existing 4 MiB plaintext limit. All are dependencies
of the [signed head](snapshot-head-v1.md). Upgrade recovery gateways before
writing large manifests. A v1-only reader cannot open v2 indexes.

Each index has integer `v` equal to 2, `type` equal to `directory` or `file`
and an ordered `pages` array. Each element contains `count` and a distinct
metadata `ref` with lowercase hex `id` and `key` (32 bytes each). File indexes
also carry byte `size`, Unix seconds `modified` and the whole-file `sha256`
in lowercase hex. The counts must sum to the file size divided by 4 MiB,
rounded up.

Each page has `v` equal to 2 and an `offset` equal to the sum of all preceding
counts in records. A `directory-page` has `entries` with the same name, type
and reference fields as v1. A `file-page` has ordered `chunks` containing
v1 chunk references. The page type, offset and record count must match the
index. Directory names must be safe and unique across pages.

[Browser recovery](../web/assets/recover.mjs) exposes an asynchronous
`browsePages` iterator and a `browse` convenience method that collects the
listing. Neither fetches file content. Restore reads one reference page at
a time, verifies every chunk and checks the final digest before closing the
destination. Coverage includes each page on the path to a range. A missing
page leaves its subtree unknown while sibling pages remain scannable.

These limits bound individual objects. Capture still holds the source
inventory and signed dependency list in memory. Browsing retains names to
detect duplicates. Coverage stops after 100,000 manifest and page visits
or at depth above 256. Publication and transport limits can be reached
before the format limits.
