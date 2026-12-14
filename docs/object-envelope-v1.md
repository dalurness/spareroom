# Encrypted snapshot objects v1

For a stable synthetic tree the writer emits chunks, file manifests and directory pages. Only the signed head and opaque object inventory may be shared with placement workers. The root key must enter an encrypted account recovery record before publication. Losing that key makes recovery impossible.

Every object uses a fresh random AES-256-GCM key and 12-byte nonce. The 16-byte header contains ASCII SR, version byte 1, kind byte (1 chunk or 2 metadata) and nonce. It precedes ciphertext and the 16-byte authentication tag. Associated data concatenates ASCII SpareRoomEnvelope, the header and three 16-byte identifiers in cluster, account, source order. The SHA-256 digest of the entire envelope is its ID. Retry with the original bytes.

Metadata uses UTF-8 JSON with v equal to 1. A directory contains type directory and an entries array. Each entry has a name, type (file or directory) and ref. A file contains type file, size in bytes, modified in Unix seconds and an ordered chunks array of references. New file manifests also carry a lowercase hex sha256 digest of the complete plaintext. The browser hashes ordered plaintext as it streams, checks the digest before closing the destination, and accepts earlier authenticated v1 manifests that omitted this field. A reference has id and key as lowercase 64-character hex strings. Plaintext objects are limited to 4 MiB. Large directories and files that require larger manifests currently fail capture. No partial tree is published.

Run the synthetic compatibility check from the repository root with Node 24 and the pinned Rust toolchain. Use a fresh path in a private scratch directory. This example intentionally writes the synthetic root key to an index in that directory.

```sh
cargo run --locked -p spareroom-web --example interop -- target/synthetic
node web/assets/interop.mjs target/synthetic/output
```

The example tests format compatibility only. It bypasses recovery authentication, network transport and quorum publication. The caller must validate membership and the [signed head](snapshot-head-v1.md) before using a real root reference.
