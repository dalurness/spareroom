# Prototype browser recovery bundle v1

The standalone `recovery-bundle.mjs` prototype uses the pinned hash-wasm Argon2id implementation and WebCrypto
AES-256-GCM. Parameters are the memory-constrained profile in
[RFC 9106 §4](https://www.rfc-editor.org/rfc/rfc9106.html#section-4):
Argon2id v1.3, 64 MiB, three passes, four lanes, a 16-byte salt and a
32-byte output. The frame cannot supply arbitrary KDF costs. The passphrase
is UTF-8 without normalization; use only synthetic phrases until review.
Do not treat this prototype as reviewed account authentication.

The [deployed browser account](local-cluster.md#browser) predates this prototype. It uses P-256 for wrapping, a different bundle header and one Argon2id lane. Existing deployments continue using that format, including during [passphrase changes](recovery-login-v1.md#running-application). This X25519 fixture is tested separately. The two formats are incompatible and there is no automatic conversion.

## Byte layout

All integers are big-endian. The first 73 bytes form the complete
authenticated header and are not encrypted:

| Length | Field |
| ---: | --- |
| 4 | ASCII `SRBK` |
| 1 | Format version `01` |
| 16 | Nonzero cluster ID |
| 16 | Nonzero account ID |
| 8 | Nonzero record revision |
| 16 | Random salt |
| 12 | Random AES-GCM nonce |

The remaining bytes are AES-GCM ciphertext followed by a 16-byte tag.
The plaintext starts with two u16 lengths followed by exact PKCS#8 byte
strings: the Ed25519 signing private key and the X25519 wrapping private key.
Each string is limited to 256 bytes and must import as the expected key type.
Wrong scope, version or excessive size is rejected before running Argon2id.
The authenticated record in the cluster commits to a digest of this bundle.
An honest gateway receives the encrypted bundle and public keys, never the
passphrase or private keys.

Browser recovery derives an AES key locally, verifies and decrypts the bundle,
then imports the two private keys as non-extractable CryptoKeys with disjoint
usages. The signing key is passed locally to the proof client; the wrapping key
is retained for future local snapshot-key unwrapping. Provisioning uses fresh
keys, salt and nonce. It is not a passphrase-change API. Only application-owned
temporary buffers can be wiped; JS strings, WASM memory and browser runtime
copies cannot be promised to be zeroized.

## Reproduce

`npm --prefix web ci --ignore-scripts --no-audit --no-fund`, then
`npm --prefix web test` with Node 24. An independent Node Argon2id and
AES-GCM implementation checks the output. Tests generate all keys and bundles
ephemerally. No Node dependency is linked into the Rust engine.

The browser assets are not yet served by the prototype. Before they are
mounted, package the pinned dependency as a same-origin asset and move the
KDF into a dedicated worker. Benchmark on modest browsers and verify policy
permits only the required local WebAssembly, with no third-party scripts.
Independently review the framing and key lifecycle, and implement passphrase
rotation and enrollment before using real data. The signed catalog and client
do not yet establish quorum freshness or a full source-loss restore path.
