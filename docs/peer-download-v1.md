# Peer download v1

One connection carries one request under the private, pinned TLS 1.3 peer session. There is no public listener. Before invoking this component, the caller must obtain a current read grant for the exact object from trusted cluster state, check its allocation and authorize the requester's access. Knowing a digest or presenting an enrolled certificate by itself permits no object reads. Both endpoints check the expected enrolled certificate on every operation; use socket deadlines.

The request is 45 bytes: ASCII `SRD1`, one-byte kind (1 chunk, 2 metadata), SHA-256 digest (32 bytes) and the exact object length (unsigned 64-bit big-endian). The worker compares the complete frame with its grant before reading storage. On success it writes byte 1 and exactly the granted number of bytes. Any failure closes the connection without an acknowledgment.

Neither endpoint accepts an object longer than 4 MiB plus 32 bytes. The worker verifies its file before sending a success byte. The requester verifies length and SHA-256 before exposing any bytes and can retry only via a separate authorized grant. Higher layers still must authenticate/decrypt the envelope and never request unrelated chunks. Gateway sessions, read-grant resolution and bounded application-wide download concurrency remain separate work.
