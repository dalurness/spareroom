# Local recovery proof v1

The gateway challenges a browser that has unlocked its recovery signing key locally. The server-side component never needs a password or account private key. This is proof of possession only, not a public login endpoint or a completed password-recovery implementation.

Pure Ed25519 signs 162 bytes: ASCII `SpareRoomReadAuth` (17), version `1` (1), cluster, account, gateway owner and gateway device (16 each), browser-flow ID (32), OS-random challenge nonce (32), recovery-key revision (8) and expiry in Unix seconds (8). Integers are unsigned big-endian. The browser must match the challenge fields to its intended account, pinned gateway, flow and recovery key before signing. The gateway derives the flow from its private server-side browser context; possession of the serialized flow ID is not authentication.

Challenges expire in 60 seconds and only allow one same-flow proof attempt. Requests from another flow cannot consume them. Browser read authorization lasts at most ten minutes and is tied to the gateway and active recovery-key revision. Revocation or rotation must invalidate an existing authorization as soon as it is known by that gateway. Times before issuance are rejected; deployment must supply a trusted clock for lifetimes. Neither an invitation nor an enrolled peer certificate substitutes for this account proof.

The [browser proof helper](../web/assets/recovery-proof.mjs) checks the exact fields, protocol and expiry against the established flow, signs a private copy with WebCrypto, and returns only the nonce and signature. It never submits the proof itself.

Before exposing a login endpoint, integrate the verified account lookup and sealed recovery bundle, the pinned browser flow and proof submission, session cookies and CSRF controls, rate limiting, safe error responses, and explicit stale-state and untrusted-gateway warnings. This component assumes a trusted source for current account state; it cannot detect revocations hidden by isolation.
