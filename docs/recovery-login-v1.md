# Local recovery proof v1

The [local cluster](local-cluster.md) integrates the protocol below with browser unlock, consent, scoped reads and logout on loopback. The [multi-host deployment](multi-host.md) uses the same proof with a dedicated optional recovery listener behind an HTTPS proxy.

The gateway challenges a browser that has unlocked its recovery signing key locally. The server-side component never needs a password or account private key. This is proof of possession only, not a public login endpoint or a completed password-recovery implementation.

Pure Ed25519 signs 162 bytes: ASCII `SpareRoomReadAuth` (17), version `1` (1), cluster, account, gateway owner and gateway device (16 each), browser-flow ID (32), OS-random challenge nonce (32), recovery-key revision (8) and expiry in Unix seconds (8). Integers are unsigned big-endian. The browser must match the challenge fields to its intended account, pinned gateway, flow and recovery key before signing. The gateway derives the flow from its private server-side browser context; possession of the serialized flow ID is not authentication.

Challenges expire in 60 seconds and only allow one same-flow proof attempt. Requests from another flow cannot consume them. Browser read authorization lasts at most ten minutes and is tied to the gateway and active recovery-key revision. Revocation or rotation must invalidate an existing authorization as soon as it is known by that gateway. Times before issuance are rejected; deployment must supply a trusted clock for lifetimes. Neither an invitation nor an enrolled peer certificate substitutes for this account proof.

The [browser proof helper](../web/assets/recovery-proof.mjs) checks the exact fields, protocol and expiry against the established flow, signs a private copy with WebCrypto, and returns only the nonce and signature. It never submits the proof itself.

## Gateway state machine

The recovery gateway now has a state machine that consults the durable,
signed catalog for every step. A POST acknowledging the trust warning
should create a random, two-minute pre-authentication cookie. That cookie
allows one account lookup, including a miss; there is a prototype per-gateway
budget of 32 lookups per rolling minute. The server returns a sealed bundle and
a scoped Ed25519 challenge, never an unsealed account key. Unknown and revoked
records both return denial. The flow ID in the signed challenge is independent
from the private cookie. A proof attempt consumes the private flow, and a valid
proof rotates it to a different, random read-only session cookie. Cookies and
private keys are never part of a log or URL.

The session expires two minutes after its last authorized read or ten minutes
after login, whichever comes first. Logout and a process restart invalidate
sessions. Signing out also cancels in-progress browser reads and discards a download that has not started committing to the destination. A completed download remains on the computer. Before authorizing each request the gateway resolves the latest
local signed account key again; known revocation or rotation ends the session.
The account comes from the session, not request parameters. The prototype
never reports that the catalog is fresh.

## Running application

The dashboard and optional recovery listener use separate cookie names and session maps. Both use POST `/api` with a bounded JSON body and exact Host, Origin and content type checks. Cookies are Secure, HttpOnly, host-only and SameSite Strict. The recovery listener allows only consent, challenge start, proof completion, the signed-in owner's device list, status, index, object and logout. The private multi-host dashboard also permits an authenticated local owner to rotate credentials and use [host administration](operations.md#manage-in-the-browser). Private administration accepts up to 2 MiB of JSON to carry signed transfers of at most 1 MiB. Other requests are limited to 40,000 bytes. The separate recovery listener allows eight concurrent API body reads, with ten seconds to finish each body. It returns 503 when those slots are busy, 408 when a body times out, and 413 when it exceeds the size limit. Setup and private dashboard body collection are unchanged. A fresh host can enable a private installation listener with a unique setup code. Its POST `/setup` requires the exact local Host, Origin, JSON content type and code. It exposes no recovery API. Once enrolled, the regular dashboard consumes the installation code at account creation or [device pairing](devices.md). A device selector on recovery reads must resolve within the authenticated account. The [proxy setup](multi-host.md#optional-separate-recovery-listener) requires per-client limits. Offline guesses against leaked bundles and untrusted gateways remain risks.

The browser opens the [deployed P-256 bundle](local-cluster.md#browser) locally with the current passphrase, retains its snapshot wrapping key and creates a new Ed25519 login key. It seals both private keys under the new phrase with fresh salt and IV. The old Ed25519 key signs the UTF-8 concatenation `SpareRoomRotate1:`, cluster and account in lowercase hex without a separator, `:`, decimal next revision, `:`, new public key hex, `:` and new bundle hex. The server checks this proof and the current account session before proposing the change. The browser submits no passphrase or plaintext private key.

The sequence begins at revision 1 in the signed account record. Each subsequent revision is linked to the previous decision hash, certified by at least two voters and cached separately from snapshot pages. A gateway checks the local chain on every authorization and pulls newer certified changes during login. It refuses a superseded key if it learns of a newer committed record but cannot validate its certificate. An isolated stale gateway may continue accepting the previous credential. Old bundles cannot be recalled. This procedure cannot repair a compromised file-decryption key.

## Opt-in prototype HTTP contract

`RecoveryApi` mounts the warning router and these HTTPS POST routes on a
dedicated recovery application. It is not mounted by the default prototype
and should not be exposed publicly yet. Every request requires the configured
Host and exact HTTPS Origin, and responses are not cached. Challenge and
proof requests take only bounded JSON (`Content-Type: application/json`,
512-byte limit). The honest gateway never receives the passphrase.

| Route | Input | Result |
| --- | --- | --- |
| `/recover/challenge` | Consent cookie and `{"login":"..."}` | Sealed bundle, signed-message bytes and challenge scope; the caller must verify scope locally. Binary values are lowercase hex; revision is a decimal string. |
| `/recover/proof` | Same consent cookie plus lowercase hex `nonce` and `signature` | Clears consent and sets the separate Secure, HttpOnly read cookie on success. |
| `/recover/session` | Read cookie | Rechecks the signed catalog and reports only session availability and unverified freshness. It does not authorize an object by itself. |
| `/recover/logout` | Existing cookies, if any | Revokes referenced sessions and expires both cookies. |

Denied, missing and revoked accounts share a generic denial; a valid
challenge response still reveals that an account exists. This standalone adapter still needs per-client ingress rate limiting, a reviewed account-discovery mitigation and integration with the runtime object routes. Use only synthetic bundles before these gates are met.

The prototype browser client in `web/assets/recovery-client.mjs` sends only
the login, proof and logout requests to the pinned HTTPS origin. It rejects
redirects, oversized replies and mismatched gateway identities. A caller
unlocks the sealed bundle locally and passes the resulting account ID and
non-extractable signing key to the one-shot proof step. This client does not
collect or accept a passphrase, and is not yet loaded by the warning page.
