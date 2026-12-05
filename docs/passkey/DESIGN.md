# M17 implementation contract (initial vertical slice, not acceptance)

Baseline c9f5ee5. Formal existing local identity accounts only. No account creation,
email lookup/linking, bootstrap-token enrollment, external provider mapping, or
passwordless-only account conversion. Existing password/local custody recovery is
retained. Schema27 is reserved; all work stays in this isolated branch.

## Trust and protocol

Use maintained github.com/go-webauthn/webauthn v0.18.2, pinned via the official Go
proxy and sum.golang.org. Its release fixes session challenge and UV authorization
validation. This is a verification dependency, not an external identity service.
No external metadata fetch, attestation trust promise or custom crypto verifier.
References: https://github.com/go-webauthn/webauthn/releases/tag/v0.18.2 and
https://www.w3.org/TR/2026/REC-webauthn-3-20260825/ .

Operator startup config is disabled by default. Exactly one canonical HTTPS
origin and exactly matching canonical DNS RP hostname (not a parent suffix) are
accepted. HTTP is accepted only for literal localhost development. No public
suffix, IP RP, wildcard, opaque origin, iframe, cross-origin, related-origin,
forwarded-host or request-selected RP config. Origin/RP changes require deliberate
operator restart; stored credentials are bound to the old pair and do not
migrate. Migration means current password login plus fresh enrollment on the new
origin. No silent dual-domain trust expansion.

Registration and login require UP and UV, request discoverable credentials, and
request no identifying attestation. Initial login is username-first with an exact
allow-list, not unverified discoverable-user auto-linking. User handle is stable
opaque account ID, never email. Server parses bounded JSON then uses the real
library to verify challenge/type/origin/RP hash/credential/UV/signature. CrossOrigin
and TopOrigin are rejected. No authenticator private key/PRF secret is stored.

Challenges are random, memory-only, max64 outstanding with two-minute expiry;
first finish attempt consumes before parsing/crypto, including errors. Challenge
context binds purpose, browser-only random secret hash, accountID, identity epoch,
book/config version and registration's exact issued principal authority/session.
No HTTP caller can supply a trusted snapshot, verifier, authority, or challenge.
All attempts disappear on restart/close; logout/revocation makes registration
unusable immediately. A queued or stale response never mints a session.

## Account control and durability

Registration and deletion require a fresh successful current-password
reauthentication in the existing issued formal session, bound to the exact action,
credential and identity/config snapshot. Proof lasts at most two minutes, is
one-use, and is not a bearer login credential. There is no owner route to enroll
another user's key. The browser authenticator ceremony is not by itself proof of
current account authority. Explicit confirmed enrollment/deletion use original
owner/self authorization, private bound review, Job/idempotency/audit and durable
unknown semantics; no naked independent approval callback or generic executor.

Private schema27 stores only bounded credential records: accountID, identity epoch,
RP/origin binding, opaque credential ID/public key, transport/attestation metadata,
UP/UV/BE/BS flags, counter and timestamps. Generic state/audit never exposes raw
credential IDs, attestation or user handles. Public device view uses separate
server IDs and safe labels. Max8 credentials/account and128 total. No plaintext
password or challenge in persistence/logs. This existing local private-state trust
boundary is not encrypted vault storage and does not resist host administrators.

Authentication re-resolves the formal active account after cryptographic work,
checks the same identity/config generation, verifies the current credential still
exists, and durably saves the library's updated counter/BE/BS before minting a new
original management principal/session. Write failure yields no session and fences
state; no retry or automatic success. Separate concurrent assertions serialize
counter persistence; a stale snapshot cannot overwrite a newer counter.

BE must remain immutable; BS can change and is persisted. BS without BE is
rejected. Zero-to-zero counters are allowed (common synced passkeys), not evidence
of clone protection. A nonzero counter that fails to increase is a risk signal,
not proof of cloning; this initial policy rejects authentication and requires
password recovery/re-enrollment. Backup passkeys are explicitly not device-bound.
No claim of hardware attestation or specific authenticator assurance.

Normal logout retires only that issued session and outstanding bound registration;
normal session revocation invalidates attempts and old sessions, not the long-term
credential. Account disable/delete/scope/role/password changes re-resolve and
invalidate in-flight attempts. Credential deletion retires sessions minted from
that credential. Local identity recovery rotates epoch, makes all prior passkeys
inert, and requires re-enrollment. A recovered old credential never reactivates
with an old session, stale review or browser response. Password recovery remains
available even when the last key is deleted. No recovery codes/email bypass.

## Implementation and verification sequence

1. Real-library bounded ceremony package, exact config and cryptographic fixture
   RED/GREEN tests. It returns verified evidence only, no product session/authority.
2. Gateway schema27/account control + recent reauth + original review/job/audit,
   counter persistence and formal session issuance; test revoke/restore/crash.
3. Strict same-origin typed HTTP with host/CSRF/rate/body/session-intent limits.
4. Detached UI plus original authentication queue; App integration is centralized.
5. Actual secure browser/authenticator qualification if available. Until then,
   signed software fixture evidence is NOT browser, hardware, biometric or full
   M17 acceptance. Native platforms, domain migration UX and production TLS remain
   explicit gaps.

Shared patch list expected: Gateway private fields/Close, diskState and strict
identity envelope/schema/recovery inspection, identity change invalidation hooks,
server routing/session issuance, cmd startup options. App.vue/global routes and
main.go stay with central writers unless explicitly handed over. First package
commit is not a completed product feature.
