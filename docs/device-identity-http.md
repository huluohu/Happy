# M18 own identity / cross-device authorization HTTP contract

Status: local core + owned-client HTTPS vertical slice. Not Lucky account/protocol compatibility. Not a claim of UI, actual browser authenticator, hardware, cross-platform or public deployment qualification.

## Native admission

Use the existing fixed management HTTPS origin and native TLS listener. ConfigurePasskeys with that origin, then explicitly call ConfigureDeviceAuthorization. No HTTP body, forwarded header or persisted device record enables the runtime. Restart defaults off. Native --device-authorization defaults false; true requires explicit matching management HTTPS origin/TLS input and Passkey origin/RP metadata, then a formal local-account identity, before configuring the runtime. Empty boolean values and trailing positional values reject. Flag presence (even=false) conflicts with healthcheck, offline recovery inspection and local identity lifecycle modes. Bootstrap identity cannot activate or mint an access-token/state through this flag. Main has a narrow explicit startup hook; App.vue/api.ts remain unchanged here. Keep the flag off until central strict schema32 UI support is installed. Exactly installed schema numbers are accepted, not every number below32; central31 union is independently coordinated.

Devices are logical WebAuthn credential keys, not guaranteed unique physical hardware. A synced credential may exist on several machines. Registration uses the existing official WebAuthn implementation and requires a separate candidate-only assertion to prove private-key possession before approval. Ordinary M17 login excludes unapproved candidates and excludes tagged device credentials if M18 is disabled, expired or revoked.

## Native HTTPS and closed ingress

All routes are under /api/device-identity. The route checks actual r.TLS, fixed s.origin and exact Host, no forwarded trust; no query/escaped path/absolute target. Non-GET requires exactly one matching Origin. Duplicate cookies/Origin and cross-site fetch metadata reject. All controls are POST JSON with closed unique/non-null exact keys and EOF. Proof controls reuse the existing bounded Passkey decoder (64KiB proof plus4KiB outer); owner controls are at most4096 bytes. Two concurrent controls and eight-second transport deadlines. Every module-local early error closes an unread HTTP/1 body; successful requests retain keep-alive. Top-level native HTTPS Host/Origin gates precede the module and their slow-body hardening remains a separately reported central concern.

Anonymous browser request leases are HMAC-bound to the existing native login-intent cookie and its version. No browser binding is accepted in a DTO. Creating a new login intent, ordinary M17/OIDC/password attempt or logout invalidates that browser's old pending broker. Mode/poll never issue a management cookie. Absolute pending expiry is two minutes, never extended by polling; native intent expiry also applies.

Budgets are M18-only, not the existing owner-password login budget: native peer IP (not Forwarded), global and hashed subject windows; global128/minute, peer64/minute, username8 begins/minute, request32 controls/minute and owner32 controls/minute, with at most256 rate-map entries. Native core additionally caps32 admissions/minute (including failed account claims),32 simultaneous candidates,4 per exact account. HTTP broker max32. Polling the same valid request faster than once/second returns429 slow_down. A missing/wrong browser ticket gets the same401 unavailable, without request metadata.

## Unprivileged new-device client

GET /mode -> {available:boolean}; when enabled establishes the existing Secure, HttpOnly, SameSiteStrict login-intent cookie. It does not authenticate.

POST /request/begin {username:string,label:string} -> DeviceRegistration {requestId,registration,expires}. Label reuses existing Passkey contract:1..64 printable Unicode runes. `registration` is the existing public WebAuthn registration/options type. New browser runs navigator.credentials.create with proper existing WebAuthn serialization.

POST /request/register {requestId:string,response:WebAuthnRegistrationObject} -> DeviceProofChallenge {requestId,assertion,expires}. `assertion` is the existing public WebAuthn assertion/options type. This separate assertion uses only the candidate credential; no global Passkey or session privilege changes.

POST /request/prove {requestId:string,response:WebAuthnAssertionObject} -> DeviceRequestStatus. A verified candidate is {requestId,state:"ready",code,keyDigest,expires}. Show code and key digest as plain text; the owner must deliberately compare/enter them on an already trusted client. Never render labels with HTML. Pending states omit code/keyDigest. No bearer/password/private key is returned.

POST /request/status {requestId:string} -> same status type. After accepted approval, state:"approved" omits code/keyDigest. No management cookie or API principal is issued. Then the new device must use existing M17 login-begin/login-finish with a fresh WebAuthn assertion, receiving its own existing-registry cookie. Never copy the owner's cookie/password/private key.

POST /request/cancel {requestId:string} -> same status, state:"cancelled" if cancellation won; state:"approved" if durable approval already won. It cannot revoke accepted authorization. Wrong-key/consumed challenge/replay fails closed. Cancel does not grant, issue or refresh a session.

## Already trusted owner client

All owner controls require the existing real tracked management cookie plus exact X-Happy-Session and X-Happy-Owner, checked again after a slow body and in the core at admission. Only an issued, current, unscoped formal owner can approve/list/revoke its own exact account. Another owner or a scoped owner cannot claim a same-name request. A device-source approver cannot grant past its own expiry. This slice reuses exact existing owner permissions; it does not introduce delegated subset roles.

POST /approve/preview {code:string,expiresAt:string} -> DeviceAuthorizationReview. Explicit UTC RFC3339 (Z, optional1..9 fractional digits including Date.toISOString's .000Z), future expiry at most24h. Review fields (all required/non-null):

- id,operation,actor,account,deviceId,requestId,code,label,keyDigest,role,scoped,serviceNames[];
- grantExpires,version,identityVersion,passkeyVersion,deviceVersion,expires,digest.

`operation` is identity.device.approve or identity.device.revoke. `actor` is the same process public actor pseudonym used by Job/audit, not an account ID. `expires` is short approval-plan expiry, not grantExpires. Display exact account, label, keyDigest/code, role/scope, grantExpires and operation before Continue. Public keys are protocol material; none of the above is a management credential.

POST /revoke/preview {deviceId:string} -> same review; requestId/code empty. Revocation is explicit, not implied by browser cancel or polling.

POST /execute {planId:string,key:string,confirm:boolean} -> existing closed Job projection. confirm must be true. Key is k-32lowerhex, planId48lowerhex. Keep the exact original plan/digest/operation/version/service tuple and owner/session context. Retry only the original tuple/key after a confirmed transport retry; a different key or operation cannot reauthorize. Approvals remain bound to current global PasskeyVersion and the original issued owner session even though unprivileged candidates survive unrelated normal counter updates.

POST /cancel {planId:string} -> {cancelled:true} only when a pending owner plan was cancelled; accepted plans return a409 conflict, never a rollback claim.

POST /receipt {planId:string} -> exact dedicated M18 Job for original full owner. List/PublicState/audit are not substitute receipt proof. Job service is the opaque dev-32lowerhex device ID, not a business-service name. Job version equals review.version; DeviceVersion is a separate registry counter. Public Job actor is actor-24lowerhex. Successful code omitted; unknown receipts use existing unknown statuses/codes. No key or candidate is exposed. Do not send M18 plans to generic account execute/cancel/receipt.

POST /devices {offset:number,version:number} -> {available,version,devices:DeviceAuthorization[],total,nextOffset}. First page offset0/version0; each page at most50 records, later offset requires exact returned registry version. nextOffset0 means done. Any supplied nonzero stale version rejects; offsets are integers0..10000 and version a safe unsigned integer. Every call rechecks the exact current account; offsets do not encode or grant another account's records. Device fields all required: id,label,keyDigest,role,scoped,serviceNames[],created,expires,active,revoked,revokedAt (zero timestamp retained for non-revoked records). Historical tombstones consume existing bounded state/job quota. Read-only own list and receipt remain available to a freshly authenticated primary owner when feature is off; available:false never activates tagged device login.

## Unknown / restart / revocation

Transport ambiguity and409 outcome_unknown must retain full evidence and disable unsafe reuse; use exact dedicated receipt with original full tuple and owner binding. Arbitrary native error text is not returned. Known conflicts are closed codes; unrelated implementation errors become device_conflict. After uncertain Save the native write fence invalidates all sessions; do not pretend current cookie can read through it. Reopen requires existing recovery workflow and fresh primary-owner proof; M18 remains disabled unless explicitly enabled. No old RAM pending, approval plan, browser ticket or assertion reappears. Read-only inspection/config snapshots do not restore grants.

Every issued device-source session is continuously checked against exact grant/account epoch/AuthVersion/role/scope/origin/key, revocation and expiry. Its lifetime cannot exceed grant expiry. M17 self-delete atomically revokes linked grant, while unrelated M17 deletion remains normal. Account/epoch changes do not auto-claim old trees or grants. Existing borrowed file/terminal authority is cancelled on revoke/account change/real expiry; central31+32 PTY integration is separately reviewed by coordinator.

## Owned test helpers

server/device_identity_test.go: deviceHTTPSFixture creates owned CA/localhost leaf, existing native NewWithOrigin TLS server and two isolated cookie jars with strict CA verification; no InsecureSkipVerify. httpPKRegistration/httpPKAssertion perform actual ES256/CBOR/ASN.1 operations with localhost RP ID. deviceOwnerPrimaryKey enrolls an existing M17 key then logs out; deviceHTTPSPasskeyLogin signs a fresh challenge and receives a new registry cookie. Tests do not forge signed state or copy management credentials.

core/device_identity_grant_test.go: deviceApprovedFixture and deviceSignIn provide actual approval and fresh proof; core pkRegistration/pkAssertion use RP ID happy.example.test. Do not interchange RP IDs or fabricate signatures for mixed-module tests.

Qualification still open: central startup/strict State32 and UI wiring; mounted UI/real browser WebAuthn and permission prompts; real hardware/synced-authenticator/cross-device UX; target OS/browser/device matrix; independent central combined/full suite and platform release gates. No external account, Lucky protocol, public tunnel/listener, deployment or upload was used.

## Native activation qualification

cmd/happy/device_identity_startup.go owns pure metadata and formal-account admission; main checks special-mode flag presence before private-input/state/listener access and calls native configure only after ConfigurePasskeys. Actual production run helper test uses real OpenLocalIdentity Preview/Execute with explicit test confirmation (not seed state), then normal formal password login, owned CA verified HTTPS candidate/approve/device flow. It restarts with an active durable grant and omitted flag: old cookies and ordinary M17 tagged login reject, fresh primary login/own list still work. Explicit re-enable requires fresh proof; old pending remains unavailable; actual revoke denies device and leaves primary alive. Failed enabled bootstrap start creates neither state.json nor access-token. This does not claim controlling-TTY initialization confirmation UI or real hardware/browser qualification.
