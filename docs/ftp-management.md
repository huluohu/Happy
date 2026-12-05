# FTP/FTPS management contract and qualified boundary

This is an independent M13 backend vertical slice, not complete M13. It reuses
maintained official ftpserverlib0.33.2 with the exact narrow two-file source patch,
MIT license and original checksums in third_party/ftpserverlib/UPSTREAM.*. The old
goftp protocol was rejected. No handwritten replacement FTP parser is used.

## Owner management versus business authority

Gateway owns one FTPController; there is no independent server singleton or
HTTP/WebDAV Spec disguised as FTP. Schema26 persists an independent registry of
opaque ftp-resource IDs, stable ftpsub IDs, owner/identity epoch, exact approved
config, limits, public certificate metadata and opaque process material refs.
It does not persist FTP passwords, business verifiers, private keys or media bytes.

`StageFTPBusinessAuth` formally adapts existing real password-policy/Argon2 stage
custody with an FTP purpose map and namespaced service binding. Generic HTTP
credential stages cannot become FTP authority. `StageFTPTLSMaterial` uses the
existing sealed-memory cryptographic provider and approved public certificate
inventory, but has its own FTP stage registry, not the HTTP stage map. Private
material is process-only, not a qualified production persistent key vault or
memory-erasure guarantee. Restart needs fresh business and TLS stages.

A committed business grant is independent of management cookies and session expiry.
It still binds the original owner ID/identity epoch/AuthVersion, exact approved
record/material and stable subject. Password/role/identity/certificate revocation,
stop and fencing deny fresh operations/commit under Gateway.mu, synchronously
revoke existing control/data socket leases, then join work outside that lock.
FS publication linearizes under live Access.AdmitMutation. No management password
or cookie is accepted by the FTP business authenticator.

Each business username gets a separate private read/write virtual filesystem.
Credential replacement preserves the explicitly approved subject IDs; the initial
slice requires the same subject set, with no silent username-based adoption or
reassignment. There is no arbitrary native path input or existing home/share/blob
scan. Physical storage uses the existing owned immutable-generation transaction
implementation under a separate FTP resource namespace. Initial limits are64MiB
per file,256MiB total per resource and1024 entries. Each domain serializes its
transactions; the session limit does not imply parallel file publication.

## Approval and durable lifecycle

`PreviewFTP` binds main/module/identity versions, current actor/session, exact
policy, credential purpose and TLS fingerprint. It has no listener/root effect.
Initial review identifies a new opaque resource plus stable business subjects.
`ExecuteFTP` requires the original digest/idempotency key and approval binding;
HTTP additionally requires literal confirm:true. Durable initializing intent is
saved before native resource creation or sockets. The resource becomes durable
ready before listening. Initialization uncertainty remains `initialization_unknown`
and cannot be adopted/retried by a new preview. Stop is separately approved.

Every process Open leaves enabled ready shares `restart_locked` with no socket.
Detached original receipts are strictly read-only and need only planId+digest under
fresh current authority for the exact original actor; execution keys are neither
read nor returned. No receipt reconstructs a plan. Unknown proof is not a retry. Actual persistence fencing denies both old and fresh
management login until process/local recovery; it never relaxes authentication to
read evidence. After restart, fresh exact-original-owner authority can read only
actually durable original receipts. Before-write failure may leave no durable job;
after-write terminal success remains success, not invented uncertainty.
Saved enabled policy, actual listener state and unfinished resource initialization
are different fields; UI must not conflate them or clear old evidence by name.

Private FTP jobs and their audit entries, including interruption recovery audits,
are restricted to fresh unrestricted authority of the exact original actor. Another
owner or a viewer with a same-named ordinary service cannot obtain them through
generic state, cursor-bound audit queries or exports.

## Typed HTTP routes

Existing cookie + X-Happy-Session, enrolled unrestricted owner, Host/Origin and
object authority are mandatory. No direct browser fetch or alternative auth path
is introduced. JSON is64KiB maximum, closed/case-exact, duplicate/unknown/null
rejected; malformed Unicode and query/path aliases are rejected. Stage/command
admission uses the existing shared bounded control queue.

- GET `/api/ftp/status` -> FTPStatus {version,services,credentialMode,tlsMode}.
- POST `/api/ftp/stage-credentials` {name,users:[{username,password}]} -> temporary BusinessAuthStage.
- POST `/api/ftp/stage-tls` {name,certificate,version,keyPEM} -> temporary material metadata. Public certificate must already be approved in inventory.
- POST `/api/ftp/preview` -> FTPDraft {name,version,config,authStageId,certificate,materialId} -> FTPReview.
- POST `/api/ftp/stop-preview` {name,version} -> FTPReview.
- POST `/api/ftp/execute` {planId,digest,key,confirm:true} -> exact typed Job; unknown original Jobs are retained even on persistence failure.
- POST `/api/ftp/cancel` {planId} cancels an unexecuted review.
- POST `/api/ftp/receipt` {planId,digest} -> original exact typed Job. Extra key is400.

Status rows flatten the closed FTPRecord with runtime and optional actual address.
A listening service may also include a sampled `occupancy` object with only
`controlConnections` and `passivePortsReserved`. They are instantaneous counts of
tracked control connections (not distinct users) and passive port reservations
(not active transfers), bounded by the existing configured capacities. The
owner's status read does not start a network probe, enumerate connections or
poll in the background. Closed/revoked listeners omit the sample; the UI hides
it when the status view becomes stale. These read-only fields are not legal in
persistent records or approval payloads. Config uses
its Go PascalCase JSON names as declared in ftpservice.Config. ServiceID is empty
in a new draft and supplied/approved by Gateway, never a caller-selected native
root. Current listen/advertise scope is exact IPv4 loopback only.

## Real protocol and transport boundary

Strong explicit AUTH TLS plus PROT P, or implicit TLS from the first control
byte, and mandatory resumption using fresh random
keys for that exact control session. Same IP or same username is not authority.
No IP-only fallback. Clients without correct per-control TLS resumption are
unsupported. Passive listeners bind from creation to the control local IP; a pool
has at most32 explicit unprivileged ports. Active/FXP, multiplexing, SITE, COMB,
compression and metadata/OS permission mutation extensions are disabled.

Real owned loopback TLS1.2/1.3 tests cover exact stream upload/download, same-IP
other-user and same-user/different-control ticket rejection with zero application
bytes, valid own ticket success, revoke of a live staged upload without publication,
stop/socket rebinding, and old-ticket rejection after same-certificate/address/store
restart. The actual Gateway and real authenticated HTTP approval paths use the
independent official jlaffaye/ftp0.2.4 client for actual private STOR/RETR and stop.
Control/source TLS verification uses locally generated trusted test certificates,
not InsecureSkipVerify. A TLS1.3 client Handshake return alone is not acceptance;
foreign-ticket tests also require the actual server alert/closure and zero bytes.

Both implicit TLS1.2/1.3 control/data paths now have real socket tests: plaintext
receives no FTP banner, trusted TLS succeeds, and the exact control-session ticket
is required for its data channel. This does not qualify broad third-party client
interoperability. A caller-supplied listener must be explicitly TLS-wrapped before
the library receives it; merely configuring implicit mode is not protection.
No real LAN/public service, active FTP, IPv6, broad clients/platforms, production
certificate vault, management UI/browser/locale/accessibility qualification or
complete FTP field inventory was performed. There is no automatic NAT/public-IP
setup. Graceful STOR EOF has no original intended-length proof; detected aborts
roll back, but EOF is not described as verified original-upload completeness.
Native filesystem syscalls may block; socket revocation happens before draining,
and a timed-out Service.Close must not be reported as completed drain.

No actual external accounts, real credentials, Mac, deployment, push, CI trigger,
LAN packets or OS/network setting changes were used. The full project suite is
central integration's gate, intentionally not rerun by this isolated worker.


## Dedicated management component and central installation contract

`web/src/FTPManagement.vue`, `ftp-model.ts` and `ftp-locales.ts` are the dedicated
M13 management variant. App remains the only navigation/session/mutation owner.
There is no App/global State/schema-whitelist edit in this isolated patch. Schema26
and27 adoption requires the central complete typed public-state proof, not merely
a new accepted number. `decodeFTPPublicJob(value)` is the closed unary shared-proof
decoder; `decodeFTPJob(value,false)` is the raw original-owner HTTP receipt grammar.
Only `ftpReceiptJob(originalDetachedExpected,value)` from the original receipt
endpoint can settle this module's recovery entry. Generic public-state matching
cannot clear its unknown evidence.

Required props: state, locale, active, blocked (other mutation owners only), enrolled,
readStatus, recovery, currentContext and request. `request: FTPRequest` is required
injection of the centrally owned named strict FTP API adapter, never raw fetch or
legacy HTTP credential staging. It accepts only exact relative ftp/status,
ftp/stage-credentials, ftp/stage-tls, ftp/preview, ftp/stop-preview, ftp/execute,
ftp/cancel and ftp/receipt. It must snapshot request JSON synchronously at dispatch,
reuse current tracked management-session headers, accept AbortSignal, impose the
existing absolute8-second headers+body deadline even for abort-insensitive waits,
and strictly reject malformed/duplicate/unsafe JSON and non-200 success, wrong MIME
or Content-Range. Responses are bounded128KiB for status and64KiB otherwise. The
central sole App/API writer owns adapter implementation and installation.

currentContext returns {session,owner,identity,version,active,current,allowed,blocked};
owner is the original opaque ownerStamp, identity the current book version, version
the main configuration version. Live-root values and synchronous watchers fence the
render-to-prop window and transient context departure. Every API operation uses the
existing authenticationTransaction. Execute publishes detached capture INSIDE the
queued action immediately before calling request; queued cancellation before that
point creates no unknown receipt. A sent response loss never replays execution.

Events: mutation-state(pending,unknown,awaiting), receipts(full FTPEvidenceKey array),
settled(key,verifiedRawOriginalJob), recovery({receipts:full FTPReceipt array}),
refresh, unauthorized, dirty and open-certificates. Detached receipts include only
module,planId,digest,operation,name,main/module versions,original ownerStamp and book
version,original actor,opaque resourceID,recordDigest,first Job ID/time,state. No
execution key, full review/configuration, credentials, private key, staged IDs or
executable plan enters SessionWorkspace. Full arrays support multiple unresolved
original operations; one exact read removes only that entry. Bad recovery remains
locked and is not overwritten with an empty array. Existing subject IDs/usernames
are immutable; fresh passwords replace only the same explicitly approved set.

Native protected-context secret entry, file selection and FTP-specific staging use
the existing business credential validator/native row visual variant, not the
HTTP-bound BusinessAuthEditor endpoint. File selection sends nothing. Staging,
queued cancellation, route/owner/identity/version changes and teardown drop secret
references and abort waits. JavaScript reference release is not secure memory
erasure. Shared ApprovalReview alone owns explicit confirmation. Saved enabled
intent, actual runtime, restart_locked and initialization_unknown remain distinct;
initialization uncertainty is never adoptable. Restart unlock requires fresh
business passwords and matching TLS material plus a new exact approved review.

Model and compiled mounted-host tests cover start/stop, detached lost-response
recovery, queued non-dispatch, credential cancellation, pending result pinning,
wrong actor, multiple unknowns, invalid recovery, first-invalid focus, stale reads,
locked-restart subject/resource preservation and all six locales/four inherited
theme attributes. They do NOT qualify actual browser geometry, native protected
credential/key handoff, AX/IME, professional translation or central App installation.
No real LAN/public or broad FTPS-client qualification or full M13 claim follows.

### Central strict raw adapter and schema26 checkpoint

The named `ftpManagementRequest(path,body?,signal?)` is installed in the existing
api.ts transport owner. It adds no queue or session source: the component wraps
each bounded HTTP once in authenticationTransaction. JSON.stringify snapshots
credentials synchronously before the first await; later row cleanup cannot alter
the bytes already dispatched. Only the exact listed GET/POST paths are accepted.
The existing owned eight-second wall+monotonic headers/body/cancellation budget,
same-origin credentials and tracked session header are reused. Fatal UTF8,
duplicate keys, scalar Unicode, depth16, safe nonnegative integers, trailing input,
BOM, JSON MIME,200-only success and no Content-Range are checked. Status128KiB and
control64KiB caps are enforced on decoded stream bytes. Error objects contain only
one known code with its actual FTP HTTP status; malformed/wrong-status/unknown
errors become connection_unknown, never proof of a rejected mutation.

Installed schema26 includes decodeFTPPublicJob in the closed composed public-state
proof and explicit compatibility in existing File/WoL/WAF capabilities. Raw private
receipt actor grammar remains separate; public jobs cannot prove original FTP
receipt ownership. Future schema27 remains unavailable until Passkey's strict
model installs, and unknown28+ stays closed. App assembly is a separate checkpoint,
not implied by the raw-adapter focused tests.

### Actual App installation checkpoint

The dedicated FTP navigation, unrestricted formal-owner currentContext, original
SessionWorkspace detached receipts and MutationRegistry fences are installed.
The root injects the raw named adapter, not a second auth queue. Exact original
module/main/book/owner/operation/digest keys are merged only; empty arrays and
false mutation events cannot clear them. Generic public state jobs cannot settle
private raw-owner FTP evidence. A fresh original receipt endpoint plus the closed
raw decoder removes only its matching original entry, including after same-owner
session/book change without rebasing original metadata. Other owner namespaces
are not adopted. Native passwords/key material stay in the component flow.

Actual App installation exposed and retained two RED regressions, fixed in the
component follow-up: same-valued root dependency publication must not destroy an
exact review, and a terminal Execute response only pins Job metadata before a
separately queued fresh receipt proves it. Those fixes apply equally to new
initialization, ready restart and stop. The central tests also use the actual
canonical streamed Response adapter, not an unbounded API fallback.

This checkpoint is not actual-browser/hardware/client/production qualification.
The combined full frontend suite/type/lint/build/format gate is deferred until
WAF/FTP/Passkey/schema26/27 assembly stabilizes, without weakening unknown28+.
