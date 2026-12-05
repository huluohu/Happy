# Detached Passkey UI integration contract

No App.vue, AccountAccessView, root api/locales or startup source is changed by
this UI batch. Preserve the existing themes/native controls/ApprovalReview,
authentication queue and typed unresolved-ledger owner. Defaults stay disabled;
all visible qualification text says localhost development only. Production HTTPS
and actual browser/hardware qualification are not supplied.

## Login

`PasskeyLogin.vue` props: locale, active, blocked, intentEpoch:string|number,
request:PasskeyTransport; optional browser:PasskeyBrowserAdapter is test/native
injection and is never authentication evidence. Production default calls real
navigator.credentials.get through browserPasskeys().

Events: authenticated(capturedIntentEpoch), uncertain(capturedIntentEpoch),
check-session(capturedIntentEpoch), pending(boolean), error(safeCode).
After authenticated, root must use its original account/session read and publish
only the still-current intent. A browser assertion is not login success. After
uncertain, offer that fresh session check, never replay login-finish. Newer
password/OIDC/passkey intent or logout remains protected by original server
login-intent issuance. No callback returns a cookie or credential to App.

## Self-key management

`PasskeyManagement.vue` props: active, canManage, externallyBlocked,
sessionStamp64, ownerStamp64, version (original config), identityVersion>=1,
locale, jobs:unknown[], recoveries:PasskeyRecovery[], request:PasskeyTransport;
optional browser adapter. canManage means a formally issued CURRENT SELF account,
not permission to manage somebody else's keys; existing viewer accounts can use
self methods, subject to server re-resolution. No account selector or email link.

A current-device row can preselect that exact opaque ID for removal. This local
action never dispatches a request; the existing form still needs a freshly
entered password, a server-prepared review and explicit approval. Details
identify the selected key even when labels match. Device-list refresh and scope
changes clear its selection; a preselection never becomes approval evidence.

Events: mutation-state(pending,unknown,awaiting), unresolved(full module array),
settled(originalRecovery,strictFreshReceiptJob), not-accepted(originalRecovery,
opaqueProof), refresh(), unauthorized({session,owner,identity} captured scope).
An empty unresolved array NEVER independently authorizes clearing a ledger. Only
one exact proof-backed entry may be removed. Keep hidden views or retain their
non-executable evidence in the root's original ledger.

`externallyBlocked`/login `blocked` are EXTERNAL operation/auth fences, excluding
this component's own pending flag. Own busy/awaiting state is already checked
locally. Both actual-dispatch callbacks recheck the external fence; making an own
pending callback feed back as its own external lock would self-cancel.

## Queue and transport

PasskeyTransport is `(action,body?,signal?,onDispatch?)=>Promise<unknown>`.
Each request must have its OWN original authenticationTransaction, using root
workspace/intent/session/owner/book/config/route checks before and after. Never
hold the root queue across the browser prompt or a whole multi-request flow.
Neither component queues internally. Forward all four args inside the queue
callback to passkeyRequest. Do not run onDispatch before entering the queue.

passkeyRequest has fixed same-origin actions only, 8s bound, strict duplicate-safe
bounded JSON, exact code/status pairs, redirect:error, mode:same-origin and
response.redirected refusal. Shared management headers are captured synchronously
BEFORE the dispatch hook, preventing a hook from switching the submitted session.
Execute AND login-finish require the hook. Queue/route/external-lock cancellation
before the hook creates no fictitious unknown. After dispatch no automatic retry.

Login stages create/get options with exact RPID=window origin hostname, canonical
unpadded base64url challenge/user/credential IDs, required UP/UV policy, required
resident key, none attestation and no unsolicited/secret extension output. Real
navigator buffers are converted explicitly, not generic JSON.stringify. Empty
optional userHandle is omitted, never mapped to a user. The adapter is top-level,
secure-context only, abort/110s bounded and suppresses late results. Server still
verifies all cryptography and persists counter/BE/BS before issuing authority.

## Recovery and successful proof

Exports in passkey-model: decodePasskeyRecovery, passkeyRecoveryKey (framed JSON
array), decodePasskeyReceiptJob(value,expected?), passkeyReceiptDecoder(expected).
Recovery contains module, original planId/digest/operation/version,
identityVersion>=1, ownerStamp, process actor pseudonym, opaque deviceId, label,
origin/rpId, keyDigest, passkeyVersion and jobId|null. It has NO execution key,
executable Review, password, browser response, credential ID or private material.
Never invent historical identityVersion from generic jobs.

Public Plan/execute/receipt/PublicState use the same process actor pseudonym.
The original approval digest still binds the PRIVATE account ID; treat it as an
opaque core digest, never recompute/rewrite it using the projected public Actor.
Compare the exact expected operation/source/label/opaque key/current snapshot.
Generic jobs discover only ONE unique closed matching jobId. Duplicates/conflicts
fail closed and cannot settle. Even an immediate execute success obtains a fresh
current-self /receipt before settled. Unknown requires explicit reads and stays
unknown; no generic refresh/loaded-array absence settles it.

Root must check unique full common tuple/current owner and the closed module
receipt decoder before removing ONE entry. Same-owner new-session/new-book reads
can inspect old original evidence without rewriting its original book/version.
Scope-bound requests use current authority; evidence retains original context.
Different owner/process stamp never maps old capsules via username/raw actor.

## Approved exact non-acceptance exception

ONLY /execute strict HTTP403+approval_binding or HTTP400+approval_expired are
known pre-claim refusals. They create no durable Job/change. passkey-api privately
WeakMap-brands these exact bounded/duplicate-safe/status-match, nonredirected HTTP
errors. `passkeyNotAcceptedProof(error,originalRecovery,executionKey)` consumes
that mark once and creates a frozen opaque object bound to the full framed
Recovery key AND jobId plus this request's planId/key. The execution key is not a
proof field or capsule and is not persisted.

Root handler for not-accepted MUST use
`verifyPasskeyNotAcceptedProof(proof,expectedCurrentLedgerRecovery)`, original
current-owner/unique fulltuple checks, then remove ONLY that entry. Pass the SAME
proof object; JSON/structuredClone/reactive rewrapping/persistence loses its trust.
Do not use code strings or proof-shaped objects. This proof grants no execution
or approval authority. Parent approved exactly this exception after auditing core
branches; do not extend it without a new audit.

The component only derives it during this dispatched EXECUTE failure, while its
single original tuple/jobId remains unchanged. Receipt phase, wrong status,
ordinary APIError, plan_missing, approval_consumed, idempotency_conflict, unknown
codes, malformed body, redirects, IO/timeout and generic public jobs NEVER clear.
All other ambiguity retains evidence. Rejected review is discarded; a new action
requires fresh password/preview/approval. No replay and no fake success receipt.

## UX and evidence boundaries

Own device list is fresh-only; failed reads remove usable stale data. Labels,
backup eligibility/state and inactive origin/recovery generation are explicit.
Registration/deletion clear password after preparation, use original shared
approval, show exact opaque device/digest/origin, and require explicit confirm.
Prompt cancellation is preparation-only, never cancellation of accepted change.
Old flow finalizers only cancel their OWN attempt, never the next flow's ID.
Session/owner changes clear private device data and drafts; locale-only changes
preserve safe drafts. Focus returns after pending clears, with no-focus-theft
leases. Existing four themes/scroll ownership are unchanged; local CSS only wraps
long codes and spaces list rows. Six complete keyed dictionaries are local.

Actual Go public DTO fixture validates interoperability, including Unicode/& and
RFC3339 numeric timezone offset. Tests run real compiled Vue host renderer and
controlled transport/browser-shaped fixtures. They are NOT actual browser,
physical authenticator, biometric, native popup, AX, translation/pixel or full
M17 acceptance. Parent owns App mounting and later real browser qualification.

## Central App installation candidate

The dedicated M17 navigation mounts CURRENT SELF key management, including formal
viewer accounts with canEditProfile, without granting account-management or ordinary
service write authority. Root owns each bounded queue item, the original
SessionWorkspace and MutationRegistry, complete detached tuple merge, strict fresh
receipt settlement and opaque not-accepted verification. Proof objects are neither
cloned nor stored. Original books/owners are not rebased; unknown arrays cannot be
cleared by empty events or public job refreshes. Explicit schema27 compatibility is
installed alongside closed FTP/WAF public jobs; unknown28+ stays refused at these
entry/proof boundaries.

Anonymous Passkey shares the original auth-intent epoch. Browser completion alone
cannot publish a session: a fresh original state read must succeed for that still
current epoch. An accepted finish whose state cannot be verified offers a separate
current-session check, never finish replay. Password/mode/logout changes revoke old
flows. A root-private OIDC-login generation invalidates old provider callbacks when
a Passkey begin becomes pending, while excluding Passkey's own pending from its own
external block. No second session source or long queue across the hardware prompt.

Actual compiled App fixtures cover viewer self management, fresh receipt, original
unknown retention across same-owner session/book changes, forged refusal rejection,
real branded refusal, stale browser result suppression, unknown login state checks,
future28 denial and the canonical streamed Response adapter. The real Go registration
fixture carries negative COSE algorithm IDs, now parsed by the dedicated signed-safe
strict JSON grammar. This is not a physical authenticator or actual browser result.

## Post-combination verification delta

The original full frontend input is 135ec93855adb99dfe3289edac39ef10d24e96d1,
not the later proof/compatibility delta. Its 2011 tests had 2009 passes, 0 skips and
two stale assertions treating the now-installed schema 26 as unknown. Type, lint
and build passed; format flagged only the older one-line Go WAF fixture. The delta
retains explicit unknown 28 refusal and adds 26/27 positive envelopes with all
original owner/job guards, formats that fixture without semantic changes, and
includes the separately reviewed execute-wire proof snapshot/falsy-payload fixes.

A narrow shared-root DLNA mounted counterexample also proved that a fresh-array
watch could discard a same-owner review/receipt when unrelated busy dependencies
changed. Only its two tuple watch sources become scalar getters. Same-valued State
publication and unrelated blocking retain original evidence; real owner/session
replacement still clears the old private local view. Root capsule custody is not
cleared or weakened. Final affected tests and final type/lint/build/format are a
separate recorded gate, not a claim that the full suite ran again at the final SHA.
