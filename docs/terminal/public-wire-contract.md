# Schema31 public integration contract

Source baseline: 86d09f9; finite-output correction is 8f69fe8. FIFO correction
ab07180 does not change DTOs. Runtime/native implementation must be installed
before exposing the frontend schema number. Never accept `schema <= 31`:
explicitly add **only31** to the existing installed set;28 cloudflared,29 FRP,
30 SMB remain rejected until their separate readers/invariants are integrated.
Do not change historic13–15 rejection. Core supportedStateSchema already uses
an exact terminalFeatureSchema equality, after the unknown-schema promotion guard.

## `/api/state`

Terminal introduces **no new top-level public State property**. Existing State
and server capability/stamp wrapper remain closed. Its schema becomes31 after
the first durable terminal intent. The `terminal` object is disk-private and
must not be admitted in public State. Schema31 can coexist with previously
installed features; its presence does not imply support for absent28–30 modules.

Jobs may now have operation exactly `terminal.start` or `terminal.stop`:
- Required keys exactly operation/service/planId/id/actor/digest/status/version/at.
- `service` is the terminal session ID (48lowercasehex), **not a service name**.
- planId/id48hex; digest64hex; public actor `actor-` plus24hex (same as dedicated
  receipt); version is the approved **global config version**, not terminal
  module version; at is UTC RFC3339 nanoseconds.
- Status running/succeeded has **no code key**. failed requires code exactly
  terminal_process_unavailable. unknown requires interrupted or
  persistence_uncertain. Unknown never means success and fences new execution.
- No key, restoreVersion, nested protocol payload, raw owner/epoch, command path,
  argv/environment or terminal input/output fields. Duplicate, case aliases,
  extra fields, nulls and other operation/status/code combinations reject.
- Dedicated receipt POST uses original planId+digest, returns the identical
  public job shape. Owner-only filtering applies to history/audit/receipt; a
  scoped or bootstrap identity cannot run terminal administration.
- `terminal.end` is an audit action, **not** a Job operation. Existing
  `/api/state.audit` remains empty. Dedicated audit projection supports it.

## Dedicated terminal DTOs

Exact definitions and strict browser decoders are terminal-model.ts. All JSON
must first use the shared duplicate/Unicode rejecting bounded parser, not plain
`response.json()` before these object validators.

`status`: available/version/profiles/sessions/remaining/isolation. Profiles are
{name,programSHA256,binding}. Sessions are
{id,profile,programSHA256,binding,phase,runtime}; adapter maps profile→name only
inside the UI. Phase starting/ready/closed. Runtime restart_locked/closed/unknown/
different_session/ready. `ready` means stream attachable, not necessarily process
still running; final finite output remains attachable once for30seconds.
Remaining counts the bounded64-record history, not concurrency; max2 live slots.
Isolation is exactly fixed-profile-service-uid-not-os-sandbox.

`review`: id/operation/sessionId/profile/version/configVersion/identityVersion/
rows/cols/expires/digest. Version is terminal module version; profile is the
bound descriptor above. Start dimensions2–300,2–500; stop dimensions both0.
`ticket`: token64hex/sessionId48hex/expires. Ticket is transient; never log,
persist, put in URL/header, or include it in fixtures. Browser sends it only in
first WSS binary frame. No automatic reconnect or replay.

## Actual fixture evidence

`web/tests/fixtures/terminal-wire.json` is extracted, not handwritten, from
68-http-dto.log of real HTTPS formal-account workflow. It includes actual status,
review, receipt and `/api/state` after execute, before ticket minting; test-only
synthetic identity/stamps and ephemeral IDs. Server race PASS1.783s. The same
workflow performs CA-verified WSS/actualPTY/tr/uppercase/logout. It contains no
cookie/password/connection ticket/output. Browser fixture tests exercise the
closed terminal decoders and receipt equality; shared State/API/App adoption
belongs to central integrator and is not claimed here.

## Reviewed UI recovery/transport revision (after74c6)

Required props: locale, active, blocked, context, **currentContext():
TerminalContext|null**, transport, recovery; optional theme. Context has
sessionStamp/ownerStamp/identityVersion/configVersion. currentContext must read
live root route/auth/readiness/permission state, not a child-prop snapshot. Both
HTTP acceptance and WS input/output/ready call it, closing the Vue-prop-delivery
window. Do not feed the component's own busy/unknown event back as authority loss.

TerminalTransport(action,body,context,signal?,onDispatch?) has six exact actions.
Raw transport snapshots/validates before calling onDispatch synchronously at
actual fetch dispatch, inside the root queue. Local/queued rejection publishes
nothing. The private execution key exists only in the one in-flight original
session request, never in recovery. No automatic retry path is added.

TerminalRecovery is `{receipts:TerminalEvidence[]}`, never null as a clear signal.
TerminalEvidence has exactly module:'terminal', ownerStamp, original sessionStamp,
identityVersion(original book), version(original global config), moduleVersion,
operation, planId, digest, sessionId, profile{name,programSHA256,binding},
jobId/actor/at (all null until pinned; then all strict values). No key, executable
review, expires, dimensions or arbitrary payload. Original book<=current same
owner may read the original receipt without rebasing. No cross-process stamp map.

Exported decoder/helpers: decodeTerminalPublicJob(unary), decodeTerminalEvidence,
terminalEvidenceKey, terminalEvidenceSame, terminalReceiptJob, pinTerminalEvidence,
mergeTerminalRecovery. Immutable key includes the original owner/session/book/
config/module/op/plan/digest/session/profile tuple, **not** later pin metadata.
Merge full arrays atomically; missing records, empty arrays and null never erase
existing uncertainty. Conflicting pin/id/actor/time or immutable plan identity
fails closed. Known pin cannot regress to null. Independent original receipts
can discharge only their one exact tuple, preserving all others.

Events: recovery(fullCollection), settled(pinnedOriginalEvidence,strictFreshJob),
unauthorized(), refresh(), mutation-state(busy,unknown,reviewPresent). Execute
terminal status alone only pins evidence and starts a distinct queued dedicated
receipt; it cannot settle. Fresh receipt must match immutable tuple and every
known jobId/actor/at pin. running/unknown/error/malformed result cannot clear.
A strictly bound execute response without an adapter callback is itself evidence
of a server result (needed by injected transports); unlike a thrown error, it
may pin a record, but still cannot settle without the fresh receipt.

## Narrow established-stream callback

Optional `connectionContext():TerminalContext|null` defaults to currentContext
(conservative close). Root may return the exact original authority during **pure
reading only** as well as current; same original session/owner/book/config,
active route and formal unrestricted permission are still required. Failed,
logout, permission loss, version/owner/session change and leaving route return
null. This callback never authorizes a new HTTP action, ticket or first WS frame.

Each connection has its own `connectionEstablished=false` closure. Constructor
and onopen's first ticket frame use fresh currentContext. The ready callback
checks fresh authority again before changing that closure to true. Only then
runtime current/onData/resize may use connectionContext. No reconnect or onBinary
handler is added. A reactive scalar-key runtime watcher closes/disposes without
waiting for another frame when the retained authority fails.

A separate stable scalar-key fresh watcher aborts stale HTTP, releases its busy
state and disables fresh controls without disposing a still-authorized established
stream. Same-value state publications do not create an artificial context change.
Pending read-only evidence is untouched. Pure reading→ready may refresh status,
never mint another ticket or reconnect. Root remains responsible for narrowly
identifying pure reading rather than treating failed/unknown permission as good.
