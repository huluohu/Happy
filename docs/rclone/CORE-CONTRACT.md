# Owner-only core copy vertical, schema23 candidate

The independent component is now connected to core for one concrete vertical:
a private filebrowser item is copied by real rclone into an application-owned
local resource. This is not complete M26 or an enabled external AI/MCP write.
The owner-only HTTP routes and management UI are integrated for this local copy workflow.

## Trusted startup, not HTTP configuration

Call `Gateway.ConfigureRcloneComponent(ctx, RcloneInstallation)` only from
trusted startup provisioning. The installation contains BinaryPath, SHA256 and
source Provenance. It must never be accepted from an HTTP/client DTO. The
provisioned official component and exact build checksum are documented in
BOUNDARY.md. No fallback to unknown system binaries, automatic download,
credential passthrough, external backend or mount is provided.

The controller is stored on Gateway, closed/joined outside Gateway.mu, and its
initialization and preview workers participate in Gateway.Close. Roots are
private random children of the custody-checked core state directory. A schema23
private guard binds the retained directory and component SHA before dispatch.
Changing the installed component pin with existing state fails closed.

## Typed owner API contract for the parent HTTP/UI adapter

All methods take the server's current captured `Principal`, not actor/session
strings supplied by a client. A viewer, scoped owner, fabricated authority,
foreign actor or foreign approval session cannot enter the mutation path.

- `RcloneCapability(p)` returns component availability and explicit
  `CryptAvailable=false`, `CryptBlockedReason=qualified_vault_unavailable`.
  Component crypt-fixture support does not enable product credential storage.
- `PreviewRcloneCopy(ctx,p,RcloneCopyRequest)` accepts Version, exact
  filebrowser `{fileId,revision,sha256}`, optional previously successful
  same-actor DestinationID, typed Filter and bounded BytesPerSecond. No host
  path, backend URL, credential, command, shell, raw argv or binary is a field.
- `RcloneReview` contains a core review ID, operation, configuration and identity
  versions, exact source item, sealed component plan, expiry and core digest.
  The source is obtained only through current `AcquireFileAccess`,
  `DownloadItem` and verified `Download`, not by guessing a blob pathname.
  Preview staging is private, unpublished and bounded. It cannot mutate an
  already published destination; the component dry-run remains read-only.
- `CancelRcloneReview(p,reviewID)` withdraws an unexecuted same-session review.
- `ExecuteRcloneCopy(p,reviewID,key)` is the explicit approval boundary. Key is
  `k-` plus 32 lowercase hexadecimal digits. An existing actor:key returns only
  its matching original job. A consumed review never executes with a new key.
  The package Approval is constructed privately here and is not an HTTP DTO.
- `RcloneReceipt(p,coreJobID)`, `RcloneProgress(p,coreJobID)` and
  `CancelRclone(p,coreJobID)` require the current owner and original actor. Job
  IDs exposed here are core IDs; the adapter must not directly call the package.
- `RcloneResult(ctx,p,coreJobID)` serves the original owner's verified local
  destination only. Both persisted receipts must agree on the copy, and the
  destination file is reread and checked against the original exact size and
  SHA-256. Missing, changed, running or unknown results produce no file. The
  adapter never substitutes bytes from the original private source.
- `ReconcileRclone(ctx,p,coreJobID)` is a fresh authorized read-only check. It
  returns Matches/not_verified and ObservationOnly, never upgrades an unknown
  original receipt or retries an action.

The parent adapter must use its usual authenticated same-origin/CSRF checks,
strict closed JSON DTO decoding, bounded request bodies and current Principal.
It must not expose ConfigureRcloneComponent or internal manager approval types.
The UI must show source name/size/hash/revision, exact destination/filter,
expiry and explicit copy approval, then poll the core job/receipt. Cancellation
of a review and cancellation of an admitted job are different actions. Schema23
must be accepted by the merged current reader; older readers must reject it.

## Authority and persistence

The retained filebrowser Access is the original canonical captured authority.
Identity/session publication synchronously cancels its Context through existing
`invalidateFileAccessLocked`; that Context is linked directly to preview,
execution and reconcile subprocess cancellation. Runtime Check also revalidates
owner, binding, core/identity versions and expiry. The 50ms loop is additional
checking, not the only revocation mechanism. Processes are cancelled and joined.

`Journal.Claim` writes the existing core Job + actor:key + running Audit and
schema23 guard durably BEFORE the component's private pending record and BEFORE
any real copy. Independent post-copy download/check sets ResultVerified.
Private terminal evidence is fsynced before `Journal.Complete` may publish a
core terminal result and audit. An ambiguous private terminal write is reported
to core as unknown immediately, never temporarily as success. Ambiguous core
or companion writes fence execution; a failed private pending save immediately
marks the already-durable core intent unknown, never phantom running.

Startup compares retained core intents with companion receipts. Pending,
interrupted or missing companion evidence never recovers as core success, even
if the core terminal write reached disk first. Existing unknowns are never
promoted from a later local match. Source/destination resources remain available
for authorized observation; neither startup nor a key retry replays a copy.

Generic PublicState filters these private intents to the original owner actor;
other owners and viewers do not receive source filenames/hashes/resource IDs.
Audit rows contain only existing safe metadata and support the typed action.

## Verified and remaining

Focused tests use the actual current filebrowser custody implementation,
original enrolled owner/session bindings, the checksum-qualified official
rclone source build and real local bytes. They cover copy/independent check,
core audit and receipt, read-only reconcile, foreign-session rejection,
synchronous authority-context revocation plus process join, companion-claim
failure, dual-log crash window and private-state ACL projection.

Parent integration still owns actual HTTP routes, real browser/UI flows,
localization/accessibility and unified regression/release qualification. Staging
and owned resource retention is bounded by the component's resource cap; GC,
archive/export/restore of resource payloads and broader lifecycle remain open.
No production crypt credential vault, external provider/account, FUSE mount,
platform matrix, security-advisory qualification or 72-hour claim is made.
