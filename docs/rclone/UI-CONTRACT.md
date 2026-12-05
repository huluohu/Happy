# Detached Rclone UI adapter contract

`RcloneManagement.vue` is an independent single-root module view. The parent
owns App navigation, current identity, the authentication queue and unresolved
ledger. This branch does not edit App.vue or the global login/service model.

## Props and canonical adapters

- active, canManage (enrolled unrestricted owner), externallyBlocked
- sessionStamp, ownerStamp, version (configuration), identityVersion (current book)
- filesInitialized, locale (the six existing locales), jobs: unknown[]
- recoveries: RcloneRecovery[] (complete retained module records)
- request: RcloneTransport
- loadFiles(signal?): Promise<unknown>

`rcloneRequest(action,body?,signal?,onDispatch?)` and `loadRcloneFiles(signal?)`
are supplied by rclone-api.ts. Fixed actions map to `/api/rclone/` routes. They
reuse managementHeaders/fileManagementRequest and the existing strict JSON
parser; no alternate session storage, cookie access or credential source exists.
Execute refuses to dispatch without onDispatch. The parent should wrap EACH
individual request/loadFiles in its original authenticationTransaction, forwarding
all four request arguments inside that action. Do not wrap a whole background
job and do not add a nested queue in the component. onDispatch runs only after
payload validation and cancellation checks, immediately before native fetch.
A queued action cancelled by route/session/scope changes creates no receipt.

## Evidence and exact settlement

RcloneRecovery contains:

- module='rclone', operation='rclone.copy_private_file'
- planId (core review), digest, original configuration version
- ownerStamp and original identityVersion >=1, optional sealed actor
- componentPlanId, componentDigest
- file {id,name,bytes,sha256,revision,trashed:false}
- destinationId and jobId|null

It contains NO execution key, executable Review, backend credentials or host
paths. Current-scope Review lives only in the component's preview epoch and is
destroyed on route/session/configuration/identity changes. Historical browsing
uses a distinct RcloneReadContext with no invented original identityVersion and
never adds it to the unresolved ledger.

Events:

- unresolved(RcloneRecovery[]): full module array for retain/add/discovery only
- settled(original RcloneRecovery, strict expected-matched RcloneJob): proof for
  clearing exactly that original row, not a blanket module clear
- mutation-state(pending,unknown,awaiting), refresh, open-files
- unauthorized({session,owner,identity}): only the captured still-current scope

The parent must preserve complete records and must NOT interpret an empty array
as clearing evidence. Central receipt proof should recheck the full common tuple
and current owner using `rcloneReceiptDecoder(original)` before removing a row.
`decodeRcloneReceiptJob(value,expected?)` is also exported, returning null on any
closed-schema or expected-source/component mismatch.

Public jobs can only discover a UNIQUE strict matching jobId. Duplicate/conflict
candidates fail closed. Public state never supplies settled proof or promotes an
unknown. Even a fast execute success is followed by a fresh current-owner
`/receipt` read before settlement. Source/destination/component/core tuple and
optional actor must match. Read-only `/reconcile` equality never settles or
rewrites an original unknown. There is no automatic retry of execute.

## Canonical presentation and safety

The view uses existing ApprovalReview, native form controls, root semantic
tokens/system typography and document scroll. No new palette, modal, toast or
scrollbar owner exists. Invalid fields are associated with their error, focus
returns only after busy clears and only without intervening focus intent. An
in-flight submission cannot display success before a qualified terminal receipt.
Progress is indeterminate with actual observed bytes, never a fabricated percent.

The copy form optionally sends a whole-number per-copy rate from 1 to
1,073,741,824 bytes per second. Blank omits the field and adds no per-copy
limit. The review must return the exact submitted limit and shows it before
explicit approval. Cancel an open review before editing the rate. A changed draft never
changes an admitted receipt. This remains an owned local copy, not a new
destination or sync mode.

Private file metadata is loaded through the existing strict file protocol. Names
from generic job history are shown only after the current owner's private-file
catalog proves source ownership; stale other-owner rows are not displayed.
Locale changes preserve drafts and never make requests or approve actions.
External providers, FUSE/mount and product crypt-vault credentials stay visibly
unavailable. No password or BinaryPath input is rendered or accepted by HTTP.

Focused tests compile/mount the actual Vue and shared ApprovalReview, exercise
all six locale labels/drafts, scoped cancellation/late replies, pending state,
unknown non-replay, unique discovery, fresh-owner settlement, complete arrays,
transport bounds and queued-before-dispatch cancellation. These are mounted
component tests, not browser/geometry/accessibility certification. The parent
still owns actual App mounting, browser journeys, combined theme/localization
qualification and release acceptance.
