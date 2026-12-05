# M22 root management integration

The `cloudflare` route is owner-only local management. Navigation is marked
**partial**: this is not provider connectivity, deployment, or browser acceptance.
Existing SELF Passkey access is not made owner-only.

## Root authority

- Each status, preview, execute, cancel, or receipt HTTP request enters the shared
  authentication queue independently. The raw adapter uses the original session
  and owner stamps, immutable JSON, exact namespaces, bounded strict readers,
  abort handling, and an eight-second request timeout. Root additionally checks
  wall and monotonic acceptance budgets before dispatch and after completion.
  These are acceptance/cancellation bounds, not hard CPU preemption.
- Root observes strict status and preview responses. Its bounded RAM preview
  records contain only original read-only Evidence, expiry, and scope, never
  an executable Review or an idempotency key. They are not restored as authority.
- Only the matching actual execute-dispatch hook may introduce new Evidence.
  Root recomputes eligible sources from current public service/runtime state and
  the trusted management URL port immediately before dispatch, independently of
  possibly stale component props. Preparation may save an eligible stopped
  source. Both live start and stop require the current source to be ready and
  retain the exact approved origin and Host, matching the backend boundary.
- Execute responses may pin metadata but do not settle. Root requires its own
  separately observed namespaced receipt response and current-scope proof before
  accepting the component's complete strict Job event. This proof is bound to
  the previously retained full Evidence. Arbitrary events, public Jobs,
  wrong namespaces, altered source/component/trust/module/RunID metadata, and
  empty arrays cannot clear an original record.
- Same-owner historical records remain read-only. A new current session may
  read the original receipt when original book/global versions do not exceed
  current versions; no tuple is rebased and no execute is replayed. Authority,
  route, or failed-state changes clear only ephemeral observation authority,
  not unknown evidence. Same-authority polling may retain display, not permit
  new HTTP actions.

Global configuration `review.version` and the separate tunnel module
`review.configVersion` are intentionally different counters. The real owned
launcher fixture uses global 1 and module 2. Stop RunID comes from the original
strict stop preview, not a status preparation Job or a generic Job.

## Shared boundary

Schema 28 is explicitly installed alongside 31/32/33 and previously installed
schemas. Unknown 29/30/34 and unknown operations remain closed. Cloudflared
public Jobs have a dedicated closed decoder for complete shared proof; this
never authorizes generic Job settlement. Private `cloudflared`/`Cloudflared`
State pointers remain rejected. Recovery workspaces contain only read-only
Evidence, not credentials, binary paths, native keys, Reviews, or execute keys.

## Verification scope

`tests/cloudflared-app.test.ts` runs the actual compiled App and dedicated
component through the canonical raw adapter with the owned Go launcher public
DTO fixture. It checks save-only preparation, start/stop, held fresh receipts,
source queue changes before prop delivery, unsolicited events, generic Jobs,
namespace refusal, absolute acceptance budget, explicit schemas, and owner/SELF
separation. This is mounted component plus synthetic HTTP transport verification,
not a real browser, external Cloudflare account, provider connection, or all
platforms. `not_connected` remains explicitly unverified connectivity.

Full frontend unit verification is intentionally left for the final central
combined input. Per-input gate results and source manifests are recorded outside
the repository alongside the integration evidence.
