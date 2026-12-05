# Detached M22 UI design and integration contract

Baseline central ade7e397fd619ea8e051fe094ad19c8f0bb11135. Backend protocol f18df5d plus separately reviewed capability projection. Existing four-theme/native controls, inline ApprovalReview and owner recovery ledger remain canonical. No App.vue/shared api.ts/schema write in this lane.

## Approach

Use one named management component with a preparation form, bounded16-row prepared inventory, separate explicit live start/stop reviews, and an original-receipt panel. A generic CLI editor or one toggle combining prepare/start is rejected: native paths/credentials must never enter UI and save-only preparation must not imply publication. No new visual primitive/theme/token.

## Inputs and effects

Props: locale, active, canManage, externallyBlocked, context{sessionStamp,ownerStamp,identityVersion,configVersion}, currentContext():Context|null, authorityContext():Context|null, eligible sources derived from current public State, recovery collection, typed transport. currentContext authorizes only a fresh exact issued owner for each queued HTTP operation. authorityContext may preserve the SAME original authority during read refresh only; full tuple/route/permission failure independently clears private inventory/review and invalidates late responses. Neither callback substitutes for server authorization. Do not feed this component's own busy/unknown back as external authority loss.

Transport(action,body,context,signal?,onDispatch?) has only status and prepare/live preview/execute/cancel/receipt. Each request separately uses root origin-wide authenticationTransaction; never wrap the entire user approval flow. Snapshot headers and serialized body before the synchronous actual-dispatch hook. No redirect, arbitrary path/body passthrough, binary path, credential, CA bytes or shell arguments. Root suppresses old-context401.

Source is a native select from actual authorized HTTP services; origin is read-only literal loopback plus exact business Host, not a user URL. Prepare request carries only name/globalVersion/sourceService/tunnelID/hostname. Core constructs and seals the origin. Live review is separate; stop displays exact original RunID/start Job. Preparation always says no process started. Start success says process created, connectivity unverified. Runtime not_connected never means connected.

## Uncertainty

Only actual execute dispatch publishes complete original read-only evidence. Local/queued refusal publishes nothing. Execute result may pin strict Job id/actor/time but never settles; immediately request the matching dedicated fresh original receipt. Only exact receipt success emits settled(originalEvidence,strictJob) for one tuple. Error/unknown/malformed/late/conflicting receipt never clears or replays execution. There is no M17 pre-claim rejection exception here.

Recovery is a bounded full array of source-bound immutable original tuples, with nullable Job pin. No execution key, executable Review, password, credential, expires, native path or raw provider response. Incoming null/empty/missing records cannot clear unknown; exact settled proof removes only its original tuple and keeps all others. Same-owner new session/book may read original evidence without rebasing old context; other owner/process must not claim it by username or actor. Generic Jobs/list/status never settle.

## Canonical UI map and qualification

Native selects/text inputs and shared ApprovalReview; existing locale/type/spacing/focus/message owners and global scrollbars. Preparation fields preserve harmless drafts through locale/theme; authority/resource edits invalidate review; first invalid field receives focus. Cancel restores launching control after busy clears. Lists are bounded by backend16; no invented pagination/search owner. Six existing locales; technical identifiers stay exact. Existing surfaces and document scrolling, no new colors or modal.

TDD: actual Go public wire golden→strict DTO/API; then compiled mounted preparation/confirmation/dispatch/receipt/lost-response/multiunknown/version/logout/late401 and source-binding tests. Owned launcher only for fixture generation, never real provider Start. No claim of provider connection, real browser/IME/AX/hardware/Docker/non-Linux qualification or completed M22 before central App and remaining gates.

## Frozen integration API

`CloudflaredManagement.vue` receives these exact typed props:

```ts
locale: Locale;
active: boolean;
canManage: boolean;
externallyBlocked: boolean;
context: CloudflaredContext;
currentContext: () => CloudflaredContext | null;
authorityContext: () => CloudflaredContext | null;
sources: CloudflaredSource[];
recoveries: CloudflaredEvidence[];
transport: CloudflaredTransport;
```

`CloudflaredTransport` is `(action, body, context, signal?, onDispatch?) => Promise<unknown>`. The raw implementation is exported as `cloudflaredRequest` from `cloudflared-api.ts`. Wrap every call separately in root's existing authentication queue. At actual dispatch, validate the captured route/workspace ticket/session/owner/book/global version, current source eligibility and module-specific write gate, then call the supplied hook synchronously immediately before the raw helper sends. Preserve the five arguments. Do not queue an entire approval flow or feed this component's own pending/unknown back as an external lock. Root may retain same-authority private display through reading via `authorityContext`; `currentContext` stays fresh-only, including recovery reads. A root state/source change must be checked at dispatch even before Vue delivers new source props.

`cloudflaredSourceOptions(state.services, state.runtime, managementPort)` returns only exact approved literal-loopback HTTP candidates, deriving their read-only origin and business Host. Each source includes `ready`; preparation is save-only and may be prepared before listening, but start requires the exact source currently listening. Root must derive this list only from a fresh authenticated public State, not accept arbitrary URL text. `managementPort` is the trusted current management endpoint port (explicit URL port, otherwise 443/80 as appropriate), not an invented State field. Core independently checks the native management listener/source boundary; public endpoint port projection cannot replace that check. The helper's parameter shape is exported by TypeScript and tested against canonical service inputs.

Events: `unresolved(evidence[])` is a full, detached, bounded merge input; missing/null/empty never authorizes removal. `settled(originalPinnedEvidence, fullStrictCloudflaredJob)` proves one successful fresh original receipt, not an executable outcome response. `refresh()` requests public state refresh. `unauthorized(capturedContext)` is subject to root's current-context check. `mutation-state(pending, unknown, awaiting)` uses precisely that order; actual dispatch removes the executable review and enters unknown before awaiting the response.

Root must recognize and preserve each original Evidence in the corresponding actual-dispatch request context. A settled event cannot introduce or rebuild an Evidence that root did not recognize. Compare against root's stored immutable `cloudflaredEvidenceKey(original)`, original owner stamp and full original source definition, component SHA, trust SHA, M22 module sequence and stop RunID. Then decode the **full closed Job** with `cloudflaredReceiptDecoder(original)` (or throwing `cloudflaredReceiptJob`). Check all original opaque digest/plan/op/name/global version fields and any known id/actor/time pin; clear only that exact record. There is no wrapper/before/moduleVersion field in the HTTP Job wire: the original source/component/module sequence/RunID binding lives in the recognized Evidence, not an invented receipt field. Never infer it from generic public Jobs, a username, another namespace's receipt or an arbitrary event. Do not rebase an old capsule onto a new process/owner. Same-owner later issued session/book only gains read-only original-receipt access.

Version names are deliberately different: Go `review.version` is the **global configuration version**, and remains the shared ApprovalReview `version` prop. Go `review.configVersion` is the **Cloudflared module sequence**, displayed separately as “Tunnel configuration version”. Genuine start/stop golden values are respectively 1 and 2; their equality must not be assumed.


Delayed preview/cancel focus is subject to a component-local user focus lease captured at request begin. Any intervening non-body focusin invalidates that lease, including focus outside this module. This does not invalidate the HTTP operation itself or discard its review/receipt. Ordinary first-invalid-field focus and cancellation restoration still occur when the lease remains valid; late responses cannot reclaim a focus the user has moved.
