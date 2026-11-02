# M08 Web access metadata and bounded retention

Baseline: a2f8160. Authorized local development only; synthetic owned data. Production TLS providers remain closed; no deployment, upload, real browsing data or old-service changes.

## Contract
Collection is OFF by default. Explicit owner preview/approve activates allowlisted metadata only: opaque event ID, service, method enum, status, UTC timestamp and bounded duration. Never persist request URL/path/query, host, address, headers, body or user identity. Unmatched/shared-listener requests with no selected owner are omitted. Capture is nonblocking through a 128-slot queue; overload drops are visible to full owners. Disabled/changed policies invalidate queued events.

Keep a separate bounded atomic snapshot beside state.json, using the same private data directory, no extra mount. Physical compaction rotates out expired/oldest records (not archive files); configurable 1–168 hours and 16–4096 events, default 24h/1024. Batch persistence and bounded file size; corruption/unsafe custody or uncertain writes stop collection and policy writes, preserve data, expose a generic status. No reset/delete endpoint. Existing audit logs are not pruned. Abrupt process loss can lose queued events, explicitly reported as non-durable until flush. Queries exclude expired records even before maintenance persists compaction.

Policy version independent from config version. Preview binds subject, session, identity/config/policy versions and expiry. Execute single approval with idempotent key; receipts and policy audit stored atomically with policy. Unknown writes block retries until reopen/check, never treat a record as authorization. Owner-only policy/status, object-scoped event queries, encrypted purpose-bound snapshot cursor expiring in 10min and invalidated on pruning/restart or ACL changes.

API: GET /api/access-log/policy -> {version,policy:{enabled,retentionHours,maxEntries},status:"ready"|"blocked",dropped,retained}; POST /api/access-log/query {cursor?,limit?,service?,method?,statusClass?,from?,until?} -> {cursor,entries:[{id,service,method,status,at,durationMs}],nextCursor?,snapshotAt}; POST /api/access-log/preview {version,policy} -> {id,version,configVersion,before,after,expires}; POST /api/access-log/execute {planId,key} -> {id,planId,status:"succeeded"|"unknown",version}; POST /api/access-log/cancel {planId}; POST /api/access-log/receipt {planId,key}. Error codes access_log_* plus existing forbidden/approval_binding/plan_expired/config_conflict.

## Tasks
1. TDD bounded store: default off, safe private storage, redaction allowlist, rotation/time/cap, close/reopen, corrupt/uncertain writes, queue overflow.
2. TDD gateway policy, receipts, ACL and opaque stable pagination; capture real HTTP proxy/static/redirect without breaking streaming or WS.
3. TDD server routes and history UI, six locales/shared four-theme components, preview/cancel/execute/unknown handling; synthetic real browser workflow.
4. Independent review, final gates and clean-container verification when available; update M08 and overall progress without claiming module complete.

## Review focus
Unsafe path/hardlink/symlink, incorrect zero/default policy, accidental raw metadata persistence, queue races/stale policy, restart promoting stale approval, cross-scope/cursor leakage, WS/stream compatibility, unknown-write replay and pruning semantics.

## Ledger
Preflight: store/API and frontend share the API contract above. Rotation is bounded snapshot compaction, not archival segmentation; capacity is current qualification, not final product ceiling. Retention edits can prune only this opt-in store and require explicit review.

Task1–3 complete: synthetic store/gateway/server RED→GREEN, independently reviewed fixes, real browser full flow and102frontend full checks. Full uncached race passed core253.314s/server22.168s;10repeat logs4.764s/server1.426s. Stable receipt binding deliberately identifies current subject/credential generation for read-only evidence across sessions; live approval remains exact-session memory-only. Rotation is physical bounded snapshot compaction without archival segments. Task4 clean container verification is still pending. No runtime flag/real-data setting changed.

Task4 complete: bb421b7 clean-source fullARM64 Dockerfile and ownedCompose access-log/private-network/host127 regression passed, temporary resources cleaned. Final evidence results.md/README updated. No remaining Important review item; architecture/throughput/OS/platform qualifications explicitly retained. No runtime implementation deviation from privacy/approval/data-boundary contract.
