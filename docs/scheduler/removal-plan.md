# Disabled Schedule Removal Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. This is a proposed contract, not authorization to edit product before coordinator review.

**Goal:** Let the owner reclaim one of the 32 schedule-definition slots by explicitly removing a disabled, settled plan without erasing execution/receipt evidence or reusing its authority.

**Architecture:** Add a typed removal review/execute/receipt flow on the existing scheduler companion store. One atomic companion snapshot removes the definition and appends a removal receipt; it never edits the main configuration or launches work. Preserve legacy record identity and give new schedule incarnations unique IDs after format promotion.

**Tech Stack:** Existing Go scheduler/privateSnapshot, strict HTTP JSON, Vue/TypeScript and six locales. No dependencies.

**Spec:** This document's frozen-contract section is the proposed spec. Baseline inspected: fb76ef9e8a55c507aded51148efcaedad6996e78. Coordinator must approve it before implementation.

## Global Constraints

- No mainline edits during design; no user data deletion. Tests use owned fixtures only.
- No Docker/provider/browser/platform claim, no new task type/shell or effectful background authority.
- Preserve 32 definitions, 4 active workers, 64 pending reviews, 128 run records, 64 receipts and 2 MiB companion-file limit. Removal cannot truncate history, reset record counters or increase any limit.
- Preserve owner/epoch/AuthVersion/session approval binding and existing 2-minute preview expiry; each new review additionally binds current item incarnation and revision.
- Preserve unknown fencing, original test assertions and race/timeout bounds. No full-Go or 128-transition rerun.
- Exclude explicitly blocked ACME Gateway, WebDAV If, FRP and packaging review objects.

## Why reclaiming 32 is not resetting a lifetime security allowance

scheduler_gateway.go checks len(Items), while overwriting an existing name is already unbounded over time. Grants are carried by live items; active workers and pending reviews have separate limits. scheduler_store.go already retains rolling 128 non-running historical runs and 64 receipts. There is no lifetime creation counter, one-time nonce budget, irreversible network capacity or total-grant ledger associated with the 32 count. Therefore evidence supports a simultaneous definition/grant cap, not a lifetime allotment. Removal requires no active worker/durable running record and destroys one disabled grant, never transfers it. It neither clears nor refreshes any unresolved execution state; ordinary rolling 128-run/64-receipt retention remains, not unlimited history preservation. If implementation finds another lifetime counter or authority consumer, stop and revise, do not silently reset it.

## Frozen contract proposed for approval

### Incarnation identity and format

- Scheduler private schema 3, promoted only by the first successful removal. Main config schema unchanged. All writes after promotion remain 3, even with no Cron or no items. Preview/cancel/read do not promote or write.
- Add optional `instanceId` to item, run and save-receipt records. For schema 1/2 these fields must be absent. Existing records keep absence on promotion: they are explicitly labelled legacy history without a proven incarnation ID. A `(legacy, name)` UI group is only a display grouping, not a claimed historical revision/ownership proof. Do NOT infer historical identity from today's item revision.
- In schema 3, every newly CREATED definition gets one fresh 48-lowerhex NewID, copied to its new runs and save receipts; updates preserve it. Old legacy definitions continue with no ID, including their later runs. Removing and recreating a legacy name produces a new nonlegacy ID. Subsequent recreations always get new IDs.
- Removal evidence contains explicit `instanceId: null` for legacy, or the exact ID for new items, plus name and revision. API/UI treats legacy identity as a separate, clearly labelled identity, never attaches its history to a same-name nonlegacy item.
- Old schema1/2 files remain readable without rewriting. Existing old receipt shapes retain legacy meaning. Old product rejects schema3 on open; UI warning states backup/restore requires the matching new release, never downgrade/rewrite. Schema3 validators reject malformed IDs, save/removal mixed records and impossible operation references.
- Do not change public save-plan fields gratuitously. Add instance identity to list/run DTOs and introduce separate typed removal DTOs. Old frontend incompatible fields must fail strict decoding rather than misrepresent deletion as a save.

### Removal admission and transaction

`PreviewScheduleRemoval(p, request)` consumes `{version,name,revision,instanceId}` with instanceId mandatory nullable; authenticate owner before resolving item or detailed validation. Require store not blocked/closed; item exists, exact identity/revision match, Enabled=false, Condition=disabled, no NextAt, no active worker for this name and no currently retained durable running/unknown run for this incarnation. A currently retained unknown legacy run blocks removal of the legacy item, not an independently recreated nonlegacy identity. A blocked enabled item must first use existing explicit disable flow; removal does not resolve its underlying failure.

Removal admission must NOT call validateScheduleLocked: a disabled settled definition whose referenced service has since disappeared remains removable. It still enforces full owner/incarnation/version and active/unknown barriers; this feature does not implicitly disable an enabled orphan.

Review contains ID, operation=`remove`, store version, main ConfigVersion, full Before spec, instanceId, item revision, expiry and private existing principal binding. Count all live save and removal previews together against the existing 64 cap; prune both expired registries before admission. Separate private typed registry is acceptable, but not an extra 64 quota.

`ExecuteScheduleRemoval(p,planId,key)` first checks same original-authority idempotent receipt, then fresh principal binding/expiry/current companion and config version, exact item identity/revision and all removal admission conditions. Valid execution under existing g.mu constructs next=clone, increments companion Version exactly once, deletes only that Items entry, appends typed removal receipt preserving Before spec/instance/revision, promotes schema3, and saves one atomic snapshot. No background cancel-and-forget removal: any active worker means rejection. No mutation of main ConfigVersion, scheduler run history, service/runtime or old grant records inside existing receipts.

At persisted version `1<<60`, reject every mutating schedule save/removal before write; never wrap/reset it. Read-only receipt retrieval remains allowed. Inspection found the old save path increments at scheduler_gateway.go without a ceiling check, while only disk-load validation checks the ceiling. Add a dedicated RED proving max-version ordinary save currently produces an unreadable next version, then fix this directly related lifecycle defect alongside removal. Do not lower/change the stored-format bound or silently reset it. Public number decoding remains strict and no broader numeric acceptance is introduced by this feature.

Receipt uses `{id,planId,operation:'remove',name,instanceId,revision,status,version}`. Both operations share the existing original-owner binding/key collision space: a key used for another plan or operation is invalid, not reusable. A save endpoint cannot replay a removal as a successful save, and vice versa. An existing same-plan removal receipt returns historical outcome ONLY, never removes a newly recreated name.

On any snapshot error, delete consumed RAM review, mark companion blocked as today and expose `unknown` only through the bound removal recovery path. Cancel workers as existing write failure policy requires, but never report success or reopen automatically. Failure-before-rename and durable-rename/ACK-loss tests distinguish actual reopened disk: old definition remains in the former, removed definition + receipt in the latter. Reopening does not restore RAM review/approval. Missing receipt is NOT evidence no removal occurred; no automatic retry, force-clear or history deletion.

Old review replay is denied by monotonic version/revision/instance binding. An old successful receipt may remain readable after name reuse; an evicted receipt cannot recreate a RAM plan, so execute fails closed. No permanent tombstone map is needed to prevent name resurrection: monotonic store versions + fresh nonlegacy instance ID + process-local one-use reviews provide the boundary; historical identity remains in bounded existing evidence. Do not garbage collect evidence because the definition was removed.

### Public HTTP and UI

Add `/api/schedules/remove-preview`, `/remove-execute`, `/remove-cancel`, `/remove-receipt` with existing Host/Origin/auth/tracked-session behavior. Exact JSON keys and primitive types, no duplicates/case aliases/mixed branches/null except explicit legacy instanceId. Confirm=true is mandatory for execution; omit it for receipt lookup. Public error codes distinguish not removable/conflict/missing without revealing another owner's item before authentication.

ScheduleView adds Remove only for eligible disabled items, a dedicated review naming exact definition/incarnation/revision and explaining retained history/new format. Approval sends one key; duplicate clicks do not create new operations. Route/session/owner changes invalidate review. Unknown/response loss preserves original recovery tuple, only queries original receipt and never recreates/retries. History labels legacy or new incarnation and does not link an old same-name run as belonging to the current item. Preserve focus on cancel and after removed row disappears; six locales + existing accessibility/style guidance.

## Review Focus

1. Same-name recreation must never inherit removed authority or old history ownership: test both legacy->new and new->new.
2. Old save/removal approvals and cross-operation keys must not remove or mutate replacement definitions: test before/after receipt retention eviction and restart.
3. Disable returns before an already-running worker necessarily finishes: reject removal until both RAM active and durable running states settle; test real barrier.
4. Snapshot ACK loss cannot become success or a new empty catalog: test both native persistence sides and original receipt recovery.
5. Preview quota and old binary compatibility must not be bypassed: mixed 64 reviews, schema3 monotonicity and old-reader rejection tests.

## Task 1 — Format and core transaction (one author)

Files: scheduler_store.go, scheduler_gateway.go, scheduler.go; new scheduler_removal.go, scheduler_removal_test.go, scheduler_removal_store_test.go. No unrelated Gateway or protocol edits.

- [ ] RED: format1/2 roundtrip identity preserved; schema3 new/legacy incarnation classification; rejection of mixed/malformed evidence; monotonic3 after empty/interval-only state; old schema reader rejects3.
- [ ] RED: disabled settled orphan (referenced service missing) remains removable, while enabled/active/unknown orphan remains rejected.
- [ ] RED: 32 disabled definitions rejects new name; removal frees exactly one slot; same name recreated gets distinct identity; full history/old receipts unchanged except ordinary preexisting rolling retention.
- [ ] RED: original-authority/expiry/version/revision/incarnation and cross-operation key controls; old save and removal replay after recreation/receipt eviction/restart; numeric boundary zero writes.
- [ ] RED: active worker and durable running/unknown barrier; disable then removal cannot race unfinished callback into replacement; no private store clear on errors.
- [ ] Implement exact contract; extend save/read/run projection only as necessary to carry stable identity. Run the named focused roots under unchanged race90s and independent review; commit frozen core contract.

## Task 2 — Strict HTTP and UI (separate ownership after DTO freeze)

Files: internal/server/schedules.go + schedules_removal_test.go; web/src/schedule-model.ts, existing schedule transport owner in ScheduleView.vue, ScheduleView.vue, six locale owner files; dedicated model/mounted tests. Coordinate shared router dispatch in server.go centrally.

- [ ] RED: real issued-owner HTTP save32/remove/recreate, auth precedence, strict union, confirmation, stale/duplicate requests, response-loss receipt, restart legacy/new DTO decoding.
- [ ] RED: mounted removal review/cancel/focus, double click, stale navigation/session, unknown recovery, replaced-name history labels and quota availability.
- [ ] Implement, run focused tests/type/lint/format/build and appropriate premium audit. No automatic initialization of a new format from UI.

## Task 3 — Independent acceptance and native public flow

- [ ] Independent reviewer binds exact frozen product/test hashes, adds adversarial identity/replay/persistence tests without changing product or original assertions.
- [ ] Build exact accepted binary with shared resource lock and existing compiler budget; synthetic formal account via controlling TTY, actual public HTTP: fill32, create attempt rejected, remove disabled item, new-name creation, same-name recreation, old receipt lookup, restart and unchanged new incarnation/history. No backend internal mutation in native proof.
- [ ] For actual failure windows use independent native store fixtures, not uncontrolled killing of user data. Keep original RED and all qualified limits.
- [ ] Integrate only reviewed source; self-contained checkpoint and actual retrieval verification. Report feature qualification, not complete M06/full product or Docker acceptance.

## Self-review and remaining decision

This is feasible but not a three-line deletion: stable incarnation/history and cross-operation replay protections are prerequisites. Core/DTO contract must land before parallel UI implementation. No product has been changed by this design task. Coordinator should reject/reduce scope if this full lifecycle cannot be implemented and independently verified within the delivery window; do not ship bare map deletion as the fallback.

Coordinator ruling: unknown blocking covers currently retained evidence only. Existing 128-run non-running retention remains unchanged. Removal itself never appends a run or prunes runs; it cannot clear store.blocked or RAM write-unknown fences. Natural independent-task retention eviction does not resurrect old approvals. No permanent unknown fence is claimed.
