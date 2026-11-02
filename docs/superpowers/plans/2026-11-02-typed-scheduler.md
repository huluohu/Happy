# Typed built-in scheduling Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans. Steps use checkbox syntax.

**Goal:** Complete an actual safe local service-status scheduling user flow, not a simulation or OS timer.
**Architecture:** Embedded Go timer/typed runner, same-volume bounded atomic snapshot, exact-session approvals and narrow expiring durable read-only grants; Vue editor/history share existing controls/recovery.
**Tech Stack:** Go1.27.3 standard time/tzdata/context/os.Root; existing Vue/TypeScript, no cron/shell dependency.
**Spec:** docs/superpowers/specs/2026-11-02-typed-scheduler-design.md

## Global Constraints

- Baseline ee8cf25, default off, only actual `service_status` passive internal read.
-32tasks/128runs/64receipts/2MiB;10–86400second interval or IANA dailyHH:MM;5second grace/timeout;4global active; no retry/catch-up; grant≤7days.
- Only isolated synthetic accounts/requests/data, no user timers/services/credentials or real system/network changes; no upload/push/deploy/old-service operations.
- Existing four themes/six locales/canonical interactions, complete27module ledger, Windows logs blocked and historicalOS43High retained.

## Review Focus

- DST gap/fold and backwards/forward clocks cannot duplicate occurrence or storm replay.
- Crash between durable running intent and completion never replays; stale grants/old sessions/old revisions cannot regain execution.
- Lock order/cancel/close cannot deadlock or publish stale outcome while disabled/reconfigured.
- Snapshot corruption/uncertain persistence blocks dispatcher as well as policy writes and preserves evidence.
- Scope/async unknown key cannot leak across principals or disappear after same-owner login.

### Task1 — Time calculation, bounded durable state and lifecycle
Files: new internal/core/schedule_time.go, scheduler_store.go, scheduler.go and *_test.go; optional private_snapshot.go extraction, existing access_log_store.go regression.
Interfaces: API spec types fixed in linked spec. `nextSchedule(ScheduleTiming,after time.Time)(time.Time,error)`; `g.scheduleTick(now time.Time,startup bool)` persists claim-before-dispatch; production runner ONLY g service runtime snapshot. Gateway Open/Close owns worker/cancel/join.
- [ ] Write failing time tests: exact10s bounds, NewYork spring2:30skip/fall1:30once, non-hour shifts/LordHowe/UTC, invalidLocal/zone/modes/extra fields.
- [ ] Run targeted test -> expected missing function/behavior.
- [ ] Implement timezone bounds mapping, fixedUTC interval and strict validation.
- [ ] Write failing storage/lifecycle tests: bounded file, external damage, owner/expiry/revocation, duplicate/overlap/global4, cancellation, missed/startup/unknown and no replay, current-revision result.
- [ ] Implement atomic intents and fixed typed read runner; test fault windows and races with owned data only.
- [ ] Run scheduler+existingaccess-log focusedrace; expect exit0; commit after useful integrated slice.

### Task2 — Gateway/API and actual UI
Files: scheduler_gateway.go, internal/server/schedules.go +tests, server.go capability/routes; web ScheduleView/model/tests, locales/api/App/navigation, DESIGN/UX.
Interfaces: exact methods/routes/spec/receipt from design; typed ApprovalReview + per-owner RAM unknown context, live fullowner required for editor; query scope every request.
- [ ] Write failing preview/execute/cancel/key/restart/version/session/scope/API strict tests, then implement gateway/API.
- [ ] Frontend TDD model time conversion/readonly restored unknown/matching receipts/reset; implement actual editor/list/run table, no placeholder actions.
- [ ] Actual browser create real service→disabled task→preview/cancel/approve enable→actual scheduled run→edit/stop→restart/scoped viewer/errors/24preferences/keyboard/unknown relogin.
- [ ] Run102+ frontend suite and applicable Go tests, inspect browser screenshot; commit slice after checks.

### Task3 — Independent review/final qualification
- [ ] Fresh review Go/security and UI, reproduce substantive findings RED→GREEN and complete final gate.
- [ ] check.sh full race/lint/TS/build;10repeat scheduler;6compile targets, scanner/actionlint/modules/npm and strict official premium.
- [ ] Exact clean-sourceARM64Dockerfile/ownedCompose typed schedule execution/restart/disable plus previous networking/logging regression, cleanup only own resources.
- [ ] Update complete ledger/countM06partial and actual evidence; no package delivery. Final report source/checkpoint, true qualification/risks and next priority.

## Ledger
Spec/plan self-review: time/state/API/UI boundaries align; read-only production task, not probing; no generic runner registry or persisted dangerous permission. Normal implementation already authorized by parent/user; routine design approval not re-requested. First task is actual minimum vertical slice; all cron/event/mutating/retry module capabilities remain planned, not removed.

Tasks1–2 complete: exact APIs/real status runner/defaultoff, DST timing/atomicintents/limits/revocation/timeout/cancel/Close/restart,113frontend and actual browser flow. Independent findings fixed RED→GREEN, full Go race core265.271s/server22.974s,10repeatcore115.542s/server7.542s. Task3final clean-source container/audit pending. Ledger rulings: timezone library not needed (standardzonebounds+embeddedtzdata); immutable run intentions kept while terminal history compacts; grantread rechecks under actualread lock; disabled tasks can retain past expiry to allow stopping, untouched UI expiry never truncates. These restrict unsafe behavior without removing remaining full-module scope.

Task3 complete: runtime1b0e74e cleanARM64Dockerfile/realownedCompose scheduler+network+logging regression exit0; officialexactclean-source strictaudit0. Self-owned containers/network/volume cleaned, no material delivery or realservice changes. All Important review findings reproduced/fixed and fullfinalchecks green; qualification gaps retained in results.md. No remaining implementation blocker for this bounded partial M06slice.
