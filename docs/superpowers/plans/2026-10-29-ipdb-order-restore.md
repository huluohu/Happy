# IP database ordered lookup and restore Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** approved persistent per-family order, truthful fallback, and safe same-object historical restore in the actual UI/API.

**Architecture:** extend Spec with ipdbPriority0–4 and keep all writes in Gateway. A dedicated ipdb_order.go owns frozen chain reads; ipdb_restore.go owns history resolution into the existing preview/execution pipeline. Vue reuses ConfigurationReview and the central uncertainty gate.

**Tech Stack:** existing pinned Go1.27.3/XDB binding, net/netip, private os.Root blobs and Vue/TypeScript; no new dependency.

**Spec:** ../specs/2026-10-29-ipdb-order-restore-design.md

## Global Constraints

- Existing full27-module scope, four molin/jize/cangqiu/yaolu themes and six keyed locales remain required.
- Isolated synthetic data/loopback only; no real credentials, global/system/network changes, remote repository or release.
- ACL/preflight/subject-session-version-expiry approvals, idempotency, persistence fence and audit remain authoritative.

## Review Focus

- A disabled duplicate slot must not change which enabled DB wins; explicit stable trace tests.
- A failed top-priority library must not be silently bypassed; restart-corruption test.
- An unauthorized lower-ranked library must not leak through no-match traces; complete-scope test.
- A restore must not revert unrelated newer services or inherit a stale approval; concurrency/other-object test.
- Changing restoration input during a pending preview must not attach an old response to new input; UI epoch and browser tests.

### Task1: Approved per-family priority and frozen ordered reads

**Files:** core types/config_validation/gateway/ipdb/service_summary; create ipdb_order.go and ipdb_order_test.go; server routes and ipdb tests.

**Interfaces:** Spec.IPDBPriority int; QueryIPDatabases(p Principal,address string)(IPDBResolution,error), with frozen version, match/hash and IPDBStep trace. PreviewIPDatabase accepts an optional single priority argument for internal compatibility; HTTP import passes explicit priority.

- [x] Write tests proving empty priority1 falls to matching priority2, first nonempty wins, all-empty produces matched=false, disabled entries skip, IPv4/6 order is separate, positive duplicate/invalid priorities reject,0 remains explicit-only, corrupt enabled DB errors, scope and resource fences apply.
- [x] Run new tests against stubs and observe missing-feature RED.
- [x] Implement minimal order/validation/immutable capture and strict POST /api/ipdb/resolve.
- [x] Run core/server tests and record GREEN.

### Task2: Historical same-object restoration through approvals

**Files:** create core ipdb_restore.go/ipdb_restore_test.go; modify gateway/types/audit/server.

**Interfaces:** PreviewIPDBRestore(p Principal,name string,version uint64)(Plan,error); Plan/Job.Operation and RestoreVersion; internal preview restore context binds current BaseVersion and historical SnapshotVersion.

- [x] RED tests: restore previous metadata/content/priority to new version without altering another current object; missing/corrupt blob, absent version, viewer/revoked scope, expiry/cancel/conflict, priority conflict, duplicate key with different restore intent, all ambiguous-save phases and restart.
- [x] Implement historical lookup, verified blob staging and bound preview; record ipdb.restore jobs/audit, recheck plan intent for idempotency conflicts.
- [x] Run tests GREEN and request independent read-only security review.

### Task3: Real GUI and end-to-end evidence

**Files:** IPDatabaseView, ConfigurationReview, App history routing, api/locales/model tests; workflow/docs.

- [x] Add meaningful stale-read/preview invalidation tests before implementing UI state changes.
- [x] Add native priority/import controls, automatic query trace and explicit historical restore selector; use existing error/focus/unknown contracts and all six keyed catalogs.
- [x] Verify synthetic real UI: two ordered DBs, no-match trace, disabled/conflict handling, historical restore/diff/query identity, stale/unknown paths and theme/locale state retention. No repeated slow file-picker retries.
- [x] Final independent review, full check.sh, targeted repeated race/fuzz, six compiles, scans/actionlint/strict UI audit, four package/checksum/SBOM checks. Commit small reviewed changes and fast-forward clean stable project; compare tracked files/binary hash. Update progress/acceptance/technical table with exact remaining scope.

Self-review: task coverage matches the authorized request; interfaces are named consistently; no new format/license claims or platform runtime claims. Execute inline with existing independent reviewer at review gates; no new permission round.

Completed core3a14fae/UI d2d8e73. Independent review and one fix pass completed; all gates/evidence are in docs/evidence/ipdb-order-restore.md. Next task is separate M05 certificate foundation; full M09 gaps remain in acceptance.md.
