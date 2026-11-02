# M02 SNI Certificate-set Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans inline. User selected serial native implementation; no parallel implementers. One sequential read-only reviewer at gate.

**Goal:** Complete a real operator workflow for explicit exact-domain certificates on one HTTPS/WSS listener, preserving atomic approval, failure/restart safety.

**Architecture:** Existing policy rows form an atomic listener group under Schema5. One immutable runtime pointer selects the exact SNI policy. Existing protected RAM source/typed operation and canonical UI remain owners.

**Tech Stack:** Project Go1.27.3 stdlib crypto/tls/x509/net/http, Vue3/TypeScript, current tests/Playwright/owned ARM64 Docker.

**Spec:** docs/superpowers/specs/2026-11-02-m02-sni-design.md

## Global Constraints

- Only M02 active; M05 necessary dependency, M04 stash/backup untouched.
- Synthetic one-hour keys only; no real credential/factor/trust/public/old-service change or upload/push/package.
- Explicit exact host mapping, no default/wildcard fallback; no SNI/Host mismatch or legacy single-field loss of a multi-set.
- Complete set atomic; approval binds current actor/session/identity/config/all siblings and expires2minutes.
- Existing four themes/six locales/canonical controls; no production persistent source claim.

## Review Focus

- Two valid overlapping SAN certificates must not create ambiguous or implicit precedence.
- Source/cert expiry during saves must preserve the whole confirmed old set and receipt correctness.
- A stopped/unknown/restarted group must never reuse approval or fall back to HTTP/another certificate.
- Config/identity/owner/navigation changes and late file/receipt responses must not overwrite another row/session.
- Legacy state/client edits must not downgrade Schema5 or erase sibling certificate bindings.

### Task1 — Atomic schema/group contract and actual SNI

Files: frontend_tls_group.go/tests(new); frontend_tls_state/operation/runtime/spec.go, shared_http.go; store/identity_state/local_identity*/recovery_inspection.go. Keep source ownership unchanged.

- [x] Write failing group tests: exact/disjoint/all-rule coverage, duplicate/unused/ambiguous, wrong/expired/foreign/disabled source, Schema4→5/invalid5/no downgrade, legacy multi-write refusal.
- [x] Run targeted race RED.
- [x] Implement `frontendPoliciesLocked(listen) []frontendTLSPolicy`, `putFrontendPolicies`, complete draft/review set, canonical rows; operation loops all sources through same3saves and one publish.
- [x] Real owned TLS/WSS tests for two distinct identities, unknown/empty SNI and SNI/Host fronting/no-contact refusal, rotation/missing source/stop/restart/fault/idempotence and sibling independence.
- [x] Run GREEN and commit backend checkpoint; no closure claim before UI/container.

### Task2 — Real complete GUI

Files: FrontendTLSView.vue/frontend-tls-model.ts/tests, locales.ts, existing browser harness; DESIGN/UX named variant.

- [x] Read current shared design owners. TDD detached set payload/recovery/receipt and delayed per-row stage/read tests.
- [x] Native bounded rows for certificate/hosts/file/stage, complete before/after group review, load/add/remove and precise errors/focus. Unknown restores read-only; no raw material in RAM recovery/browser storage.
- [x] Run full UI gates; real browser two-domain HTTPS/WSS from create/import through cancel/approve/update/failure/unknown/reauth/stop/restart/fresh import,24preferences/narrow.
- [x] Commit GUI and actual browser evidence.

### Task3 — Qualification/CI/ledger

Files: owned network fixture and frontend TLS container helper, workflow/ci docs, evidence and full module ledger.

- [x] Extend only existing owned container test for two-domain actual TLS/WSS, source denial/fronting/unknown SNI/rotation/restart and raw persisted no-private-key check; no additional published port.
- [x] Sequential read-only review; TDD fix findings, final source full gates/matrix/scans/design audit.
- [x] Commit final runtime, fresh git-archive full Docker build and actual lifecycle; confirm own cleanup only.
- [x] Update accurate M02 partial matrix/next mixed-mode design boundary; no other-module development or external material.

Self-review: complete atomic set, protocol, GUI and container form one bounded closure; mixed mode remains a separate subsequent M02 closure after this passes. Native execution was explicitly selected by existing user direction, so no repeated plan-start confirmation.

Platform constraint: read docs/platform-installation-matrix.md. Current SNI must stay independent of Docker paths/UIDs/networks and use the configured state path/OS abstractions; missing platform protection/entropy/time/source must refuse safely. NAS/soft-router install/service/upgrade/uninstall/data retention and CPU/OS/libc/low-resource qualification remain required, not declared supported by compilation or Docker. No parallel device packaging or real device action.
