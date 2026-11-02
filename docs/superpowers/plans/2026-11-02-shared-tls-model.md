# Synthetic shared listener TLS model implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Native implementation, one fresh independent review.

**Goal:** Verify atomic all-rule TLS binding and failure/old-reader semantics without opening TLS listeners.
**Architecture:** Typed purpose on existing reference transaction, optional synthetic candidate/coordinator, core-owned in-memory model registry and bounded borrowed handles. Fresh journal required; restart recovery remains metadata-only.
**Tech Stack:** Existing Go1.27.3 Gateway, crypto pairing/public cert checks, standard synchronization; no dependencies/UI/schema/network feature.
**Spec:** docs/superpowers/specs/2026-11-02-shared-tls-model-design.md

## Global Constraints

No actual frontendTLS/socket/realprivatekey/ACME/production provider/push/upload. Unrestricted enrolled owner, all siblings and exact source/model revisions, journal durable intent before swap,128borrows cap and64stage/candidate bound. Unknown never auto-rolls-back/unfences. Reopened journal never publishes.

## Review Focus

- Candidate/publication purpose cannot be swapped or generic reference approval promoted to TLS.
- Hostname coverage includes every sibling and forbidden SNI never chooses another signer.
- Provider callbacks cannot publish twice/late or mutate mapping after their call ends.
- Pre-swap failure preserves old; post-swap unknown preserves evidence and fences, never invents rollback.
- Borrow/release/revoke/cleanup/close races preserve immutable versions without leaking keys or claiming actual TLS.

### Task1 Contract and registry
- [x] Missing methods RED; typed purpose/preparation/coordinator/model handles; behavioral RED for approved first binding, update/candidate failure, old/new readers.
- [x] Extend private staging/commit/digest safely; all-domain/cert/version/auth checks, one-shot core atomic swap, journal boundary and bounded lifetime; focused GREEN.
- [x] Add failure/concurrency/callback/rollback/revocation/readonly/no-socket/public-route tests and repair with RED→GREEN.

### Task2 Qualification
- [x] Fresh independent review and necessary RED→GREEN fixes.
- [x] Full Go/frontend/matrix/workflow/scans, existing real browser/Docker regression from exact clean source and owned cleanup, no fake TLS-wire qualification.
- [x] Internal progress/evidence/checkpoint, actual-vs-model limits and next bounded protocol scope. No user materials.
