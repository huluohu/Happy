# Recovery Proof Contract Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans inline, one fresh independent whole-stage security review.

**Goal:** Real isolated independent-factor verification and atomic reservation contract, with production unavailable.
**Architecture:** internal/recoveryauth codec + authority state machine; private provider interface, test-only trusted store/fault driver. No application write runner or route.
**Tech Stack:** Go1.27.3 stdlib Ed25519/rand/JSON, existing jsonbound; no dependencies.
**Spec:** docs/superpowers/specs/2026-10-30-recovery-proof-contract-design.md

## Global Constraints
Independent Happy factor required; no OS-only substitution. Canonical proof<=4096, lifetime180sec,32byte nonce,128 registration/attempt budgets. Production NewUnavailable only; synthetic provider only _test.go. No real credentials/keys/OS/Keychain/network/persistent access, no stable/visual/logo merge. ApplyAvailable/WriteGrantIssued alwaysfalse.

## Review Focus
- Candidate-selected key/valid account/OSadmin cannot self-authorize.
- Exact intent/purpose/version/time/run and registration recheck cannot race.
- No proof replay or unknown-persistence path silently starts another attempt.
- Readback of expired/old-run records grants no new authority or writes.
- Malformed input/capacity/output/formatting cannot panic, grow without bound or leak material.

### Task 1: isolated codec and ledger validator
**Files:** create internal/recoveryauth/{types,codec,authority}.go and *_test.go; docs/evidence/recovery-proof-contract.md; update current design/progress/acceptance/ci/overall/next.
**Interfaces:** Authority.NewUnavailable; Prepare(Binding)(Challenge,error); Reserve(privateProof,Binding)(Status,error); MarkUncertain(privateProof,Binding)(Status,error); Inspect(privateProof,Binding)(Status,error). Status is safe validation-only phase, never a write capability. Private provider snapshot/update and test driver own independent registry and ledger.
- [x] Write tests; observe feature-missing/runtime deny RED before behavior implementation.
- [x] Implement strict codec and real verification/default-deny state transitions; focused race GREEN including fault/concurrency/restart.
- [x] Preserve existing containment, update exact extended gate with bounded new tests; fresh independent review and any fixes RED→GREEN.
- [x] Full appropriate quality/compile/scan checks, evidence and truthful progress; small commits/clean branch, no real restore claim.

Self-review: one bounded stage and no unresolved user policy needed after parent conservative choice. Provider trust/durability is explicitly test-only boundary, not production implementation. No actual backup/restore/migration capability is silently removed or falsely delivered.
