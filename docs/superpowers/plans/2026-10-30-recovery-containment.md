# Recovery Containment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans inline, one fresh independent review before closure.

**Goal:** Prevent directory/TTY-only recovery takeover and correct the prior credential claim.
**Architecture:** Fail closed at CLI and public core lifecycle boundaries; local initial enrollment only. Remove unreachable unqualified restore planning, preserve journal diagnostics and enrollment fault evidence.
**Tech Stack:** Existing Go/Vue/TS, no dependency or credential provisioning.
**Spec:** docs/superpowers/specs/2026-10-30-recovery-containment-design.md

## Global Constraints
Synthetic isolated accounts only. No stable/layout/vault modifications, real secrets, remote reset/deploy or protected GUI credential automation. Keep corrupt/pending/enrolled fences and no-bootstrap behavior. Restore remains required but unavailable without independent proof.

## Review Focus
- Direct core callers, not only CLI, cannot reset or resume.
- Empty/forged/history journals cannot bootstrap or apply identity.
- Execute cannot consume an old unsafe approval.
- CLI refuses before private input/TTY/lock and never calls confirm.
- UI/six languages do not recommend disabled commands or deleting evidence.

### Task 1: diagnosis, containment and qualification
**Files:** local_identity_plan.go/input.go, cmd/happy/local_identity.go/main.go; native tests; scripts/check-local-identity-terminal.py, extended workflow; LocalIdentityGuide.vue/locales.ts/tests; docs/local-identity.md/recovery-inspection.md and progress/acceptance/overall/next/ci/evidence.
**Interfaces:** existing public Preview/PreviewFile/Execute signatures unchanged, recovery attempts return local_recovery_authorization_required; no new recovery credential API.
- [x] Add actual synthetic reset/resume refusal regressions, observe RED; preserve historical unchanged-code evidence.
- [x] Gate CLI/core including Execute, remove unsafe planner branches, update old tests to explicit refusal/unchanged evidence while retaining initialization fault stages; GREEN native tests.
- [x] Update guide six-language truthful disabled state, controlling-PTY fixture and exact extended checks; frontend/unit/native GREEN.
- [x] Fresh independent review, RED→GREEN fixes if needed; full gate/matrix/actionlint, maintain corrected evidence and clean commits.

Self-review: one urgent containment stage, not new backup trust policy. Parent expressly permits fail-closed when no independent proof; no request for invented recovery credentials. Historical successful resume expectations must not become private production/test bypasses.
