# Recovery Inspection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans inline, one fresh final independent security review.

**Goal:** Actual offline read-only recovery/schema preflight that cannot authorize identity takeover.
**Architecture:** Reuse rooted private-file input checks, separate typed safe projection and CLI branch before ordinary startup. Never call Gateway.Open or LocalIdentity mutation APIs.
**Tech Stack:** Existing Go1.27.3 stdlib/core and strict JSON envelope; no new dependencies or UI.
**Spec:** docs/superpowers/specs/2026-10-30-recovery-inspection-design.md

## Global Constraints

Synthetic fixtures only, no real accounts/keys/trust stores/network/system changes. Keep stable/layout/vault unchanged. Report parsing never proves identity/authenticity; applyAvailable/grantIssued false.8MiB state bound,128byte marker,8MiB+8192 pending bound, owner-private existing roots/files. No private identifiers or raw hashes in report.

## Review Focus

- Forged but well-formed candidate must not grant/reset/promote or override an enrolled fence.
- Missing/corrupt source with marker must not be labelled fresh bootstrap.
- Reading via symlink/ACL/hardlink or changing source must fail closed without writes.
- Report/formatting/errors must not leak candidate verifier, username, token, paths or raw hashes.
- CLI inspection must never open management/service listeners or create lock/token/backup files, including failure/mixed flags.

### Task 1: core and CLI read-only preflight

**Files:** new internal/core/recovery_inspection.go/tests; refactor only existing private-root reader in local_identity_input.go; new cmd/happy/recovery_inspection.go/tests; main.go early flag branch; docs/recovery-inspection.md,progress/overall/next/ci/acceptance.
**Interfaces:** private openLocalPrivateInputRoot(directory)(*os.Root,error); InspectLocalRecovery(directory,candidatePath)(RecoveryInspection,error); runRecoveryInspection(directory,candidatePath,io.Writer)error. Safe StateInspection projection and blockers only; no public authority constructor.
- [x] RED TestRecoveryInspectionReportsLegacyWithoutMigrationOrAuthority and malformed/enrolled/fence/no-secret/path tests; actual no-mutation directory assertions.
- [x] Implement shared existing root boundary with unchanged semantics, bounded parse/projection, coherent source double-read and explicit no-proof/read-only blockers. Focused race PASS.
- [x] RED CLI safe JSON/error and real binary invalid-listen/no-created-artifacts test; implement exclusive early -recovery-inspect branch and actual synthetic blackbox PASS.
- [x] Document inventory/latest authorization gap and unsupported apply, independent review/fixes RED→GREEN, full check.sh/matrix and evidence; commit coherent small stage and preserve branch.

Self-check: one small stage, no new credential/trust-anchor policy invented. Existing stronger-policy gap is reported, not falsely claimed fixed. No interface alias to restore/recovery execution; report contains no future authorization token.
