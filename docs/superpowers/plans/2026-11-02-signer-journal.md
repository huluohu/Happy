# Synthetic signer journal implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Native execution, then one fresh independent review.

**Goal:** Persist authenticated nonsecret intent/outcome and reconcile synthetic crash history without restoring authority.
**Architecture:** Private optional Gateway attachment; private atomic journal beside state.json; synthetic authenticator/backend only_test.go. Reopened journal is permanently recovery-only.
**Tech Stack:** Go1.27.3 standard library, existing custody checks/exclusive platform locks.
**Spec:** docs/superpowers/specs/2026-11-02-signer-journal-design.md

## Global Constraints

Production source/authenticator nil; no public route/privatekeys/TLS/ACME/mount/deployment changes.64entries/256KiB/0600 files/0700 directory; preserve unknown and corrupt files. Recovered records never authorize write or oldapproval takeover.

## Review Focus

- Intent fsync/rename/dirsync must precede provider dispatch; ambiguous finish cannot claim durable success.
- Fresh vs reopen missing/corrupt/foreign history cannot silently initialize/replace data.
- Old valid signed snapshot cannot enable new writes after restart; omitted entry unavailable, not proof of absence.
- New session may query historical own metadata only; revoked/foreign/scoped denied and auth rechecked.
- Crash and concurrency tests use actual isolated processes/files, not fake restart or replayed publication.

### Task1 Journal and integration
Files: signer_journal.go, signer_journal_test.go, signer_reference.go/gateway.go private hooks; existing core schema untouched.
- [x] RED missing journal/recovered-query contract then authenticated canonical roundtrip/lock/integrity behavior; implement bounded atomic store and trusted authenticator interface.
- [x] RED journal-before-publish/finish failures and restart query/no approval transfer; integrate optional journal and metadata-only source lookup. Keep default nil behavior unchanged.
- [x] RED faults/tamper/permissions/namespace/replay/concurrency/auth/expiry and real subprocess crash windows, repair minimal defects, focused race GREEN.

### Task2 Qualification
- [x] Fresh independent review, RED→GREEN necessary fixes.
- [x] Full Go/frontend/scans/matrix/workflow, unchanged real browser/owned helpers, clean committed ARM64 Docker regression and cleanup evidence.
- [x] Update internal full27 ledger/checkpoints, accurate hardware/provider/rollback boundaries and next safe scope. No user artifacts or push/publication.
