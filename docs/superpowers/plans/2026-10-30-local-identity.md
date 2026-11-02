# Local identity lifecycle implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans inline; one independent security/UI review before exposing local writes.

**Goal:** Deliver custody-checked offline initialization, intact-owner password recovery and explicit interrupted-transaction completion, plus honest non-sensitive UI guidance.
**Architecture:** A private local controller owns an offline Gateway, the existing exclusive lock/private state protocol and a descriptor-rooted writer and one-use sealed verifier. Descriptor-rooted private storage and a source/candidate-bound journal protect restart convergence; no network constructor or remote write route is used.
**Tech Stack:** Go1.27.3 os.Root/crypto/json, existing identity Argon2id/NFC/Intents, syscall Darwin metadata and pinned x/sys Linux ACL queries, existing Vue/TypeScript/i18n/shared UI.
**Spec:** docs/superpowers/specs/2026-10-30-local-identity-design.md

## Global Constraints

Only synthetic data/credentials. Darwin/Linux first; Windows local custody/ACL capability fails closed. No listeners/jobs resumed by local controller. Private data0700, regular single-link input/state/journal0600, exact owner and descriptor inode; verify ACLs/ancestry. Local authority and plans expire at3minutes, one retained plan, no HTTP/MCP/auto-yes path. No secret/verifier/private source digest in public projections. Existing30minute RAM sessions, original actor attribution and full pending module scope remain. Local confirmation uses controlling terminal; no new browser credential input.

## Review Focus

- ACL grants beyond mode bits, path/descriptor replacement, symlink/hardlink/FIFO and untrusted writable ancestry must fail before secret reads/writes.
- Offline open must neither save state nor restore a listener, including journals and malformed startup states; lock creation is its sole intentional persistent exception.
- Exact reserved identity/epoch must survive preview→commit/resume without secret rehash, rollback or renewed old proof.
- Every journal/marker/state/cleanup crash must retain either authoritative committed bytes or a discoverable pending generation; capacity failure must not replace the prior journal.
- A public login guide cannot imply a recovery UI is available when startup fails, or expose a remote initializer; production no-TTY/expired/cancel/late confirmations must never commit.

### Task1: custody and offline store

Files: core/local_identity_store.go, local_identity_acl_darwin.go, local_identity_acl_linux.go, local_identity_acl_other.go and tests; store.go shared bounded encoding helper if needed.
Interfaces: OpenLocalIdentity(path string,policy *identity.PasswordPolicy)(*LocalIdentity,error), Close(); opaque private data owns root/lock/Gateway/source bytes/expiry. Private read/write helpers operate relative fixed basenames through os.Root. ACL helper accepts an actual opened fd and reports only verified absence or deny-only harmless ACLs; unknown format/filesystem/platform errors reject. No generic caller can retrieve Gateway or a privilege Principal.
- [x] RED tests private owned path/input bounds, mode/link/symlink/nonregular, lock exclusivity, actual Darwin synthetic allow-ACL denial, ACL parser malformed/deny-only cases and offline saved-enabled port remaining unbound; no state file created on open.
- [x] Implement checked private descriptor-root IO, ancestry/custody proof and constructor; preserve source bytes/markers and unresolved jobs rather than normal Open recovery. Use supported local APFS on Darwin and verified Linux POSIX ACL metadata; unsupported cases fail explicitly.
- [x] Run focused race tests and full existing gate PASS; bounded independent Task1 review found no P1/P2. Commit offline/custody primitive; future writes need separate full-stage review.

### Task2: exact identity reducers and journal transactions

Files: identity/local_recovery.go/tests; core/local_identity_plan.go, local_identity_journal.go/tests; gateway.go startup pending-journal refusal; audit.go operation projection.
Interfaces: identity.NewBookReserved(Account,Verifier,id,epoch)(Book,error); Book.RecoverOwner(target string,expected uint64,Verifier,newEpoch string)(Book,error). LocalIdentity.Preview(draft LocalIdentityDraft,newPassword string)(LocalIdentityPlan,error), Execute(id string,confirm bool)(Job,error), Cancel(id string)error. Draft has metadata only: Operation/Username/DisplayName. Public plan has ID/Actor/Operation/Version/IdentityVersion/Before/After/DisableServices/Policy/Expires/Digest; no private hash/ref/epoch/verifier. Resume uses an empty-secret draft and existing exact private candidate.
- [x] RED reducers preserve metadata/other verifiers, reject nonowner/disabled/malformed versions and ensure exact ID/epoch. Local preview policy/limits/source/expiry/cancel/repeat/concurrency/redaction must fail before implementation.
- [x] Implement immutable reserved reducers, rechecked local proof, sealed encoded verifier and exact prospective state. Initialization rejects unknown/running jobs, existing marker/identity and unqualified schema1; recovery preserves old unresolved records, rotates epoch and disables all enabled desired services with a reviewed configuration-version change. Capacity preflight includes snapshots and every new receipt/audit before retaining proof.
- [x] RED fault table at journal create/replace, marker, state-before/after-rename and journal removal/directory sync. Assert normal Open refuses pending before restoration, old authority/credential/marker mismatches fail, source/candidate exact resume does not rehash or duplicate identity, fresh resume proof/audit and repeated-resume capacity preserve prior journal.
- [x] Implement canonical bounded private journal with corruption checksum, current/source/candidate validation and fresh successor resume receipt/audit. Shared private state encoding and atomic-save protocol; descriptor-root journal replace/removal and fsync. Errors fence and report outcome_unknown; never delete unrelated files/reset to bootstrap. Focused race tests PASS; commit.

### Task3: local CLI and actual public guidance

Files: cmd/happy/local_identity.go/tests, main.go startup dispatch/credential mode; web/src/LocalIdentityGuide.vue and locale/login integration/tests; docs/local-identity.md/evidence/overall/workflow updates.
Interfaces: flags -identity-action initialize|recover|resume, -identity-input PATH, existing -data/-password-policy; production fixed /dev/tty confirmation, private injected reader function for native command tests only. Input loader exact bounded private JSON, no secret argv/env/output. Normal startup must not generate or advertise an unused bootstrap credential after enrollment. No local identity HTTP write endpoints.
- [x] RED native synthetic initialize/login/recover-old-password-fail/new-login/resume/cancel/expiry/no-TTY/unsafe-file/unknown and no-secret stdout tests. Test dispatch does not bind management or service sockets; bootstrap remains permanently unavailable after enrollment.
- [x] Implement CLI review and bounded terminal confirmation/cancellation; clear input buffers best-effort and use generic errors. Add real auth-mode-backed non-sensitive keyed local guide with accessible disclosure; clarify CLI-only diagnostics if startup cannot open, not a fake recovery wizard.
- [x] Actual browser bootstrap/enrolled/fenced guidance, keyboard/narrow/six-language/four-theme and no remote-write path; protected new-credential GUI acceptance stays manual. Fresh independent review and fixes RED→GREEN; full check.sh, exact extended critical repeats, compile-only matrix, unsigned candidates/SBOM/checksums, scans/actionlint/premium audit; update evidence/overall and commit. No stable/pilot/vault promotion or real identity operation.

Self-review: all five failure classes map to owner tests; Task2 consumes Task1 private root/Gateway/source/expiry and produces typed plan/receipt for Task3. Dedicated local binding uses the real public zero initialization version plus a private custody generation (not a forged account authVersion). Resume capacity preflights every successor and leaves prior journal untouched on deterministic failure. Fresh review required before any exposed write. Original whole-account lifecycle remains open; no repeated start approval is requested under parent’s explicit execution authorization.
