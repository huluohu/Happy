# Persistent identity state implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans inline; independent review before integration.

**Goal:** Implement private durable account state with immutable identity, independent revisions and last-active-administrator protection before exposing account writes.
**Architecture:** internal/identity.Book is an immutable validated aggregate; its JSON codec is explicitly private persistence, with fmt redaction and public Account projections excluding verifiers. Core diskState stores the aggregate alongside jobs/keys in the same atomic file; public State/config snapshots omit it. A durable enrollment-required marker is written before the first enrolled state; interrupted/missing data fails closed. No constructor/startup or HTTP endpoint automatically enrolls users.
**Tech Stack:** Go1.27.3, existing atomic core store/process lock, reviewed Argon2id primitive.
**Spec:** docs/superpowers/specs/2026-10-29-account-lifecycle.md

## Global Constraints

Only synthetic test identities. Max128records including tombstones; independent identityVersion, accountRevision/authVersion and random epoch. Username3–48ASCII lowercase, display1–80printable Unicode; role owner/viewer; at least one active unscoped owner. Secret material never enters public State/Plan/Spec/audit. Network configuration snapshots exclude identity. Missing/corrupt initialized state never restores bootstrap. Real gateway/account/session APIs and UI follow this foundation; no claim of usable multiaccount until integrated.

## Review Focus

- Concurrent disable/demotion/delete of two owners cannot commit zero owners: CAS plus revalidated reducer and serialization tests.
- Mutable ACL/display collections cannot alter prior/current aggregates via aliases: copy input/output and persisted reload tests.
- Missing aggregate after enrollment, corrupt/verifier/cost/schema data and old restore: marker/strict decode failclosed tests.
- Failed save before/after rename must fence writes; reopen diagnoses actual durable state, never auto-reenrolls: injected writer tests.
- Store copy must not erase auth state or expose it through existing public state, snapshots/audit/debug formatting: integration tests.

### Task1: immutable identity aggregate

Create internal/identity/book.go,book_test.go. Interfaces: NewBook(Account,Verifier)(Book,error), Book.Accounts()[]Account, Book.Version()uint64, Book.Apply(actorID string,expected uint64,Change)(Book,error), Book.Resolve(id string,authVersion uint64)(Account,error). Change is internal trusted-executor input, not an approval API. Create requires explicit verifier; update replaces role/ACL/disabled/display and optionally verifier; delete creates permanent disabled tombstone. No usernames/IDs reused; actor must resolve to active unscoped owner on each apply.

- [x] Write and run RED tests for last-owner, CAS, role/scope/tombstone, alias, strict private JSON, invalid records and projection/redaction.
- [x] Implement immutable reducer/strict codec and GREEN native race/fuzz seeds; commit reviewed task.

### Task2: private atomic persistence

Modify core/types.go,store.go,gateway.go; create core/identity_state.go,identity_state_test.go. diskState owns *identity.Book separately from public State; initialization is private core helper used only by isolated tests until gateway enrollment integration. Existing state lock and writer persist identity+receipt in one transaction. Marker path is statePath.identity-required, exclusive/private/synced before first identity save; marker is not an enrollment authority.

- [x] RED tests for reopen persistence, independent configVersion, public exclusion, marker+missing/old/corrupt state refusal, write failure fencing and concurrent changes.
- [x] Implement private persistence and enforce validation at Open before starting listeners; keep real enrollment/account writes unavailable.
- [x] Full project quality gate/race, exact failure tests, relevant platform compile checks and independent security review; update actual progress/evidence. Next plan must connect typed gateway/live sessions/API/UI; do not stop at a backend-only product claim.

Self-review: no second identity file transaction is introduced; marker only causes failclosed interruption, never grants setup. JSON codec is intentionally private persistence despite public metadata-only projection; changing this boundary requires explicit API tests. Password/blocklist and account APIs remain separate from this aggregate.

Ruling: extend this foundation with live epoch/authVersion/role/ACL and explicit identity-bound approvals before any stored identity can be served. Tests proved bootstrap token/session and old approval gaps; bridge denies them. Async DDNS verification rechecks authority after I/O. Resource admission must precede auth mutex queues; regressions enforce this. Cost: enrolled state remains failclosed until the separate real-login/UI plan is implemented.
