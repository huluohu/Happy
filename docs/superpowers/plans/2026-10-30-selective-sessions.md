# Selective sessions implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans inline; one fresh whole-stage independent security/UI review before final qualification.

**Goal:** Real single/only-other management-session revocation without replacing or disguising account-wide revoke-all.
**Architecture:** Private per-Gateway expiring authority/issued-session registry supplies live control-plane authorization and exact selection; durable identity-version/receipt commit and locked runtime retirement share the typed gateway. Existing server owns only raw-cookie transport and lock order.
**Tech Stack:** Existing Go1.27.3 core/identity/server, standard crypto/json/time, Vue/TypeScript and six locale/four theme/shared review infrastructure; no new dependency.
**Spec:** docs/superpowers/specs/2026-10-30-selective-sessions-design.md

## Global Constraints

Synthetic isolated identities/cookie jars/loopback only. No real credential/permission/system/remote action; protected browser new-secret submission remains human.30minute absolute RAM authority, max4096unexpired core grants and32active issued sessions,3minute maximum review clipped by actor/selected expiry, exact one-use/version/session/scope binding. Raw cookies/private authority IDs/digests never enter plan/receipt/audit/storage/URL/preferences. Keep explicit all-revoke and unknown global fencing; stable/vault/soft-nav stay separate. No repeated user start/ordinary policy question under delegated execution.

## Review Focus

- A new login using the same supplied session text cannot use an old approval; expired/revoked/cross-Gateway principals cannot reach ANY guarded read/write (Task1 tests).
- Native/unissued grants never appear as browser sessions, and failed new issuance/capacity cannot retire existing sessions (Task1/2 tests).
- Other-only membership change during password verification or commit must conflict; one ignores unrelated changes while selecting exactly the same authority (Task2 tests).
- Save uncertainty must not claim current preservation or revoke fresh post-restart sessions through receipt replay (Task2/3 tests).
- Mutable public receipt/scope arrays and failed UI reads/selection changes cannot retarget an approved action or leak another account (Task2/3 tests).

### Task 1: process-local authority and issued-session source

Files: new core/session_authority.go/tests; types.go/gateway.go/identity_auth.go/identity_state.go/account_change.go/account_credential.go and plan constructors; server/login_intent.go/account_sessions.go/server.go/accounts.go/tests.
Interfaces: private principalAuthority registry tied to Gateway; ReauthenticateIdentity(Principal,string)error; IssueManagementSession(Principal,...Principal)(ManagementSession,error); SessionSubject.Sessions []ManagementSession; RevokeAccountSession retires exact grant and approvals; server cookie deadline comes from IssueManagementSession. Existing AuthenticateIdentity returns a registered opaque grant. ManagementSession has ID/Current/CreatedAt/ExpiresAt only.
- [x] RED expired/serialized/forged/cross-Gateway/retired grant, registry4096+1 and expired purge, reauth no-renew, same-text fresh grant cannot execute old account/service plan.
- [x] Implement private immutable claims, exact pointer registry/30minute liveness, private session digest only, generic JSON/direct fmt redaction, binding across all previews and reauth-without-mint; bootstrap compatibility only pre-enrollment.
- [x] RED issued-once/32cap/self-owner ACL/no-secret list and transport deadline; implement core-owned public metadata, remove duplicate server label map, retain server→gateway lock order/old cookie intents. Focused auth/account/service/native HTTP race PASS; commit coherent authority/source foundation.

### Task 2: typed selective transaction and exact receipt

Files: new identity/session_selection.go/tests and core/account_session_selection.go/tests; account_change.go/account_sessions.go/audit.go/types.go; server/accounts.go/account_sessions.go/server.go plus new selective tests.
Interfaces: SessionRevokeDraft{TargetID,Mode,SessionID}; AccountPlan.SessionSelection optional safe DTO plus private captured refs in accountApproval; PreviewSelectiveSessions(Principal,SessionRevokeDraft,password)(AccountPlan,error); existing ExecuteAccountChange dispatches typed selective internally under one mutex; Book.RecordSessionSelection(actor,target,expected)(Book,error) only increments aggregate version; Job/receipt optional selection metadata deep-cloned.
- [x] RED one current/other, self-only other-set snapshot, empty/foreign/disabled/expired IDs, membership/password/role/version races, unchanged account records/authVersion and current/unselected200; old ALL still kills all as before.
- [x] Implement reauth/exact captures/expiry+sealed binding, selection identity-version commit, safe receipt/audit/key, nonfallible registry retirement within lock; keep idempotency before fresh-selection checks for original authorized receipts.
- [x] RED before/after-rename unknown/reopen/new-login replay, consumed/different key, mutable scope alias, wrong family/strict ingress/ACL. Implement exact selective routes and wire server cleanup from core liveness; source logs never grant action. Focused race/native HTTP PASS; commit.

### Task 3: actual management UI and final qualification

Files: AccountSessionsView.vue/account-sessions-model.ts/tests/locales.ts, shared review only where needed; fixture/evidence/DESIGN/UX/overall/acceptance/CI/next-plans.
Interfaces: parsed mode-specific SessionPlan with unchanged Before/After for selective; payload uses exact selective route/body vs retained all route; selected public labels and actorSelected drive explicit review/logout.
- [x] RED frontend parser rejects wrong scope/current/target/metadata/expired arrays; implement native mode/row selection, explicit other-only/current warning, safe mixed-mode invalidation and per-selection focus lease.
- [x] Actual browser GUI plus multiple isolated existing-credential native sessions prove one/others/all boundaries, error/cancel/focus/actual expiry/unknown readback, viewer/owner target ACL and24locale/theme short-screen rendering. No protected new credential input.
- [x] One fresh whole-stage independent review and fix pass RED→GREEN. Full check.sh/critical10repeat/compile-only matrix/final-commit unsigned candidates+SBOM/checksums/scans/actionlint/premium/evidence; keep foreign runtime/manual/restore gaps explicit. Commit and verify clean HEAD; no stable/visual merge or publication.

Self-review: existing current-password reauth must be split from grant issuance to avoid renewal/quota and incarnation errors. All actual membership lives in core so no unsafe server callbacks or transport-only authorization snapshot is needed. Persist only safe reviewed labels/scope and aggregate Book version, not sessions/tokens; restart discards every grant. Ordinary and account approvals both bind the exact private authority. Later tasks consume named APIs above; API-only/UI-only mock success is insufficient.
