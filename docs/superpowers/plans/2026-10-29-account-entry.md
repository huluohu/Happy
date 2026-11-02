# Account entry implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans inline; final independent review.

**Goal:** Replace bare logout with truthful current identity/menu/session entry, then continue the separately reviewed account lifecycle.
**Architecture:** Existing auth session remains authority. One safe read projection plus shared Vue menu; no account/credential mutation or fabricated account record. Derived visual pilot shows the same component/API without promoting pending navigation.
**Tech Stack:** existing Go stdlib auth/API, Vue3/TS, semantic CSS tokens and six locales.
**Spec:** docs/superpowers/specs/2026-10-29-account-entry-design.md

## Global Constraints

Stable e5b470a/nav e69e3b3/credential3e616a9 preserved independently. GET me auth-only GET-only no-store, no token/cookie/hash/source path. Actual session role/expiry, bootstrap label, capabilities false for unimplemented account/profile/session management. No real enrollment/password/user changes. Existing App signOut/mutation guard remains owner. One menu owner, ReadEpoch stale/unmount gate, six locale/four theme tokens,44px controls, popup constrained to viewport, nonmodal detail, Esc/focus/outside/Tab/navigation behavior as spec. No private profile localStorage or external avatar requests.

## Review Focus

- Session revoked/expired while me is loading must never repopulate a stale administrator identity.
- Scoped/viewer identity must not turn into an owner label or new authorization through UI assumptions.
- Cookie/token/hash or another session must never be returned by the identity projection.
- Menu must remain operable at narrow widths/long locales and close without stealing focus outside.
- Unknown/pending work behavior cannot be silently weakened by the new logout location.

### Task 1: identity projection and menu

Files: create internal/server/account.go,account_test.go; route in server.go; web/src/AccountMenu.vue,account-model.ts,web/tests/account-model.test.ts; minimal header import/use in App.vue; scoped account CSS/style, keyed locales and DESIGN/UX contract.
Interfaces: GET account/me response pinned in spec; parseAccount(value unknown):AccountProfile; accountInitial(label string):string; shared ReadEpoch. Component props locale,routeKey,signOutDisabled; events preferences,signout,unauthorized. Existing App handles actions.
- [x] RED native me auth/method/projection/expiry/logout/concurrency/no-secret tests; implement and GREEN.
- [x] RED client parser/initials/epoch tests; implement single-root resilient menu/actual current session detail. Six keyed locale copy, themed styles and shared owner docs.
- [x] Run native race plus front format/lint/typecheck/unit/build; fix failures, commit. No privileged account write is added.

### Task 2: real preview and independent review

Files: derived Happy-account-preview worktree from e69e3b3, cherry-pick focused API/component/header changes with explicit conflict inspection; evidence images/docs. Preserve existing pilot branch unchanged.
- [x] Run actual background browser with synthetic login; verify keyboard/focus/Esc/outside/Tab/preferences/current expiry/logout, expired/error/stale cases, all six locales/four themes and narrow/long labels. Capture real runnable menu/session screenshots, upload through supported artifact channel and return confirmed IDs.
- [x] Premium strict static audit and relevant UI checks; independent code review of authentication/read projection/session invalidation and menu lifecycle; fix substantive findings RED→GREEN and final related/full gate. Do not pretend account database/admin/recovery is done.
- [x] Save clean stage commits/evidence and initial full lifecycle design for next priority; no stable/visual global promotion without accepted visual direction, no real accounts.

Self-review: profile shape and component inputs match; live identity read never depends on public config/job actor pseudonyms. Existing token bootstrap remains labelled, role/expiry are actual. No unimplemented profile/admin action is clickable. Account lifecycle is explicit next work, not removed from scope.
