# Enrolled account login and current identity implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans inline; independent authentication/UI review before completion.

**Goal:** Connect private enrolled identity to an actual username/password login and truthful account menu using isolated persisted fixtures; do not auto-enroll a real administrator.
**Architecture:** Book verifies via the reviewed password primitive with equal-cost dummy checks for absent users. Core rechecks immutable snapshot/epoch/authVersion after hashing and constructs the authoritative Principal. HTTP session remains the existing bounded30minute RAM session in this slice; its cached principal is immutable and every request resolves live identity. Future persisted session/revocation list and typed enrollment/account writes remain separate. Auth mode is coarse unauthenticated metadata, not a setup authority.
**Tech Stack:** Go HTTP/identity gateway, Vue3/TypeScript and existing semantic themes/six dictionaries.
**Spec:** docs/superpowers/specs/2026-10-29-account-lifecycle.md

## Global Constraints

No real account/password/admin change. Production first initialization and account mutations remain unavailable until their typed approval/job/audit transaction exists. Username/password only for an already valid private identity store; never fallback to access token after enrollment. Passwords never stored in browser preferences/logs/audit/API results. Generic401, bounded input and attempts, two process-global Argon2 slots; immutable session Principal and live role/ACL/authVersion resolution. Existing unknown-job/logout protection remains; account switch cannot show prior forms/audit/assistant output. A working synthetic login is not persistent-session/account-administration completion.

## Review Focus

- Disable/password/role/ACL change during hashing cannot issue a usable stale session: snapshot/version recheck test.
- Unknown/disabled/tombstoned user returns the same failed login envelope and derives with fixed costs; malformed costs never allocate.
- Duplicate/case/unknown/null login fields, mixed token/account credentials, too-long input and repeated attempts fail without storing a session or leaking input.
- Late old-session reads and authentication failures cannot restore or erase a newer login; route/account scoped UI drafts clear on transition without canceling approved server work.
- Mode loading/error/recovery never silently falls back to bootstrap; account menu uses real username/display/role/kind, with no fake profile/admin/session-management action.

### Task1: live account authentication and HTTP transport

Create identity/auth.go,auth_test.go; core/identity_auth.go,identity_auth_test.go; server/account_login.go/account_login_test.go. Modify server login routing and current-account projection. Interfaces: Book.VerifyPassword(username,password string)(Account,bool,error); Gateway.AuthenticateIdentity(username,password,sessionID string)(Principal,error); Gateway.AuthenticationMode()string; Gateway.CurrentIdentity(p)(IdentityProfile,error). Mode values bootstrap-token/local-account/recovery. Login parser admits exactly token OR username/password strings with known exact unique keys, UTF8/byte bounds and no trailing JSON; generic401 for wrong user/password; existing global10/minute limit plus bounded per-account/source budgets. No persistent session token/hashes are added in this RAM-session stage.

- [x] RED core identity auth/current projection plus wrong/disabled/stale/changed epoch/unknown-user tests; implement and race GREEN.
- [x] RED HTTP mode/login/strict parsing/rate/mixed credentials/no-secret/cookie/session/live revoke tests; implement bounded transport and race GREEN. Keep bootstrap legacy tests passing only for uninitialized state.

### Task2: real account login UI and session-owned state

Modify App.vue,account-model.ts,AccountMenu.vue/locales.ts; create login/session-owner model tests as needed. Only real capabilities stay visible. Fetch auth/mode before presenting credentials; account form has labeled username/current-password fields, show-password toggle, loading/retry/error states; clear password after every attempt; mode failure/recovery cannot submit. Expose actual enrolled display name plus username, while bootstrap explanation is rendered only for bootstrap kind. Native actual profile API supplies fields; never invent enrolled metadata in normal mode.

- [x] Write RED model tests for accepted modes, identity shapes and reset boundaries; implement shared session-owner reset so old network form/audit/assistant drafts are not visible to a different account. Do not hide/stop approved jobs; re-read their permitted server state.
- [x] Run six-language/four-theme menu and narrow/keyboard/error/success/logout/relogin and stale-response checks in the real background browser using a separate isolated persisted fixture. Capture a real enrolled-menu/login screenshot through supported attachment flow; original visual pilot remains unchanged.
- [x] Independent review and fixes, final full quality/security/compile gates and evidence/ledger. Explicitly retain enrollment/account writes, persistent-session management and recovery as unfinished.

Self-review: all identity decisions are server-derived; public modes confer no authority. RAM sessions deliberately remain an explicit partial boundary rather than claiming session persistence. First-time initialization still needs the separate transactional secret handoff/approved setup flow.

Session ownership ruling before UI: HTTP state and current-account projections include a per-server HMAC session stamp derived from the private session token. The stamp is an opaque correlation value, not an authentication capability or token; never expose the raw token. App publishing a different stamp clears session-owned drafts/audit/assistant/receipts before replacing state and invalidates older reads. Same-origin BroadcastChannel carries only a session-changed signal to reset other tabs and re-read authorized state after login/logout, never identity/secret data. Unknown server jobs remain in authorized server state, not canceled or made successful by clearing a browser view. Record separately any unverified cross-tab behavior.

Authentication-intent ruling: all GUI/token/enrolled login requests first obtain a short-lived HttpOnly SameSite login-intent cookie from GETauth/mode. A bounded128-entry/5minute RAM intent table versions each attempted login. Commit accepts only the latest unexpired version; logout removes the intent and browser-owned session mappings so a late correct-password response cannot set a cookie after logout/newer login. Account UI refreshes mode/intent before submission and refuses a changed mode. This is not account enrollment or persistent credential storage. Existing native tests/clients must use the explicit read-then-login handshake; there is no released compatibility promise to preserve an unsafe parallel-cookie race.

Review closure: signout event corrected after actual-browser RED; initial no-cookie GUI race closed with an origin-wide Web Lock around whole auth transactions, generation check on acquisition and no unsupported fallback. Two delayed initial tabs and a delayed owner login with queued reader attempt were actually traced; only the valid current attempt submitted. Independent re-review found no remaining concrete blocker for this bounded slice. Full enrollment/recovery/persisted-session branches remain explicit future work rather than implied by a working login.
