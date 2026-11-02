# Happy Foundation Implementation Plan

> For agentic workers: use superpowers:executing-plans. Execute inline with test-first steps; the user has approved development and specifically waived another start confirmation.

**Goal:** A working authenticated loopback administration service with durable configuration, preview/approval gateway, real TCP forwarding, truthful UI and read-only AI/MCP contracts.

**Architecture:** Go owns configuration and jobs. Vue/TypeScript is compiled into embedded static assets; no Node runtime. The first network adapter is explicitly limited to TCP and literal loopback endpoints. Other protocol variants remain tracked.

**Tech Stack:** Go 1.25 standard library, Vue 3, TypeScript, Vite. Atomic fsynced JSON store for foundation; SQLite remains a measured follow-up decision.

**Spec:** `docs/design-summary.md`, supplied PDF review 0.3 (25 pages), brand ZIP 0.2.

## Global Constraints
- All 27 public-build modules remain required; no Lucky code or private interop claims.
- No native package installation, firewall changes, public exposure, remote git or deployment.
- Themes molin/jize/cangqiu/yaolu from supplied JSON; six keyed locales zh-Hans/zh-Hant/lzh-Hant/en/fr/eo.
- Brand candidates remain replaceable, font text not outlined; no trademark claim.
- Every write uses typed gateway, current ACL, bounded preview, actor/session/parameters/version/expiry-bound approval, idempotency, verification and audit.
- AI test adapter is labelled; cloud transmission disabled. MCP/AI writes unavailable.

## Review Focus
- Stale approvals/config conflicts must never overwrite another edit.
- Same-key retries must return original job; changed parameters must fail.
- Restart during execution must expose unknown, never blindly repeat external effects.
- Wrong Host/Origin, missing auth, revoked role must fail before a listener is opened.
- Hiding assistant must preserve jobs, entered input and locale/theme state.

### Task 1: Durable store and typed gateway
Files: internal/core/store.go, gateway.go, gateway_test.go.
Interfaces: Open(path) (*Gateway,error); Preview(Principal,Spec)(Plan,error); Execute(Principal,planID,key)(Job,error); Snapshot(Principal)(State,error).
- [x] Write tests for denied readers, malformed ports, stale/session/expiry bindings, retry conflicts, cancel and restart recovery.
- [x] Run go test ./... and confirm RED.
- [x] Implement versioned bounded state, atomic durable writes, approval expiry and typed loopback TCP action.
- [x] Run go test -race ./...; commit.

### Task 2: Management service and read contracts
Files: internal/server/server.go, server_test.go; cmd/happy/main.go.
Interfaces: New(gateway, bootstrapToken, host) http.Handler; authenticated /api/state, /api/plans, /api/execute, /api/cancel; /api/assistant reads same state only.
- [x] Write HTTP integration tests for login, cookie/origin/host/ACL, body limits and real loopback bytes.
- [x] Confirm RED; implement; confirm suite GREEN; commit.
- [x] Plan MCP 2026-07-28 per-request capability envelope explicitly; do not expose a partial legacy MCP server.

### Task 3: UI with shared brand, themes/locales, assistant
Files: web/src/App.vue, api.ts, preferences.ts, locales.ts, style.css; web/tests/*.test.ts.
Interfaces: typed API above; preferences remain independent from server configuration.
- [x] Write preference/locale/theme/asset contract tests, confirm RED.
- [x] Implement actual API form → preview → explicit apply → job/readback; accessible nonmodal assistant with hide/restore, edge position and keys.
- [x] Run typecheck/tests/build. Browser verify where tool permits; record exact limits.
- [x] Commit and sync verified project to /Users/guxiaolong/Workspace/Happy.

### Task 4: Acceptance ledger and next plans
Files: docs/acceptance.md, docs/verification.md, docs/next-plans.md, README.md.
- [x] Track 27 modules, AI/MCP read/write matrices, unimplemented variants and release blockers.
- [x] Run format/vet/race/build/web checks; record actual output and platform limits.
- [x] Review security boundaries, commit small coherent changes. No remote push.

## Self-review
Plan separates working loopback foundation from unimplemented final coverage. Field-level Lucky survey, SQLite evaluation, cloud/real model adapters, full MCP protocol, dangerous actions, OS credential vaults, supply-chain packaging and platform/performance gates remain explicit subsequent tasks. No test/performance target is an achieved claim.


## Execution checkpoint

All four foundation tasks have working scoped deliverables; this is not project completion. The additional user-requested GitHub workflow baseline is in .github/workflows and docs/ci.md. Ordinary quality checks, 17 Go tests under race, 7 frontend tests, six cross-compiles, workflow syntax, source-token contrast and local unsigned package/SBOM/checksum validation passed. **Security gate remains blocked by 21 reachable findings in installed Go1.25.6**, recorded without suppression. Native SDK/package installation and publishing remain outside the automated scope. Full final coverage and next work are maintained in acceptance.md and next-plans.md.

The preceding checkpoint is historical. The authorized continuation in docs/progress.md upgrades the project minimum to Go1.27.3, clears the actual compiler vulnerability scan, implements Windows lock code with native validation still pending, and adds a real HTTP proxy slice. Read current module/workflow pins and progress before further work; do not re-request the already granted development/toolchain authorization.
