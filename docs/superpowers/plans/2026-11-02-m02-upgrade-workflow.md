# M02 HTTPS Upgrade Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans inline, continuous serial execution; one sequential final read-only reviewer, no parallel implementation.

**Goal:** Complete explicit domain/path HTTP→HTTPS same-port upgrade and authoritative failed-draft recovery through actual GUI/protocol lifecycle.

**Architecture:** Existing atomic TLS policy gains RedirectHosts; Spec gains optional typed HTTPPlaintext policy. Schema7 rejects old readers. Actual request transport and selected authorized route determine redirect; fixed-target redirect remains separate.

**Tech Stack:** Project Go1.27.3 stdlib net/http/url/tls, Vue3/TypeScript canonical controls, installed Playwright and owned ARM64 Docker.

**Spec:** docs/superpowers/specs/2026-11-02-m02-upgrade-design.md

## Global Constraints

Only M02; M05 dependency only/M04 stash preserved. No real credentials/ACME/trust/network/device/old-service changes or external materials/push. Exact host+port fixed from approved config;308 GET/HEAD only, no TLS-error fallback. Default plaintext denied; disjoint128host combined allowance. Preserve/drop query≤4096, Location≤8192. Schema7 no downgrade; legacy route omission cannot erase policy. Four themes/six locales/canonical owners and platform limits retained.

## Review Focus

- Same-port redirects must never repeat on actual HTTPS or trust forged Host/forwarded headers.
- Path deny/stopped/source restrictions must win before any redirect, including encoded-path attempts.
- Domain permission replacement must close already-established plaintext WS without weakening TLS.
- Known failed first conversion and failed update differ: authoritative current read, not old review, owns replacement draft.
- Every nested route/list alias, old client omission and schema migration must preserve exact approval semantics.

### Task1 — Domain/route contracts and actual request behavior

Files: new internal/core/http_upgrade.go and http_upgrade_test.go; types/copySpec/validate/httpHostPolicyEqual/service_summary; frontend_tls_group/state/operation/runtime; shared_http; existing schema validators.

- [ ] RED tests: missing RedirectHosts/HTTPPlaintext DTO; exact disjoint lists, legacy omission, alias protection, Schema7 no-downgrade.
- [ ] Implement HTTPPlaintextPolicy{Mode,Query}; RedirectHosts/PreviousRedirectHosts and []FrontendTLSRouteReview{Service,Host,Prefix,Enabled,Plaintext,Query}, deep copies/digest and complete public review (≤128routes). Atomic replacement/expiry/unknown/stop semantics remain owners.
- [ ] RED→GREEN real same-port upgrade: exact approved authority, preserved path/query/port, drop query,308/no-contact, HTTPS no-loop, path/source/stopped restrictions, invalid URL/header/method/body/credential/WS refusal, held WS/domain changes and restart/fault.
- [ ] Use serveFrontendPlaintext(w,r,entry,runtime) bool only after route/source/enable selection; actual TLS bypasses upgrade. Reuse existing validateProxyRequest/proxyPath/redirectQueryValid. Do not relax fixed redirect loop validation.
- [ ] Related native/server race GREEN; commit backend checkpoint.

### Task2 — Complete operator workflow and failed-draft closure

Files: FrontendTLSView/frontend-tls-model/tests; App/API/service-payload/ConfigurationReview/tests/locales; existing browser harness; DESIGN/UX.

- [ ] RED detached allow/redirect lists and complete route review, path-payload isolation and failed-receipt current-read tests.
- [ ] Native exact-domain redirect control and per-route inherit/deny/redirect/query selector; explicit current vs draft, full effects in approval. Server remains ACL authority. Failed original receipt enters reload-needed state until fresh current binding read; original unknown never replays.
- [ ] Frontend full gates and real browser: create/edit/cancel/approve, allow/deny/redirect prefix/host, real client-follow Unicode/query and WS/WSS, failure+read errors, unknown owner/listener recovery, expiry/stop/restart/fresh import,24preferences/narrow/focus/orb protection.
- [ ] Commit verified GUI checkpoint.

### Task3 — Final qualification and M02 ledger

Files: owned network fixture/frontend TLS Docker helper, ci docs, internal evidence/progress/acceptance/m02-completion/platform matrix.

- [ ] Extend owned helper for real HTTP308→verifying HTTPS same-port, path/query/port and negative no-contact source/Host/WS, lifecycle/expiry. No additional published host port.
- [ ] One final fresh sequential read-only review; RED/GREEN fix pass, full final check.sh/matrix/scans/design audit and actual browser.
- [ ] Commit final runtime; fresh git-archive full ARM64 Docker build + actual lifecycle; own cleanup confirmation, complete accurate M02 remaining matrix/next serial item.

Self-review: tasks share the exact DTOs above; no separate module. All5review classes have native/browser/container checks. Existing continuous native authorization settles routine implementation choices, no repeated start/plan question. Decisions/costs retained in this plan's evidence ledger across compaction.
