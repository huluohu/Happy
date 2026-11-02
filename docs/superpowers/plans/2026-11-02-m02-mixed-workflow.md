# M02 Mixed Listener Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans inline. Continuous serial implementation selected; one sequential final read-only reviewer, no parallel implementers.

**Goal:** Explicit exact-host HTTP permission alongside real HTTPS/WSS on one listener, through complete GUI approval/lifecycle.

**Architecture:** Schema6 atomic TLS-group HTTPHosts allowlist, existing protected https profile intent and runtime pointer. Portable admission-bounded protocol listener distinguishes once; actual transport and exact host authorize routing.

**Tech Stack:** Existing Go1.27.3 stdlib net/http/crypto/tls, Vue3/TypeScript, installed Playwright and owned ARM64 Docker.

**Spec:** docs/superpowers/specs/2026-11-02-m02-mixed-design.md

## Global Constraints

Only M02, M04 stash unchanged; no real key/factor/ACME/trust/network/device/old-service action or upload/push. HTTP disabled by default, explicit canonical domain subset, never TLS-failure fallback. Preserve4/5 compatibility and6 no-downgrade. Existing admission64/global budget and5second classification bound. Four themes/six locales/canonical owners and native-platform constraints retained.

## Review Focus

- Silent/default/legacy downgrade of HTTPS must refuse.
- No-byte/fragmented peers and close races cannot serialize acceptance or leak permits.
- Existing keepalive connections must see updated transport permission; unknown/restart cannot resurrect it.
- Recovered full before/after HTTP list must not mutate another listener/session.
- WS/WSS/redirect/CORS/management/source rules must use actual transport, never headers.

### Task1 — Complete contract and real protocol listener

Files: new frontend_mixed_listener.go and frontend_mixed_test.go; existing frontend_tls_group/state/operation/runtime, shared_http and schema validators.

- [x] RED tests: typed HTTPHosts missing; exact-list/legacy/schema6 preservation, denied default, actual same-port HTTP+TLS, slow-peer parallel success/fragmentation/malformed/timeouts/close-budget, no fallback, existing connection revoke and failure/restart.
- [x] Implement HTTPHosts []string DTO/policy/review/view, deep copies/digest/complete transaction; schema6 and existing storage/identity/recovery preservation.
- [x] Implement newFrontendProtocolListener(net.Listener,*tls.Config) net.Listener with capped upstream, tracked/joined workers, one-byte selection and5second bound; integrate server.Serve and actual transport guard.
- [x] Related race GREEN and backend checkpoint.

### Task2 — Full GUI and actual browser lifecycle

Files: existing FrontendTLSView/model/tests/locales/DESIGN/UX and check-frontend-tls-browser.

- [x] RED detached allowlist/review/receipt ownership tests; implement explicit mixed checkbox/textarea and warning, complete before/after/current review, errors/focus/unknown history.
- [x] Native and actual browser both protocols/WS+WSS, default/selected/denied/headers, change/cancel/unknown/stop/restart/fresh stage,24preferences/narrow.
- [x] Full frontend gates and GUI checkpoint.

### Task3 — Independent review and exact-source qualification

Files: existing owned Docker network fixture/TLS helper, ci docs, evidence and module ledger.

- [x] Extend owned internal-network helper for exact-host HTTP+HTTPS/WS+WSS/lifecycle/no-contact denial without additional published port.
- [x] One fresh sequential read-only review; RED/GREEN fix pass, full final check.sh/matrix/scans/design audit and real browser.
- [x] Commit final runtime, clean git-archive full Docker build + actual owned lifecycle, own cleanup confirmation; update M02 partial/NAS-router and other qualification gaps.

Self-review: exact DTO and classifier interfaces align; all5focus classes have native/browser/container checks. No new independent module, global service or external material. User selected continuous native serial execution, so routine confirmation is not repeated.
