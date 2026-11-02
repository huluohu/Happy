# Exact proxy Host implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans. Native implementation in the existing isolated worktree, followed by independent review; no new implementer workers.

**Goal:** Exact business-domain/port/path matching and explicit safe forwarding-header behavior through the real product flow.
**Architecture:** HTTP-only sealed Spec scalars and immutable listener policy, existing literal target/management ACL and canonical App/service models/review.
**Tech Stack:** Go1.27.3 net/http/httputil; Vue3/TypeScript; existing Node24 Docker builder.
**Spec:** ../specs/2026-11-01-proxy-host-design.md

## Global constraints

Only existing isolated loopback tests; no DNS/public/real identity/global network/Docker restart/oldpeer operations. Defaultstrip; socket-v1 trusts actual socket only. Four themes/six keyed languages and exact approval/unknown/session semantics remain. New-image OS scan is distinct from application dependency scan. Full M02 checklist is ../../m02-completion.md. Latest user instruction: keep developing without preparing/uploading deliverable materials; preserve local code/evidence and necessary clean builds only.

## Review focus

Domain-to-management target/indirect chain on reload; HTTPHost versus nested literal authority conflict; case/port/WS Origin mismatch; client forwarded/original-routing injection; active rebind/draft/unknown result boundaries.

### Task1: Core exact authority and header policy

Files: create internal/core/proxy_host.go and proxy_host_test.go; modify types.go/gateway.go/network_policy.go/proxy.go/service_summary.go. Interfaces: validateHTTPHost(Spec) error, effectiveHTTPAuthority(Spec,fallback string) string, forwardingMode(Spec) string, httpRequestPolicyEqual(Spec,Spec) bool; rewriteProxyHeaders(*httputil.ProxyRequest,Spec).
- [ ] RED: TestHTTPBusinessHostPolicy (canonical/domain/port/kind/conflict), TestHTTPBusinessHostRealTrafficAndHeaders (socket/strip/preserve/query/case/unknownHost/spoof), TestHTTPBusinessHostManagementAndLifecycle (direct/indirect/startup/stop-before-rebind/persist/summary/cancel/replay), server authority test with real synthetic management cookie.
- [ ] Implement bounded policy and header allowlist, snapshot fields and existing management guards at every phase; no DNS/trusted-header permission path.
- [ ] GREEN: focused native Go tests and race, actual rawHost requests/WS path with no upstream contacts on denial; commit core.

### Task2: Canonical GUI/domain approval flow

Files: web/src/service-http-model.ts/service-network-model.ts/service-payload.ts/api.ts/App.vue/locales.ts, corresponding tests; scripts/check-proxy-host-browser.cjs. New primitive httpHostValid(host,listen); extend network validation with optional domain argument; keep legacy draft detached.
- [ ] RED: validation/payload tests for defaultstrip, hidden protocol cleanup, conflicting nested draft omission, exact review values.
- [ ] Extend existing inline form/native select/checkbox/help/error association and safe diagnostic message; no new async owner.
- [ ] GREEN: format/lint/type/unit/build; browser existing synthetic login creates domain/prefix configuration, cancel/review, forwards real Host/path and authoritative peer headers, rejects spoofedHost/port, stops/restarts;24preferences/narrow/focus; independent review; commit.

### Task3: Package and close bounded scope

Files: docs/m02-completion.md, overall-progress.md/acceptance.md/progress.md/next-plans.md/proxy-workflow.md and evidence/proxy-host; existing CI test job names and Docker smoke as applicable.
- [ ] Full applicable native race/vet, frontend/fixture/workflow checks and compile-only matrix; record OS/platform limits separately.
- [ ] Clean committed-source temporary archive extraction/build and existing fixture smoke; no new user ZIP/Library upload, preserving previous deliverables.
- [ ] Final independent review and actual evidence, safe cleanup, metadata-only closure commit. Report verified scope/remaining/next task, not M02 complete.

Self-review: all chosen fields match Spec/payload/review and summary; every review-focus case has an owning RED/GREEN test. Parent-selected autonomous native execution retained; no repeated approval gate or unbounded module expansion.
