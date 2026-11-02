# Fixed HTTP redirect implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans. Native implementation, fresh independent review; user opted out of routine confirmations.

**Goal:** Independently approved fixed-target redirect responses within existing HTTP/shared-listener lifecycle.
**Architecture:** Flat immutable Spec fields, one policy validator/handler, no transport/preflight target contact; reuse shared runtime, canonical editor and review.
**Tech Stack:** Go1.27.3 net/http/net/url; Vue3/TypeScript and current semantic themes/native controls.
**Spec:** ../specs/2026-11-01-fixed-redirect-design.md

## Global constraints
- Existing loopback/private Target/source/management permissions, shared matcher and stop-before-policy-change remain.
- Fixed canonical IPv4 URI equals approved Target; GET/HEAD only; drop default, preserve query explicit/bounded/no configured query combination; no dial/transport.
- Four themes/six languages, no source/push/publication/real account/network/global tools/old containers changes; no user materials.

## Review focus
- Encoded authority/header/query/URL tricks must not change fixed Location origin.
- Skip-dial must not skip target/source/management/graph permission checks.
- Hidden proxy/redirect drafts must not cross action or service/receipt boundaries.
- Redirect and proxy share socket, with independent source/stop/publication and no fallback.
- Client method/cache/query/TLS limits must be visible rather than inferred readiness.

### Task1: Core policy and real gateway response
Files: types.go/service_summary.go; create http_redirect.go and http_redirect_test.go; extend gateway.go/proxy.go/proxy_host.go.
Interfaces: httpAction(Spec) string; validateHTTPRedirect(Spec) error; (*forward).redirectHTTPServer() *http.Server, wrapped by existing request counter/Host/path/source validation. Flat fields HTTPAction/HTTPRedirectURL/HTTPRedirectStatus/HTTPRedirectQuery.
- [x] RED typed validation tests for301/302/303/307/308, invalid URI/endpoint/policy/method and deep plan copies/digest/summary.
- [x] GREEN canonical parser/policy; allow actual redirect response through existing gateway while skipping all target preflight/transport creation. Preserve all other guards.
- [x] RED/GREEN real gateway no-contact request/client-follow, query bounds/encoding/injection/Host/method, stop/restart/shared sibling/unknown save/management/cycle cases.
- [x] Focused race and full Go regression/vet; independent reviewer; commit.

### Task2: Canonical editor/payload
Files: api.ts/service-payload.ts, new service-redirect-model.ts/test; App.vue/ConfigurationReview.vue/locales.ts and summary diagnostics owner.
- [x] RED tests action payload drops hidden proxy fields, switch back drops redirect fields, cross-service reset/copy defaults, canonical client field errors.
- [x] GREEN native action/status/query/URL fields and explicit limits/warnings; fixed endpoint input remains authority. Same pending/unknown/cancel/focus and loaded-name behavior.
- [x] Real browser create/review/response/disable, fixed-header/query/method errors,24themes/locales and narrow keyboard; full frontend gates; commit.

### Task3: Final review and bounded qualification
Files: existing ingress helper/CI gate, evidence/http-redirect, DESIGN/UX contract/complete ledgers.
- [x] Extend existing isolated host127/private Docker test with redirect no-server-contact/Location/default-query/independent stop/reservation, distinguish client reach from header success.
- [x] Fresh whole-change review/fix/real regressions. Clean committed-source ARM64 build/full smoke; relevant compile/actionlint/application scans; existing OS/platform gaps retained.
- [x] Evidence/finite M02 checklist/full27table update, clean local commits. No external materials or delivery packaging.

Self-review: core validator owns URI safety; all runtime paths validate saved config at startup; existing target endpoint remains graph/security owner; summary and payload reset explicit; all review-focus cases mapped above. No production trust provider or new global permission needed.


Final implementation decisions: credential/body/cookie-host guards were added after independent client-follow review and real RED tests; immutable ManagementHost derives from canonical CLI listen and is checked at Preview/Execute/startup. Source management127 therefore blocks127 targets; private Docker business endpoint supported. Tests explicitly distinguish synthetic localhost/core realms. Summary publishes query-free destination/fullURL hash. Native Arrow popup selection failed even on bareHTML in this macOS headless runtime; Tab/Shift+Tab passed, Arrow assertion remains opt-in/manual and is not counted qualified. Full metadata/runtime evidence is evidence/http-redirect. No production trust or real permissions were configured. Source coref2cc06c/UIsourceaa33f7a; docs checkpoint follows exact-source final verification.
