# DDNS fixture chain implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans task-by-task.

**Goal:** A truthful simulated DDNS configure/approve/update/readback/unknown-recovery chain.
**Architecture:** Passive typed config plus a separately approved operation in the existing gateway, bounded fixed loopback HTTP protocol and independent test-only fixture. No real-provider execution or secret capability.
**Tech Stack:** existing Go1.27.3 stdlib HTTP/netip/JSON and Vue3/TypeScript.
**Spec:** docs/superpowers/specs/2026-10-29-ddns-fixture-design.md

## Global constraints

fixture-v1 only, Endpoint127.0.0.1:1024..65535, ASCII/Punycode Domain2+labels<=253/63perlabel, A and/or AAAA literal without mapped/zone/unspecified/multicast, TTL60..86400, max8configs. No external/proxy/redirect/compression/credentials/scheduling.8KiB response/4KiB header/2s total/300ms dial/700ms header; verify admission2. Same GUI gateway/ACL/approval/durable intent/verification/audit; six locales/four themes and isolated visual branch.

## Review focus

- A fake200/echo cannot become success without exact receipt plus separate record readback.
- POST accepted but response/readback lost must stay unknown and never automatically re-POST.
- Restart/revoked actor/object scope or stale config cannot detach verification from original intent.
- Preview/save/enable/restart must create zero provider requests or continuing authority.
- Returned private-marker strings/redirects/oversize/header/endpoint tricks cannot leak or cause external egress.

### Task 1: core contract and durable simulated operation

Files: add core/ddns.go,ddns_transport.go,ddns_test.go; modify types.go,gateway.go,certificate_inventory.go(isPassive),config_validation.go,audit.go; add independent internal/testfixture DDNS HTTP implementation for tests and future UI.
Interfaces: DDNSConfig and Spec.DDNS; Gateway.PreviewDDNSFixture(p Principal,name string)(Plan,error); Gateway.VerifyDDNSFixture(p Principal,jobID string)(Job,error). Normal config uses Gateway.Preview/Execute. Fixed wire shapes in spec.
- [ ] Write failing validation and no-I/O passive config/restart tests; run RED; implement typed config bounds/deep-copy/passive runtime/kind conflict.
- [ ] Write failing exact-once/readback/cancel/version/session/concurrent tests; run RED; add sync-preview operation and Execute hook after durable running receipt, with unchanged config version.
- [ ] Write failing unknown/post-loss/receipt mismatch/redirect/bounds/restart/persistence/scoped verify tests; run RED; implement original-job GET-only verification and explicit object/global fencing.
- [ ] Run complete related race suite, inspect every result, commit.

### Task 2: HTTP and real six-language GUI

Files: add server/ddns.go and ddns_test.go; add web/DDNSView.vue,ddns-model.ts,tests/ddns-model.test.ts; modify server routing/management-target denial,api/App/locales/ConfigurationReview; add scripts/ddns-fixture/main.go and focused contract/docs.
Interfaces: POST ddns/fixture-preview{name}; POST ddns/verify-fixture{jobId}; generic preview/execute remain config/action owner. No provider endpoint/secret API beyond typed fixture config.
- [ ] Write RED HTTP strict unknown-field/auth/origin/object/management-target/intent and unknown receipt API tests; implement and pass.
- [ ] Write RED frontend payload/receipt/epoch/operation-impact tests; implement native fixture page preserving cross-view mutation/unknown behavior and full6locale keys.
- [ ] Actual isolated fixture browser flow including cancel/unknown/GET-only verification/restart, four themes/six locales/narrow/errors; no fake DNS status.
- [ ] Independent whole-branch review; fix important issues by RED→GREEN; final check.sh/scans/actionlint/compile and local candidate verification; update ledger/complete progress table/evidence. Stable sync only after gates pass; no remote actions.

Self-review: every risk maps to Task1 native/transport and Task2 HTTP/UI checks; all Task2 consumers match the two Gateway signatures. Real provider/vault/scheduler projects remain separate full-scope work.
