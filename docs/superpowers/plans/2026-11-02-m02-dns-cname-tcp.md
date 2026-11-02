# M02 CNAME/TCP Implementation Plan

> **For agentic workers:** REQUIRED executing-plans inline, TDD, one final independent review. Only M02 serial.

**Goal:** Full controlled alias and TCP fallback workflow without relaxing DNS authorization.
**Architecture:** Bounded explicit transport and chain interpreter, alias+pin approval, existing lifetime/fence and GUI.
**Tech Stack:** Existing Go/x-net dnsmessage, Vue/TS, own DNS/Playwright/Docker.
**Spec:** docs/superpowers/specs/2026-11-02-m02-dns-cname-tcp-design.md

## Global Constraints
Max8CNAMEedges,16RR/section,4096bytes,750ms shared UDP/TCP query,1600ms whole observation,TTL1..60; same resolver only. IPv4-only; no external probes, real DNS/settings/credentials/old-service operations, no uploads/push/releases. Schema10 for alias current/history; direct DNS9 compatible, original identity, approval/denial fence remain. Four themes/six languages.

## Review Focus
- Alias change with identical IP, across A/AAAA or during approval/renewal, must revoke rather than heal.
- Truncated unauthenticated question or partial TCP frames must not expand contact/timeout/size bounds.
- Inline and follow-up chains must share depth/TTL/cycle and negative-proof rules.
- TLS names, management guards, snapshots and unknown receipts must not lose alias binding.
- Slow DNS must leave management reads available and cancellation must close owned connections.

### Task1: Protocol and binding
Files backend_dns_query.go,new cname_tcp_test.go,backend_dns.go/wire/runtime; policy copy/schema tests.
Interfaces resolveBackendDNS returns CNAMEChain plus pins/TTL; persisted BackendDNSPolicy.CNAMEChain bound by existing digest; unchanged direct policies nil.
- [x] Write/run RED real UDP/TCP chain/transport/binding tests.
- [x] Implement strict transport/chain and deep copy/validation/management/runtime compare.
- [x] Targeted race GREEN and commit.

### Task2: User workflow
Files web api/locales/ConfigurationReview/App/tests; browser and network fixture/helpers.
Interfaces server-owned cnameChain shown in review/diagnostics; draft clears it; fixture serves own CNAME/TCP.
- [x] RED model/review/six-language assertions; implement explicit chain/failure explanation.
- [x] Real GUI (container final qualification remains Task3): and isolated network chain/TCP/originalTLS/alias-change/recovery/restart tests.
- [x] Commit independently verified workflow.

### Task3: Review and qualification
- [x] One fresh independent whole-range review; one TDD Important fix pass.
- [x] Final whole-source format/lint/typecheck/unit/race/build/scans, clean-source ARM64Docker+DNS and existing regression, compilation only platform matrix.
- [x] Update internal evidence/whole27/M02 remaining list, preserve raw failures; commit clean checkpoint; no external materials.
