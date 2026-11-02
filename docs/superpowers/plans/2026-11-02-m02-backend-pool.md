# M02 backend pool Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans. Native serial implementation; one fresh whole-branch reviewer at end, no parallel implementers.

**Goal:** Actual approved multi-backend health/selection GUI/API/runtime lifecycle without replay or implicit address fallback.
**Architecture:** Optional bounded pool projects each member into existing single-target policy/TLS/DNS machinery; immutable runtimes own transports/health with pre-dispatch selection. Whole-rule revocation and existing transaction gateway remain authoritative.
**Tech Stack:** Existing Go1.27.3 net/http/tls/dnsmessage/context,Vue3/TypeScript; no new dependency.
**Spec:** docs/superpowers/specs/2026-11-02-m02-backend-pool-design.md

## Global Constraints
OnlyM02; existing fourthemes/sixlocales; synthetic/privatefixtures only; no realcredential/network/settings/oldservice actions; no upload/push/release.4..11compatible/selectiveSchema12. Preserve OS43High/remoteCI/device/manualqualification gaps and raw failurelogs. Existing enrolled owner authority and bounded approvals, no metadata upload beyond specifically approved audit.

## Review Focus
- Secondary member management/intermediary/cycle escape must fail just like primary (Task1).
- DNS changes on unused secondary must revoke whole running stream and survive TLS reapproval (Task2).
- Retried POST/GET with idempotency header or reused transport never duplicates; WS remains one member (Task2).
- Slow probe/cancel/configwithdrawal/Close must not hold management lock or continue work (Task2).
- Editing/copying/loading different services cannot retain invisible secondary credentials/pins/policies (Task3).

### Task1: Policy and transaction ownership
Files backend_pool.go/tests, types/gateway/backend_dns_execution/network/config/schema codecs/service_summary.
Interfaces BackendPoolPolicy/BackendTarget, backendSpecs(Spec)[]Spec, validateBackendPool(Spec)error, observeBackendPool(Principal,Spec)(Spec,error), hasBackendAuthority(Spec)bool.
- [ ] JSON behavior RED for malformed/ignored policy, deep copy/digest/secondarypolicy/management/cycles/schema12/historicalroundtrip.
- [ ] Implement projections, independently observeDNS, stripclientpins, owner/stop-first/managementgraph, combinedcancellable preflight/unknownreceipts/fence and Schema12codec compatibility.
- [ ] Targeted race GREEN and oldDNS/identity/config regressions, commit.

### Task2: Actual runtime health/selection/no-replay
Files backend_pool_runtime.go/tests, proxy/forward/diagnostics/sharedHTTP/fences.
Interfaces newBackendPoolRuntime(Spec,*forward)(*backendPoolRuntime,error), start/close/diagnostic, RoundTrip and request selection; no production testhooks.
- [ ] RED actual own HTTP/TLS/DNS peers: primary/priority/roundrobin, allfailed/healthrecovery/stale, badsecondaryDNS/managementguard, POST/GET disconnectcounts, streams/cancel/stop/restart/concurrentmutation.
- [ ] Implement bounded sequentialHEAD worker, pernodeTCP/TLS/DNS transport, immutable per-request selection, zero retries, closejoin/fullrevocation, live diagnostics.
- [ ] Targeted race/repeated races and combined existing M02 regression, commit.

### Task3: Whole product flow
Files web/src/backend-pool-model.ts and shared existing form/API/payload/review/locale owners, tests; browser/fixture/container helpers; DESIGN/UX/ci.
- [ ] RED detached editor/payload validation,6locale keys and behavior; implement canonical optional pool form/review/status, firstinvalidfocus, no pin/trust/state leakage.
- [ ] Actual browser success/failedprobe/recovery/cancel/unknown/stop/restart and24prefs/narrow; actual cleanDocker HTTP/TLS/WS/WSS selection/no-replay and owncleanup.
- [ ] One fresh independent review of whole committed range; regrade and one TDDfixpass, no extra reviewround.
- [ ] Exactfinal full local gates/actualGUI/cleanDocker; internal ledger/fulltable/platform/nextscope updated, cleancommit; noexternalmaterials.
