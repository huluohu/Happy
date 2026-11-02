# M02 Backend DNS Implementation Plan

> **For agentic workers:** REQUIRED executing-plans inline, one final fresh reviewer; continuous serial M02, no parallel implementers.

**Goal:** Complete approved fixed backend DNS GUI/API/runtime/lifecycle rebinding defense.
**Architecture:** Explicit own resolver, digest-bound immutable address set, original hostname identity, literal checked dialing and TTL guard/watch cancellation; existing gateway/lifetime/store owners.
**Tech Stack:** Go1.27.3/x-net0.62 dnsmessage, Vue/TS/native controls, own Playwright/Docker.
**Spec:** docs/superpowers/specs/2026-11-02-m02-backend-dns-design.md

## Global Constraints

Spec values authoritative:1..8canonicalIPv4 pins, A+AAAA/explicit privateIPv4or127 resolver53/high, no IPv6/mapped/mixed/CNAME/TC/public/stale/OS fallback; TTL1..60 cap,2minute approval plus execute fresh-set check; Schema9 current/snapshot+all codecs,4..8compatible. Original targetHost/TLSname, no override; defaultoff, owner before DNS query, stop without resolver. Only own synthetic DNS/backend/containers; no real safety/network/cred/device/old-service changes, no material upload/push/release. Four themes/six locales; old wildcard identity/rank/ACL stays.

## Review Focus

- Any alternate dialing/pooling/WebSocket/redirect path must still use original identity and only approved current IP endpoints.
- Mixed/foreign/CNAME/truncated or racing A/AAAA answers must reject the whole lookup, never silently discard dangerous members.
- TTL failure/change must cancel pending and existing leases without late revival; no other rule's permission or lifetime inherited.
- Preview untrusted pins, stop while DNS down, execute after changed answers and restart must not turn stale data into fresh approval.
- Schema9 in snapshots/account/journal/recovery and GUI owner/session changes must not downgrade or replay network authority.

### Task1: Real protocol and policy
Files: new backend_dns.go/backend_dns_test.go, types/network_policy/upstream_tls/gateway/store/identity codecs.
Interfaces: validateBackendDNS(Spec)error, resolveBackendDNS(context.Context,Spec)(BackendDNSObservation,error), backendDNSTarget(Spec)(ip,port,bool), copy policy; consumers Task2 guard and Task3 model.
- [x] RED real UDP protocol/parser/policy/owner/pins/execute-change/schema9/current-snapshot/stop-down tests; Expected missing owner or old rejection.
- [x] Implement bounded canonical A+AAAA query/strict parser and all-answer management/CIDR check, fresh pins at preview after owner guard, before enabled execute, no DNS backend preview TCP contact, schema9 all paths.
- [x] Targeted race passes; commit with ledger.

### Task2: Actual transport and lifetime
Files: new backend_dns_runtime.go/tests, proxy/forward/shared_http/proxy_diagnostics.
Interfaces: per-forward guard ensure(ctx)error/dial(ctx,network,address)(net.Conn,error)/start/close; Task3 reads scoped observation.
- [x] RED root/name-verified HTTPS/originalHost, realWS/TTL unchanged refresh/change/NX/failure cancellation/late dial/pool/302 nonfollow/cross-rule tests.
- [x] Implement literal dial with remote verification, before-request guard/watch latch/cancel, originalHost transport/no override, close own resources/diagnostics, active-change stop gate.
- [x] Actual gateway cancel/unknown/all6writerwindows/restart/stop/reapprove tests and related wildcard/frontend/server race GREEN; commit.

### Task3: Whole GUI and final qualification
Files: web api/servicepayload/backend-dns-model/App/ConfigurationReview/diagnostics/locales/tests, synthetic browser/Docker DNS fixtures/helpers, DESIGN/UX/ci/full27 evidence.
- [x] RED detached/raw draft/validation/cross-protocol clearing/review/six-language diagnostics; implement native checkbox/resolver/hostname-port, server pins/TTL review and explicit failure recovery, no hidden fake success.
- [x] Actual UI24prefs/narrow/cancel/unknown/stop/answerchange/recovery/restart with own UDP+HTTP+HTTPS/WSS; clean-source internal Docker flow. Expected real positive bytes, forbidden contacts0, own cleanup.
- [x] One fresh whole-branch read-only review (gpt-6-astra/high), grade by user impact, one RED/GREEN Important fix pass; final fullcheck,18+2compile/scans/design audit, exact clean full Docker build/lifecycle. Mark only real results.
- [x] Update complete M02/27matrix/remaining target routing next; no materials/upload/push/release. Commit clean checkpoint.
