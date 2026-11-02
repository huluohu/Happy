# Controlled Business Network Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL superpowers:executing-plans inline; TDD and one fresh final independent security/UX review.

**Goal:** Make explicit private TCP/UDP/HTTP container chains usable while preserving safe defaults and per-operation authority.
**Architecture:** optional typed policy + immutable core management-port reservation; shared runtime source admission; existing service form/review extended via canonical controls; internal-only Docker fixture and separate OS scanning.
**Tech Stack:** Go1.27.3 net/netip, existing HTTP/TLS/UDP; Vue/TS native fields/shared tokens; existing Docker/Compose.
**Spec:** docs/superpowers/specs/2026-11-01-business-network-design.md

## Global Constraints
Nil policy remains loopback; private-v1 only RFC1918 literal listeners/high ports, explicit sourceCIDRs<=8 and targetCIDR; no DNS/public/wildcard/IPv6 in this slice. Enrolled unrestricted owner only; no preapproval private dialing; reserved management port; disable-before-policy/target change. No host network/firewall/socket/real credential change or public publish. Old artifacts traceable, four themes/six locales, other platforms/27modules retained.

## Review Focus
- Old/scoped/bootstrap authority or mutated policy cannot create an external listener/dial.
- Alias IP/management port, invalid CIDR or wrong protocol cannot bypass policy.
- TCP/HTTP/UDP actual socket source, not headers, controls admission without leaking slots.
- Changes/unknown/restart cannot silently broaden approved flows or UI race state.
- OS scan provenance/input and deployment examples cannot require privileged host/network/socket access.

### Task 1: typed policy and controlled runtime
**Files:** internal/core/network_policy.go/tests, types.go, gateway.go, account_policy.go, forward.go/listener.go/proxy.go/udp.go/service_summary.go; cmd/happy startup port mapping and tests; server capability.
**Interfaces:** Spec.Network *NetworkPolicy{Mode,SourceCIDRs,TargetCIDR,HTTPAuthority}; trusted OpenOptions.ManagementPort; private validate/admission helpers. No new network-changing HTTP endpoint: existing preview/execute.
- [x] RED validation/authority/no-contact/copy/management-port/stop-required tests, then minimal implementation and focused race GREEN.
- [x] Runtime TCP/HTTP/UDP source ACL and authority/target-binding regressions using owned loopback fixtures; preserve existing limits/unknown semantics; small commit.

### Task 2: real workflow and isolated container evidence
**Files:** web/src/service-network-model.ts/tests, api.ts/App.vue/service-payload/ConfigurationReview/locales; DESIGN/UX contract; internal-network Docker fixture/docs; CI/progress/evidence.
**Interfaces:** server canConfigurePrivateNetwork capability; UI NetworkDraft→typed policy shared payload; existing review and mutation gates.
- [x] RED payload/draft/role/late response coverage; implement six-locale shared fields/risk review, no palette change.
- [ ] Actual browser/API internal Docker success+denied source+cancel/changed approval/stop/restart for TCP/HTTP/UDP; four themes/six locales and keyboard/narrow/open select.
- [x] Verify official scanner provenance; separate bounded local OS scan or precise permission/tool blocker, no host install/socket/cloud upload.
- [ ] One independent review and fixes; full relevant gates, retained platform matrix, final artifact/context and versioned Library delivery with exact evidence/remaining scope.

Self-check: two bounded deliverables, no final-scope deletion. User chose safe explicit configuration; private-literal limits and enrollment requirement are conservative engineering calls, not claimed production network authorization.


## Final bounded handoff

Core/runtime and real UI subset passed after independent fixes; current safe source commits d178ede/12cd617/8d846a5. Task2's final clean-source Docker/archive promotion remains BLOCKED by registry metadata/export stalls and retained test resources, not by a pending approval. No new user download package promoted. Native OS popup selection remains manual; full latest scanner-helper execution unqualified. See evidence/business-network/README.md and validation.json. Do not mark the full product, all platforms or all OS/development dependencies clean. Resume with Docker environment diagnosis/qualification rather than new feature expansion.

Runtime/browser subset is green; the combined browser line remains unchecked because native macOS popup selection is manual/unverified.
