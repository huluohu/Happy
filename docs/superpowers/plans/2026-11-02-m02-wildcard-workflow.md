# M02 Single-Label Wildcard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL executing-plans inline, continuous serial; one final fresh read-only reviewer, no parallel implementation.

**Goal:** Complete typed HTTP one-label wildcard GUI/approval/TLS/routing/redirect/revocation/restart workflow.
**Architecture:** Distinguish canonical pattern identity, concrete wire identity and policy expression membership; host rank before path. Reuse shared listener/source/approval owners with route-generation revocation and Schema8.
**Tech Stack:** Go1.27.3/x-net0.62 IDNA+offlinePSL, Vue3/TS/native controls, existing own Playwright/Docker.
**Spec:** docs/superpowers/specs/2026-11-02-m02-wildcard-design.md

## Global Constraints

Only M02, other modules/M04stash frozen. One leftmost label, no apex/deep/public-suffix/management/numeric/IPv6/wire-star expansion. Exact scope reserves before paths, no fallback. Exact concrete SNI/Host comparison never wildcard. Plaintext permissions expression-specific; concrete redirect/headers fixed approved port. Schema8 floor across all writes, old4..7 unchanged. Generation revocation cancels pending and established WS/WSS with sibling reconnect cost. Strict Origin/CORS/legacy unchanged; four themes/six languages. No real credentials/network/device/old services/delivery/upload/push; native platforms compile-only unless actual evidence.

## Review Focus

- Host specificity must win before path and selected-source checks, including stopped exact/deep rules.
- Wildcard matching must never be substituted for exact SNI/Host anti-fronting or expression approval membership.
- Route changes must revoke stale selected/pending/late WebSocket leases, not just currently attached tunnels.
- New wildcard state/snapshots/account/recovery/unknown paths must remain Schema8 and cannot be read as7.
- Concrete redirect/upstream Host must come from validated matched canonical name+approved port; no raw/forwarded authority or literal star.

### Task1 — Core full protocol and revocation

Files: new internal/core/domain_pattern.go/test, domain_name/proxy_host/proxy/http_upgrade/frontend TLS state/group/runtime/gateway; shared listener/websocket; schema validators.
- [x] RED pattern/rank/cert/management tests and actual HTTP+TLS flow with exact priority/apex/deep/source/308/concrete Host/anti-fronting.
- [x] Implement canonicalBusinessPattern, patternRank (wire actual only), routeAuthorityRank/concreteMatchedAuthority and certCoversPattern. Preserve wireDomainEqual exact and raw-input owner.
- [x] RED stale-route/pending and attached WS generation tests; implement bounded signature/generation invalidation and context-aware attach. No unrelated global stop.
- [x] RED Schema8/no-downgrade/old-version rejection/legacy tests, implement complete floors and enrolled-owner guard; targeted race GREEN and commit.

### Task2 — Actual user flow

Files: web domain-name/models/App/TLS/ConfigurationReview/locales/tests, DESIGN/UX; owned material/browser helpers.
- [x] RED pattern advisory/raw snapshot/subset/duplicate and original/canonical review tests; implement native existing controls/help with exact-scope/PSL/cert/plaintext/reconnect/rollback boundaries.
- [x] Actual GUI Unicode-pattern draft/cancel/save, wildcard SAN stage/reject concrete-only, full group/priority/308/WSS/anti-fronting/stop/path miss/restart/unknown24preferences/narrow, preserve legacy exact regression. Frontend gate passes; commit.

### Task3 — Final closure

Files: owned container fixture/helper, workflow/internal full27+M02/platform evidence.
- [x] Actual internal wildcard/exact two-cert/source-isolation/Host/concrete redirect/stopped/no-fallback/rotation/unknown/expiry/restart8; no new host port or production material.
- [x] One fresh final read-only review, one RED/GREEN fix pass; complete final native/frontend gates,18+2compile/scans/design audit, clean-source full Docker build/actual lifecycle and own cleanup.
- [x] Accurate full M02 remaining target/DNS/multi-target/auth list and next ONLY M02; no user material upload.
