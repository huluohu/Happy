# M02 Exact IDNA Domain Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL executing-plans, inline continuous serial execution, one final fresh read-only reviewer, no parallel implementation.

**Goal:** Exact IDNA domain workflow from typed draft through authoritative review/certificate/SNI/routing/redirect/legacy restart.
**Architecture:** One core canonical name/authority owner, ASCII persisted under existing schema, strict new-input validation with exact same-object legacy compatibility; browser advisory shared helper and existing approval/state owners.
**Tech Stack:** Go1.27.3/x/net/idna0.62.0, existing Vue3/TypeScript/native controls and own Playwright/Docker.
**Spec:** docs/superpowers/specs/2026-11-02-m02-domain-design.md

## Global Constraints

Only M02; wildcard explicitly rejected/unclosed, next domain subflow. No real credentials/security/network/device/old-service/upload/push. Canonical ASCII output<=253bytes/63label, explicit existing listener port, non-transitional profile, source/target/Origin/CORS constraints unchanged.4/5/6/7 load unchanged, no downgrade, only same-object unchanged invalid legacy LDH compatibility. Four themes/six languages/shared owners, native NAS/router qualification separate.

## Review Focus

- Browser and server canonicalization differences must fail visibly, never change approval after consent.
- Invalid legacy ACE names must remain stoppable without permitting a new object/Unicode alias or migration rewrite.
- Wire trailing-dot/case equivalence must not bypass source/management/port/SNI/route precedence or mint a request-selected redirect target.
- Equivalent TLS list entries must conflict before certificate pairing/digest, including Unicode and A-label duplicates.
- Literal/mapped IPv6/numeric/width/bidi/empty labels and wildcard spellings must never cross into target or management authority.

### Task1 — Authoritative domain and true core flow

Files: new internal/core/domain_name.go/test; gateway preview, frontendTLS proposal/state comparison, shared_http/proxy host comparison; go.mod/sum.
- [ ] RED canonical profile/input/wire/legacy vectors and real gateway preview/conflict/TLS/redirect/restart test.
- [ ] Implement canonicalBusinessDomain(string)(string,error), canonicalBusinessAuthority(string)(string,error), wireDomainEqual/wireAuthorityEqual; keep legacy validation owner for disk states. Normalize copied Spec before first validation, gate normalization error to exact unchanged existing object after mutex/ACL. Normalize copied TLS inputs with existing-listener-only legacy fallback.
- [ ] Related native race passes, commit checkpoint. Expected true ASCII saved/reviewed and safe errors, not merely parser success.

### Task2 — Actual user workflow

Files: new web/src/domain-name.ts/tests, service-http-model, frontend-tls-model, App/TLS existing controls/locales, DESIGN/UX, owned browser/material helper.
- [ ] RED advisory canonical rendering and list aliases/duplicate/legacy/payload fixtures. Native controls retain original draft; review displays server canonical after.
- [ ] Real UI U-label/case/trailing-dot creation/cancel/approval/SNI/HTTP308-to-HTTPS, equivalent conflict/cert mismatch, reload/stop/restart,24preferences/narrow/focus. Exact old invalid ACE may stay unchanged; no hidden frontend authorization.
- [ ] Frontend gates and actual browser pass, commit.

### Task3 — Qualification and remaining M02

Files: existing owned network fixture/helper, internal evidence/CI/progress/all27/platform matrix.
- [ ] Actual container IDNA routing+verified SNI+upgrade and restart under same own network, no new host publication.
- [ ] One fresh final read-only review, one RED/GREEN fix pass; final full native/frontend gate, matrix/scans/design audit, exact clean-source full build/actual lifecycle/own cleanup.
- [ ] Report precise qualified scope, unresolved wildcard/remaining routing/auth/platform/production gaps; next only M02, no packages/uploads.
