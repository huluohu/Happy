# Public DER input implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement task-by-task.

**Goal:** Real single-public-DER inspection/import through the existing safety chain.
**Architecture:** Normalize bounded DER to canonical PEM, preserving legacy exact PEM identity and existing gateway owners. Explicit typed input and report evidence prevent format/hash ambiguity.
**Tech Stack:** Go1.27.3 standard x509/pem/base64; existing Vue3/TypeScript/native controls.
**Spec:** docs/superpowers/specs/2026-10-29-public-der-design.md

## Global constraints

Stable58bebae base, separate feat/public-der worktree. DER1..16384 bytes; PEM1..65536/eight certificates unchanged. No new dependencies/schema/real secrets/remote changes/trust/network services. Six locales/four themes; visual pilot not merged.

## Review focus

- Binary trailing whitespace or a second certificate must fail, unlike permitted textual PEM whitespace.
- Original input digest and normalized PEM digest must never be conflated.
- Rejected/canceled or stale approvals must not persist normalized input.
- Same filename/new bytes or format change must invalidate pending read/preview.
- Malformed/private DER must not echo source or produce a trusted/deployed state.

### Task 1: bounded core and HTTP chain

Files: add internal/core/certificate_der.go, internal/core/certificate_der_test.go, internal/server/certificate_der_test.go; modify core/certificate.go and server/certificate.go.
Interfaces: InspectDERPublicCertificate(p Principal,data []byte,hostname string)(CertificateReport,error); PreviewDERPublicCertificate(p Principal,name string,data []byte,enabled bool)(Plan,error). Legacy methods unchanged.
- [ ] Write RED core tests: normalized hash/input hash/cert identity; exact reject keys/trailing/concatenation/limits; approval/cancel/session/object/version/idempotency/restart/export roundtrip.
- [ ] Run focused core tests, record intended failure.
- [ ] Implement bounded PEM armor and shared admitted inspector/report evidence, wrapper preview through existing validator.
- [ ] Write RED strict HTTP tests for explicit der base64 inspect/preview/export; both/none/noncanonical/size/scope/session/Origin; no inspection mutation.
- [ ] Implement explicit material input and bounded strict base64 decode inside existing HTTP admission.
- [ ] Run native focused tests and existing PEM regressions; commit.

### Task 2: actual six-language file workflow

Files: add web/src/certificate-input.ts and web/tests/certificate-input.test.ts; modify CertificateView.vue, CertificateReport.vue, api.ts, locales.ts, UX-CONTRACT.md.
Interfaces: certificateFileInput(file:Pick<File,"size"|"arrayBuffer">,format:"pem"|"der"):Promise<{pem:string}|{der:string}>. Input/error contracts use existing APIError codes.
- [ ] Write RED: exact binary base64 including high bytes; PEM exact UTF8; format sizes, empty/oversize/invalid format; changing-input response rejection remains shared gate.
- [ ] Implement byte-safe bounded helper and native format field; include format in read/preview invalidation and report source/hash messages.
- [ ] Run frontend format/lint/typecheck/unit/build; actual synthetic DER pre-import report→preview/cancel and apply/read/export/download, PEM regression and format invalidation, six locales/four themes/narrow focus.
- [ ] Independent final review, fix regression tests first; full check.sh/race, relevant fuzz/scan/workflow and package/compile validation; update evidence/progress/acceptance/CI without claiming platform/full-M05 completion. Commit and only then sync stable if clean approved development scope.

Self-review: all five risks map to native/HTTP/file helper/browser assertions. No separate private-key/provider project mixed into this slice. No repeated design approval requested because user and parent explicitly authorized ongoing plan execution and routine implementation choices.
