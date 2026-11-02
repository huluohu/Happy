# Public certificate foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** real bounded public-certificate inspection followed by approved inventory and real UI, preserving all later M05 functionality.

**Architecture:** pure core certificate parser/report, lifecycle/resource-bound Gateway read, strict authenticated HTTP route. A second unit adds typed durable inventory through existing approvals; UI consumes actual API and shared review/uncertainty state.

**Tech Stack:** pinned Go1.27.3 crypto/x509/encoding/pem, Vue3/TypeScript; no new dependency.

**Spec:** ../specs/2026-10-29-certificate-foundation-design.md

## Global Constraints

- All27 modules and all four themes/six keyed locales remain in scope.
- Isolated synthetic data/loopback tests only; no actual secrets, global/network/trust changes or remote publication.
- Inspection limits64KiB/8certs/16KiB DER; no network/DNS/trust/revocation/deployment/key-possession claim.
- Every inventory write uses existing approval/version/ACL/idempotency/fencing/audit and private persistence.

## Review Focus

- encoding/pem.Decode may skip malformed leading blocks: explicit prefix/chunk validation must reject them.
- A valid leaf can hide an expired intermediate: report each certificate's validity and aggregate all-chain time validity.
- A provided self-signed root does not establish trust: explicit not_checked trust and no deployment/possession claim.
- A read-only inspection must not mutate saved state or echo rejected key material.
- Future inventory kinds must never enter listener/preflight paths or bypass object scope.

### Task 1: Pure inspection and authenticated read API

**Files:** create internal/core/certificate.go/certificate_test.go, internal/server/certificate_test.go; modify core Gateway budgets and server route. No Spec/schema/UI change in this task.

**Interfaces:** InspectPublicCertificate(p Principal,data []byte,hostname string)(CertificateReport,error), parsePublicCertificates(data []byte)([]*x509.Certificate,error), inspectPublicCertificates(data []byte,hostname string,now time.Time)(CertificateReport,error). Report includes observedAt,sha256,certificates,hostnameStatus,chainStatus,currentlyValid,trust/revocation/keyPossession/deployment explicit unverified states.

- [x] Write synthetic tests for correct chain/metadata/time/DNS+IP; reject malformed/skipped blocks, private key, headers, duplicate/reordered/nonCA chain, resource/hostname bounds.
- [x] Run focused test and observe missing-feature RED.
- [x] Implement strict parser/report and lifecycle/admission Gateway wrapper (two concurrent inspections, no state writes). Add POST /api/certificates/inspect strict64KiB escaped JSON body budget512KiB, existing Host/Origin/session policy.
- [x] Add real HTTP tests for anonymous/viewer/authentication, strict fields/method/size, wrong Origin/Host, invalid PEM and state remains unchanged; test closed/fenced/admission and fuzz.
- [x] Run focused race tests and record exact evidence, commit task. Do not describe read inspection as saved import/UI completion.

### Task 2: Approved durable inventory and actual UI

**Files:** core types.go/config_validation.go/gateway.go/audit.go/service_summary.go, new certificate_inventory.go/test; generic restore context in ipdb_restore.go; server certificate.go/test; Vue CertificateView.vue, shared ConfigurationReview/api/locales/App and request-gate utilities/tests; DESIGN/UX/CI/evidence.

**Interfaces:** Spec.CertificatePEM string (public material only, max64KiB); kind certificate. PreviewPublicCertificate(p,name,pem string,enabled bool)(Plan,error); ReadPublicCertificate(p,name,hostname string)(CertificateInventoryReport,error); PreviewCertificateRestore(p,name string,version uint64)(Plan,error). CertificateInventoryReport{name,version,enabled,report:CertificateReport}. Historical restore context carries explicit operation certificate.restore vs ipdb.restore; same saved-object/current-base checks, no whole-config rollback. Limit16 certificate objects; global8MiB durable-state cap retained. Inline PEM is private-state data with existing object-scope projections; assistant summaries expose only SHA256, never PEM.

- [x] Write RED tests for approved import/no listener, matching stored hash, duplicate-key retries vs content changes, viewer/object scope, expiry/cancel/stale version, two concurrent approvals, private material rejection through every write path,16object cap and mixed fields; same-name cross-kind replacement rejects.
- [x] Implement minimal passive certificate kind in existing gateway; never reserve listener/preflight or collide with other passive objects. Reuse three durable writes and fence unchanged. Add same-object historical restore and metadata read APIs.
- [x] Test all six before/after-write injected fault phases and restart; disabled metadata is inspectable with enabled=false, re-enable/restore requires fresh approval, unrelated config survives. Corrupt saved PEM rejects Open. Real strict HTTP create/read/restore routes use object authorization and bounded JSON.
- [x] UI: canonical native file input plus name, bounded PEM read; inventory list max16 with inspect/disable/re-enable, same-object historical selector. Shared ConfigurationReview shows before/after public fingerprints instead of raw PEM and explicit public-only impact. Keyed metadata/report labels clearly say trust/revocation/key-possession not checked and TLS not deployed.
- [x] Before UI code, RED test shared asynchronous request identity/version gate and fingerprint projection; reuse for IPDB and certificates rather than add a parallel owner. App owns all cross-view mutation receipts/unknown/session blocking. Draft/file preserved on tab/theme/locale, cleared on logout; no data in URL/storage.
- [x] Test actual browser empty/import/approve/hash/domain mismatch, duplicate submit, invalid/private material, disable/re-enable/history restore and stale response removal; keyboard, narrow viewport, six locales/four themes and sibling IPDB navigation. No actual private keys or TLS deployment.
- [x] Independent review with one TDD fix pass, full check.sh/scans/compile/actionlint/UIaudit/package+SBOM verification; update full technology ledger, commit and fast-forward clean stable with byte/hash comparison. No remote publication or platform-runtime claims.

Review focus remains strict parsing/printable identities, approval binding/unknown recovery, passive objects avoiding listener paths, stale UI response/receipt protection and all consumers omitting raw material from model summaries. Scope self-check: all APIs are named above; Task1 parser/report is reused, saved imports are additive schema2 optional fields; existing configs remain readable. Final ACME/key/deployment functionality stays pending explicitly.

Completed Task2 code7eeb623/UI22ba495; fresh review and one fix pass completed. Actual native and injected transport browser evidence, full quality gates and remaining scope are in docs/evidence/certificate-inventory.md. Stable fast-forward/hash verification follows the evidence commit; no remote publication or full M05 claim.
