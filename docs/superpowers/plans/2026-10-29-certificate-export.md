# Public certificate export and inspection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** verified public-only downloads and truthful pre-import file inspection through actual API/UI.

**Architecture:** Gateway snapshot-bound export with strict attachment route; bounded digest-validating frontend transport; shared Blob lifecycle and report owners. Existing mutation/uncertainty contracts remain intact.

**Tech Stack:** Go1.27.3 stdlib, Vue3/TypeScript/WebCrypto; no new dependency.

**Spec:** ../specs/2026-10-29-certificate-export-design.md

## Global Constraints

- Isolated synthetic public materials and loopback tests only; no real private keys/accounts, trust/TLS/system-network changes or remote publication.
- Four molin/jize/cangqiu/yaolu themes and six keyed locales remain required.
- Export64KiB maximum; request binds version/SHA256/name; temporary browser link60s; server ACL is always authoritative.
- No trust/revocation/key-possession/deployment conclusion from inspection/export. Full27-module scope remains.

## Review Focus

- Stale UI must not export a newer object under an older filename/hash; test both request binding and received bytes.
- An expired/disabled public certificate is still exportable without appearing valid/trusted.
- A slow response or expired link must not retain a usable local URL after navigation/logout/version changes.
- Corrupted/mixed response headers/body must fail before download preparation.
- Draft inspection must not look like saved inventory or mutate config/approvals.

### Task 1: Snapshot-bound export and real download UI

**Files:** new core certificate_export.go/test; server certificate.go/test/server route; api.ts, new download-artifact.ts/tests, certificate-model/tests, CertificateView/locales; audit App Blob owner reuse.

**Interfaces:** ExportPublicCertificate(p Principal,name string,version uint64,sha256 string)(CertificateExport,error), CertificateExport{Filename,ContentType,Content,SHA256,Version}. POST /api/certificates/export requires name/version/sha256; response exact bytes plus X-Happy-SHA256/X-Happy-Config-Version. Frontend exportCertificate(name,version,sha256):Promise<CertificateArtifact> validates bounded streamed response/digest. BlobArtifact.replace(blob)/clear owns URL lifecycle; CertificateDownloadToken binds name/version/sha/expiry.

- [x] Write RED tests for exact bytes/digest/viewer/object ACL/expired session, disabled/expired certificates, stale hash/version, concurrent updates, no state mutation, resource/lifecycle/corruption boundaries and strict HTTP attachment.
- [x] Implement minimal Gateway freeze/validate/recheck and route; verify race GREEN.
- [x] RED client tests: digest/header/filename mismatch, oversized stream, expiry/version/input invalidation and Blob revocation. Implement shared owner and reuse audit's existing owner without changing its policy.
- [x] Add real UI prepare/download with source/version/hash/60s expiry and clear bounds in six locales. Verify actual browser download bytes/hash/filename and error states.

### Task 2: Pre-import inspection with shared report and stale-read recovery

**Files:** CertificateView.vue, new CertificateReport.vue, certificate-model/tests, locales; API read unchanged.

**Interfaces:** discriminated CertificateInspection result source file vs inventory, shared CertificateReport renders CertificateReport+locale only. Existing /api/certificates/inspect consumes selected file without creating state.

- [x] RED model/interaction coverage distinguishes file from inventory, invalidates file/hostname/version/session responses and never treats empty/stale result as success.
- [x] Add public-file inspection before import, shared report, clear source labels, inventory refresh and visible config_conflict recovery. Preserve file/name on preferences/navigation and remove ephemeral artifacts when leaving.
- [x] Actual browser: unsaved file/expired/mismatch/private-marker/error cases, no config version change, saved read/export, keyboard/narrow viewport/locales/themes and audit export sibling smoke.
- [x] Independent whole-change review and one fix pass; full related gates/security/compile/actionlint/UIaudit/candidate checks. Commit code/evidence, update complete technology table, clean stable sync/hash verification. No full M05/platform/release claim.

Self-review: Task1 exports actual saved content; Task2 only reuses the existing inspection read contract. Shared report and Blob ownership avoid equivalent local implementations. All interfaces and bounds are explicit; remaining ACME/private-key/deployment scope is unchanged.

Implemented backend2356740/UI1ffa33b. Fresh independent review approved; author-observed long-name wrapping fixed and verified without page overflow. Full evidence is docs/evidence/certificate-export.md; stable fast-forward is verified after the evidence commit. No real keys/ACME/trust/TLS or full M05 claim.
