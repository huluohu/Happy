# M05 certificate foundation

This work continues the already approved complete Happy plan. The user has explicitly asked to continue development without a new approval at every internal phase. Choices below are implementation decisions, not newly claimed user preferences.

## Reference and scope

The public [Lucky SSL documentation](https://lucky666.cn/docs/modules/ssl/) (read 2026-10-29) describes manual certificate/key upload, path-based loading, ACME acquisition, periodic detection, renewal before expiry, and activation after replacement. DNS alias and EAB/provider behavior are also part of the eventual baseline. Public documentation is not a complete field-level runtime baseline; those gaps remain open.

First deliver an authenticated, bounded **inspection of supplied public PEM**. It does not save/import configuration, trust certificates, deploy TLS, accept keys, fetch URLs, resolve DNS or check revocation. Follow with approval-bound inventory/import, then secure key provisioning and TLS consumers. Each step is useful but none counts as complete M05 acceptance.

## Approach

Use existing Go1.27.3 `encoding/pem` and `crypto/x509`, not an external CLI or a new dependency. A separate pure parser/report builder owns the format; a Gateway method owns authentication, resource admission and lifecycle. An HTTP route uses existing strict JSON/Host/Origin/session policy. Inventory will reuse the same parser through the typed mutation gateway; do not implement an unversioned side store.

An all-at-once ACME/key store would introduce credentials and deployment policy before their secure lifecycle exists. An external command parser would weaken the gateway and platform boundaries. The standard-library inspection is the bounded first unit; this sequencing preserves all final functionality.

## Inspection contract

`InspectPublicCertificate(p Principal, data []byte, hostname string) (CertificateReport,error)` reports SHA-256 of exact supplied bytes and each DER certificate, safe subject/issuer/serial/SANs, signature/public-key algorithm, validity interval and validity at server observation time. Optional ASCII DNS/IP hostname is syntax-checked (no URL, port, wildcard, zone, whitespace, Unicode/IDNA ambiguity or DNS lookup) and checked with VerifyHostname. Input is leaf-first ordered PEM: at most64KiB,8 certificates, each DER at most16KiB. Reject malformed blocks, headers, non-certificate blocks including any private key, duplicate certificates, interspersed text and invalid adjacent issuer/signatures. Leading/trailing ASCII whitespace is acceptable; no skipped malformed block.

An incomplete final issuer is allowed and clearly reported. Self-signed terminal certificate proves its own signature, not trust. Report explicitly says trust and revocation are not checked, deployment is not configured, and key possession is not checked. Expired/not-yet-valid certificates remain inspectable and clearly flagged, including intermediate certificates. No validity/trust conclusion is inferred from parsing alone.

Metadata strings/counts must remain bounded and valid printable UTF-8; never echo raw ASN.1 errors or supplied PEM/private material in error/audit/tool output. Public material and its subject names may still be sensitive: no persistence/logging or cloud sending. Own submitted content needs authentication but no existing-object ACL lookup; subsequent stored inspection must bind object scope.

## Follow-on inventory/UI contract

Inventory/import writes require the existing subject/session/version/expiry/digest approvals, idempotency/fencing, private durable state and scoped snapshots. A certificate object must not become a network listener. Show real review/diff and a real report in all six keyed locales/four themes, with stale response invalidation, keyboard/error/empty/unknown states. Parser/HTTP work alone is not GUI completion. No actual private keys, ACME calls, system trust changes, non-loopback listeners or remote publishing are authorized in this phase.

## Verification

Synthetic project-authored Ed25519 chains only. Test strict PEM/private key/malformed-prefix handling, reordered/duplicate/non-CA chains, time boundaries/all-chain validity, wildcard DNS/IP SAN matching, request/auth/role/limits/closed/fenced paths, no state mutation, no raw input exposure, race and fuzz. Then inventory fault/restart/ACL/concurrent approvals and actual GUI interactions. Existing workflows run relevant suites; no remote CI claims. Go reference: [x509](https://pkg.go.dev/crypto/x509@go1.27.3), [pem](https://pkg.go.dev/encoding/pem@go1.27.3); pinned SDK source is the implementation authority.

## Implemented inventory addendum

Task2 now stores exact public PEM plus recomputed bound fingerprint as passive optional schema2 fields, with16object/global8MiB limits, no listener and no cross-kind name replacement. Existing object scope, approval/idempotency/three-write fencing and historical same-object restore are reused. Shared capacity admission reserves16KiB and checks all durable phases before writing; actual I/O failures remain unknown/fenced. Actual six-locale/four-theme UI reuses review/request gates and per-module receipts; remaining private-key/ACME/deployment scope is unchanged. Evidence: ../../evidence/certificate-inventory.md.
