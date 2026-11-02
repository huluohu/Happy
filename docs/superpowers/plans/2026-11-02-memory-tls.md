# In-memory TLS protocol adapter implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Native TDD and one fresh independent review.

**Goal:** Prove actual TLS handshakes/verification/rotation over net.Pipe without a real frontend or production secret.
**Architecture:** Private candidate certificate adapter, pinned guarded signer, internally allocated net.Pipe pair, opaque bounded session; existing approved model/journal gates preserved.
**Tech Stack:** Go1.27.3 crypto/tls/x509, existing Gateway leases, no dependencies/UI/schema.
**Spec:** docs/superpowers/specs/2026-11-02-memory-tls-design.md

## Global Constraints

No real listen/dial/userkey/persistent credential/production provider/ACME/trust store/mount/API/materials/push. Explicit testroots, standard verification, TLS1.2..1.3;2s handshake+IO,64KiB maxexchange,128existing borrow bound; no raw conn/key/config returned.

## Review Focus

- Provider chain/key must match approved inventory, not metadata-only model success.
- Neither nil roots nor optional identity check can disable normal TLS verification/use OS trust.
- Handshake failure/cancel/close must join goroutines and release lease exactly once.
- Revocation/rotation preserve immutable old certificate and reject subsequent unauthorized work without retroactive-erasure claim.
- Opaque diagnostics and context/Close races must not expose signer/session data or deadlock.

### Task1 Protocol and tests
- [x] Missing method RED; interface/stub then actual handshake/exchange RED. Implement pinned config, guarded signer, net.Pipe and bounded lifecycle; positive GREEN.
- [x] Actual6algorithm/version matrix, negative trust/name/time/provider/key/version/SNI, cancel/deadline/close/rotation/revoke/resource/redaction tests; correct RED→GREEN findings.

### Task2 Qualification and scope closure
- [x] Fresh independent review and necessary RED→GREEN fixes.
- [x] Full Go/frontend/matrix/workflow/scans, existing browser/ownedDocker from clean source and cleanup evidence (separate from memoryTLS protocol proof).
- [x] Internal progress and exact checkpoint; identify real-provider/frontTLS/trust boundary and next independent planned module, no extra synthetic expansion or user artifact.
