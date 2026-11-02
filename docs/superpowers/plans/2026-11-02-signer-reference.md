# Synthetic signer reference transaction implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Native execution follows existing parent authorization; independent review before completion.

**Goal:** Verify synthetic staged references and one-time approval/publication/unknown-result semantics without enabling real custody or TLS.
**Architecture:** Private optional interface on existing pairing source; bounded Gateway RAM ledger; synthetic atomic provider only in tests. No HTTP/UI/MCP/schema/runtime binding.
**Tech Stack:** Go1.27.3 standard library, existing identity/pairing/Gateway infrastructure.
**Spec:** docs/superpowers/specs/2026-11-02-signer-reference-design.md

## Global Constraints

64stages,2operations,2minTTL, cooperative2s trusted callbacks; unrestricted authenticated owner bound to session and exact versions/all listener siblings. Production source nil; no rawsecret/ref or external action.

## Review Focus

- Lost publication reply is unknown, never automatic retry; reconcile exact ID/digest only.
- Cancel or expiry during proof must prevent dispatch; after dispatch cannot invent rollback.
- Role/session/config/sibling changes reject before publication; store generation/head compare atomically.
- Mutable returned slices and malicious source decisions cannot change approval or expose secrets.
- Restart forgets RAM receipts; cannot reconstruct permission or claim durable recovery.

### Task1: bounded stage/approval/commit/reconciliation contract
Files: internal/core/signer_reference.go, signer_reference_test.go; Gateway private fields only.
Interfaces: StageSignerReference(ctx,p,SignerStageDraft), ApproveSignerReference(p,id), CancelSignerReference(p,id), CommitSignerReference(ctx,p,id,key), ReadSignerReferenceReceipt(ctx,p,id,key); public views never include opaque reference. Backend extends signerPairSource with capture/publish/lookup and exact metadata evidence.
- [x] Write missing-method RED, then stub interfaces and behavioral RED for explicit approval/single publish/same-key receipt/cancel/no product state side effects.
- [x] Implement minimal state machine, binding digest, source snapshot and sanitized bounded callback helpers; prove GREEN.
- [x] Add RED/implement failure and concurrency cases: unknown/lost reply/lookup/no replay, before dispatch failure, expiry/cancel during proof, source changes, head contention, malformed evidence, identity/session/sibling changes, capacity/redaction/restart. Run focused race.

### Task2: review and qualification
- [x] Fresh independent security review; reproduce and fix issues with RED→GREEN.
- [x] Full scripts/check.sh, matrix, actionlint/app scans, existing real browser/owned fixture guard coverage, exact committed cleanARM64build/ownedDocker smoke. No new public API capability.
- [x] Record results/internal full27 progress and exact checkpoint; next safe scope and remaining durable production dependencies. No user material packaging/upload.
