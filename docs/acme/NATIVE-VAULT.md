# Native ACME vault: reconstructed security contract

This document describes the 2026-11-18 reconstruction, not the unavailable
historical document or original `dd2870` source blob. See
[reconstruction evidence](VAULT-RECONSTRUCTION-20261118.md) for provenance and
failed/pending gates. This component is not an accepted complete ACME execution
flow, Docker deployment, or whole-product delivery.

## Authority and platform

`ACMEVaultBinding` is a native owner/epoch identity, not an HTTP login, management
approval, or execution token. Factories require a private Linux directory and a
separate private master file outside it. Native ownership, protected ancestry,
private permissions/ACL checks, single-link files, and an exclusive OS lock are
required. No permission downgrade, unsafe filesystem fallback, or remote CA is
provided. Other platforms are not qualified by this implementation.

Private master bytes and PKCS8 keys are not exported by the API. Ordinary
formatting/JSON redact vault and signer objects. The encrypted payload is
bounded; Stage creates P256 keys only, and the legacy native crypto.Signer
accepts SHA256 digests only. Temporary parsed scalars are cleared best-effort,
not as a guarantee against memory forensics.

## States and permitted operations

| State | Allowed | Not granted |
| --- | --- | --- |
| Key-only | Explicit native Stage, full-reference Lease/Sign, DescribeRefs | Management approval or automatic issuance |
| Fresh acknowledged enrollment | Authenticated RecoveryStore operations; native ledger claims under its own contract; DescribeRefs | Ordinary Stage, Lease, or an already-issued ordinary signer's Sign |
| Reopened enrolled (`restart_locked`) | Authenticated recovery/ledger reads and DescribeRefs | CAS, reenrollment, generic signing, or automatic execution/recovery |
| Closed, revoked, fenced, or uncertain | Close remains safe; errors remain errors | New issuance/enrollment authority or signature publication |

Key-only reopen remains a native legacy signing path; it is deliberately not
an enrolled-vault restart unlock. Recovery enrollment authenticates an
installation marker in the key envelope before initializing separate history.
Missing or invalid enrolled history must not be silently recreated. A stray
history namespace is rejected before initial key-state creation.

The existing recovery implementation uses separated derived encryption/MAC
keys and counts **every** GCM Seal attempt, including failed/cancelled work,
against its fixed bound. This reconstruction supplies the private state fields
and gates but does not reset that budget or change Store/ledger logic.

## Transactions and shutdown

All four fixed key/history files have native identity pins, including explicit
absence. Before each planned rename, the current identities and content hashes
must match the previously observed owned transaction phase. The process's own
rename advances that expectation; unrelated insertion, replacement, or in-place
content mutation must not be overwritten and silently accepted. Final ACK also
checks the exact written inode/bytes, private custody, and authenticated state.

These are finite custody observations, not a claim that an adversarial process
with the same OS identity cannot race filesystem reads. The operational boundary
requires exclusive native custody; no generic arbitrary-path writer is exposed.

Close marks the lifecycle closed, joins existing operations, and releases private
resources. Revoke serializes that entire process with Close so a revocation that
has begun cannot lose its durable write to a simultaneous Close. A completed
Close followed by Revoke still returns a closed error, not a false claim of
persistent revocation. Signatures and references are not published after a
failed final custody/lifecycle check. Uncertain writes fence the instance rather
than granting retry/restart authority.

DescribeRefs returns detached public metadata only, including in valid
restart_locked state. It does not internally use an ordinary signer or alter
write authority. Fresh issuance still needs a separately reviewed, purpose-bound,
single-use execution bridge; this vault does not supply that authorization.

## Current qualification

- Genuine native regressions reproduced the former post-sign/ACK/Close-Revoke
  failures before fixes.
- Independent review reproduced five additional transaction rebasing failures;
  the unchanged tests pass in the second candidate's targeted race run.
- The broad combined core gate timed out at its original 90-second limit. It is
  **not** replaced by component passes. The additional Store/ledger groups and
  independent rereview now passed within their recorded scopes. The exact
  current-source coverage now includes all 52 roots in the native Vault/Store/
  Describe/Ledger test files, across bounded groups. It is listed in the linked
  reconstruction evidence, not treated as single-run or complete product acceptance.
