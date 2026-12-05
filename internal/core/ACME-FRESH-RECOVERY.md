# Private fresh runner recovery, 2026-11-18

Six acme_fresh_*.go files recovered exactly from available Git blobs by matching
SHA256 entries in the archived 11-single-claim-green-command.json. Mapping and
OIDs are in sibling fresh-recovery-evidence/exact-source-hits.json. Commit 2f8bca0
is readable but its root tree is unavailable. No history/tree was invented.

This is source recovery only, NOT passed candidate acceptance. Historical batch
11 exited 1 (core compiler killed); no passing claim is inferred. The original
runner has no run method. Its gate requires fixed effect protocol; its mint
requires single-claim ledger state; Vault reconstruction is separately under
repair. Current baseline fc71951 does not supply these complete dependencies.

Scope: private once-only owned-loopback component, no public CLI/API/schema/UI,
no external CA, no generic signer unlocking, no product source listener. Pending
real run must join controller before releasing run admission, durably commit
result, recheck cancellation/scope, and return issued-not-published only.
