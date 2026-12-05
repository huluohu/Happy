# Native key-only preparation adapter (candidate)

This is a bottom-layer native adapter, not a CLI, installed issuer, approval,
network permission, or complete ACME user feature. Main/controlling-TTY wiring
is deliberately absent. The eventual CLI must open its fixed controlling TTY
**before** reading private config, master or custody, like local identity setup.
The native confirmation callback is not a substitute for that production rule.

## Interfaces

`PrepareACMEKeyOnly(ctx, privateConfigPath, confirm)` returns a detached public
state/config hash/installation ID. It creates a new key-only vault and exactly
one account and one leaf key, saves a fixed `native-prepared.json` receipt, then
closes. No enrollment happens. Cancellation before confirmation writes nothing.

`OpenACMENativePrepared(ctx, privateConfigPath)` verifies the same input/receipt,
opens key-only material and returns an opaque handle with only Close, redacted
JSON and formatting. It exposes no Vault, Stage, Lease or Sign method. A future
core-only same-process enrollment/installation bridge is separate work.

The config is a <=128KiB, private native file, absolute clean path. Its canonical
encoding recursively sorts object keys and contains no insignificant whitespace,
duplicate keys, unknown fields or null root values. Exact required fields:

- version: 1
- vault: existing absolute owner-private directory, 0700
- master: existing absolute private master file outside vault, original native format
- installation, issuer, account, sourceService: existing name syntax
- binding: owner (64 lowercase hexadecimal), epoch (positive uint64)
- identityEpoch: 64 lowercase hexadecimal
- directoryURL, address, termsURL: unchanged native .test/loopback restrictions
- transportCertificates, issuerCertificates: DER certificates encoded as JSON base64 arrays, existing trust validation

Owner and identity epoch are **claimed uninstalled material bindings**, not
verified account authority. A long-lived service must independently require its
current formal issued owner, current identity and source before installation.
The adapter never authenticates a web request and is not exposed as HTTP.

Master generation/password policy is not added or changed. The caller supplies
existing custody material. No private key or master bytes appear in the receipt
or public result; receipt contains public refs and frozen installation metadata.

## Custody and persistence

Before confirmation, input inode/bytes and native directory/master inode/hash
are captured using existing private file/ancestry/ACL checks. All five fixed
vault/history/receipt destinations must be absent. After confirmation input is
re-read; the private factory helper compares the captured custody after opening
and before even creating vault.lock. It rechecks the fixed destinations' absence.
The original Vault custody and inode/content pins protect later writes. Public
Create/Open delegate with no expected snapshot and retain every original check.
No permission fallback or arbitrary output-path allowlist is added.

Receipt publication uses the same held os.Root, a fixed O_EXCL destination,
0600 checks, file fsync, directory fsync, and exact content/inode readback.
Partial creation/Stage/receipt failure preserves artifacts as incomplete; no
cleanup, reset, overwrite, automatic retry or fallback key creation occurs.
Loading authenticates full refs via DescribeRefs and requires key-only state.
An enrolled reopen remains restart_locked and is rejected by this adapter.

These are finite observations under exclusive native custody, not a guarantee
against an adversarial process continuously racing under the same OS identity.

## Remaining integration and qualification

- No command-line flag, controlling TTY route, main startup or server catalog wiring.
- No enrollment, issuance, recovery unlock, external CA, renewal, inventory publication or TLS deployment.
- Explicit review ID/config hash confirmation is a native seam; a final CLI must display a meaningful plan before confirmation.
- Native permission and platform constraints remain those of the existing Linux Vault.
- Independent review and exact-source test evidence are required before integration.

## Candidate verification (2026-11-18)

Product source at a246164: native adapter SHA256
`bec2e1e0a0285022629c1f9eec7ee2bac8a556630e90944009d897b071101f26`;
Vault SHA256 `f7ebb877886e6cf4639cc84244c60e84c8de11a27abfae8e56d9afd3544d60a2`.

Frozen targeted race run: 24 roots / 55 nodes PASS, 10.122 seconds, exit 0,
original 90-second bound, -p=1 and core compiler -c=1. Ten new native preparation
roots and fourteen original Vault/independent transaction roots were selected.
The new roots cover key-only actual reopen, cancellation, input content/inode
replacement, root/master replacement before lock, nested duplicate input,
existing receipt and enrolled rejection, late receipt, invalid permissions/
symlink/null/unknown/cancelled input, and authenticated ref tampering.
Original roots include ordinary Create/Open/sign reopen, external master,
directory replacement, owner/epoch/double-open, Revoke/Close joins, late signing
custody and Stage ACK, FIFO/symlink, and all five independent transaction cases.
Core go vet exit 0. Final Go input hashes rechecked equal tested inputs.

Preserved development failures: missing-API compile RED; schema field-count
failure; true root/master late-custody lock-write RED; nested duplicate RED;
recursive-canonical fixture mismatch; late-receipt lock-write RED. None is
silently relabeled as passing. Recursive canonical fixture correction changed
encoding only, not the asserted custody or rejection behavior.

This is not the full Go suite, all RecoveryStore/ledger roots, Docker, a native
CLI process test, or independent acceptance of this new candidate. The earlier
broad combination 90-second failure is not cleared by these targeted passes.
Receipt disk/fsync fault paths are fail-closed by implementation but not all
were fault-injected in this run. Independent review remains required.
