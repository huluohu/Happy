# Independent Happy proof validation and ledger contract

Parent explicitly chooses the conservative design default: a pre-enrolled independent Happy recovery factor is mandatory; OS administrator identity/authentication cannot substitute. This is not authorization to create/register real factors or OS privileges. Root implements this small isolated stage inline; real recover/resume remain disabled.

## Bounded delivery

New internal/recoveryauth package: strict private challenge/proof codec, real Ed25519 verification against an independently supplied trusted registration boundary, atomic single-use reservation and uncertain/readback ledger rules. It applies NO identity/configuration/file/network changes, returns Mode=validation-only and ApplyAvailable/WriteGrantIssued=false even for a valid synthetic proof. It is not wired into HTTP/MCP/CLI. The only exported constructor is NewUnavailable; zero/default Authority has no provider and rejects before parsing or entropy access. Active providers can only be constructed internally in tests in this stage; no runtime flag/file/key path enables them.

Private provider interface supplies protected registry/ledger snapshot and transactional updates. Its in-memory/faultable implementation lives ONLY in _test.go. Do not call another ordinary user-writable JSON directory a protected production trust store. No Keychain, helper installation, real signing key, account credential or persistent access is created. Future native provider qualification and actual restore remain separate required stages.

## Wire and binding

Version1 canonical Go-struct JSON, UTF8/strict Unicode escapes, exact keys/order/case/number/base16 spelling; proof<=4096bytes. Unknown/duplicate/aliased keys, whitespace variations, invalid UTF8/surrogates/trailing data, wrong sizes/schema/purpose reject. Proof contains challenge payload and one128-lowercase-hex signature; never a public key or an OS-admin hint. Signed message is domain prefix Happy/IndependentRecoveryProof/v1 + NUL + canonical payload. Go stdlib Ed25519 only; no new dependency/custom cryptography.

Payload: purpose/version, provider issuer, provider run epoch, trusted key ID, server32byte random nonce, issued/expires Unix seconds (fixed180sec), Binding. Binding has deployment, independent subject, target, operation (identity.recover or identity.resume), trust/config/identity versions, exact source/candidate/manifest SHA256 lowerhex. IDs bounded ASCII1..64, hashes/nonces64lowerhex nonzero, trust/identity versions nonzero; config0 allowed. Caller Expected Binding must come from trusted typed preflight; comparing a client assertion to itself is never restore authorization. A manifest hash binds this intent but does NOT verify backup provenance/completeness in this stage.

Registration is obtained from provider state by deployment/subject, not from candidate/proof. Kind must be independent-Happy, active, exact trust version/key ID; OS-admin-only registration fails even with a valid signature. Registry mutation is rechecked atomically at reservation. Max128 registrations/attempts, no unexpired live challenge silently evicted; expired/old-run unreserved challenges may be collected. Nonterminal reserved/uncertain entries never auto-evict and block new attempts for that deployment.

## Time and lifecycle

Trusted provider supplies wall time plus nondecreasing per-run elapsed ticks. Expiry checks include ticks (wall rollback alone cannot revive a proof). Provider restart establishes a new independently managed run epoch, retiring all prior unreserved challenges; reserved/uncertain ledger fences survive for readback. This is a required provider contract tested with synthetic clocks, NOT a claim a real OS keystore/clock is already qualified. No host-wall-clock-only production fallback.

Issued→Reserved is atomic, signature/registration/binding/deadline checked under the provider transaction. A repeated/resigned proof cannot reserve twice. Reserved→Uncertain records ambiguous future application outcome but issues no new capability. Readback is read-only, signature and exact intent still checked; expired or prior-run proof may read its existing safe phase but can never create another reservation. Closed outcomes may be supplied by the trusted simulated provider to test reconciliation; there is no public client boolean/Finalize/apply method that declares restoration successful. Resume operation is only an intent binding; actual application/resume authorization pipeline remains unavailable.

Provider known-not-applied failure yields unavailable/no mutation; ambiguous update failure yields outcome_unknown/no grant. If reserve durably happened before failure, its nonterminal entry blocks new work across Authority recreation. If it did not happen, trusted readback shows Issued before any explicit retry; no automatic replay. Raw proof/challenge bytes are explicit private transfer material, not safe log/tool output. Formatting/errors/public Status expose no private input, key, nonce, signature or binding hashes.

## Qualification

TDD real synthetic signatures against wrong/self keys; OS-only record, no proof, mismatched every binding/version, revoked/rekeyed trust, expiry/wall rollback/run restart, replay/concurrency/budgets, before/after-persist ambiguity, uncertain fence and readback without replay. Existing core/CLI containment tests must still pass. One fresh final independent review, full relevant quality/race gate and source evidence. No false restore success, native foreign-platform provider, user enrollment or real-key claim.
