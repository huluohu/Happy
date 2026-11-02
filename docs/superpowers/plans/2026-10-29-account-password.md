# Account password primitive implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans inline; independent security review before integration.

**Goal:** Implement bounded, versioned password verification as the first persistent-identity dependency without exposing account writes.
**Architecture:** Private internal/identity password service owns strict credential parsing, normalization, policy admission and concurrency. All policy data is injected explicitly; no production defaults/remote requests. Account store/gateway/session integration follows in separate plans.
**Tech Stack:** Go1.27.3, official x/crypto/argon2 and x/text/unicode/norm pinned/checksummed.
**Spec:** docs/superpowers/specs/2026-10-29-account-lifecycle.md

## Global Constraints

Argon2id v19,m19456KiB,t2,p1,salt16,output32; two concurrent derivations, immediate capacity failure; input15–128codepoints/max1024bytes/NFC/no trimming. Internal errors and fmt output must not leak material. No endpoint/default user/setup capability/real secret/Keychain or system/network change. Missing admission policy fails closed. Full account lifecycle is not completed by this primitive.

## Review Focus

- Malicious encoded costs must fail before allocation: parser table/fuzz.
- Canonical-equivalent Unicode and meaningful spaces: normalization/space tests.
- Policy absent, common/contextual input or callback failure: admission rejection; verification independent of changed admission policy.
- Parallel requests exceed memory budget: deterministic occupied-semaphore test, real concurrent race test.
- Logging/debug formatting or malformed secret includes material: constant error/fmt projection tests.

### Task1: password admission/hash/verification

Files:create internal/identity/password.go,password_test.go; modify go.mod/go.sum.
Interfaces: NewPasswords(Blocklist) *Passwords; Blocklist func(normalizedPassword string) (bool,error); (*Passwords).Hash(password string) (Verifier,error); (*Passwords).Verify(password string, Verifier) (bool,error). Verifier is an opaque private-field type with redacted fmt output; internal parse/encode used by future private store, never public JSON. Policy callback receives normalized secret in-process only. Contextual checks are supplied by the enrollment caller, no invented global password corpus.

- [x] Write tests for random salts, true/false verification, NFC/spaces, fixed canonical parse bounds, exact15/128 and NFC composition boundaries, real cross-instance concurrency, blocklist/absence/failure, invalid UTF8/length and no-secret formatting; run and record RED.
- [x] Fetch explicit official module versions using isolated cache/checksum verification; implement fixed primitive and safe error paths; no policy bypass/exported raw encoded accessor.
- [x] Run native race and bounded parser fuzz, benchmark chosen costs, full project gate and vulnerability scan. Extend docs/ci.md where coverage changes; existing internal/... glob must include identity tests.
- [x] Independent review and fixes; save evidence/commit. Keep account store/gateway/real login and recovery explicitly next, not implicitly available.

Self-review: signature/policy boundary and fixed parameters match spec; malformed verifier tests precede cryptographic allocation; no proposed API exposes a secret or falsely creates an account. Continuous development authorization permits inline execution without another start prompt.
