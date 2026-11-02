# Local initial enrollment and unavailable recovery

**Security correction, 2026-10-30:** Earlier evidence at4521cb3 required a valid existing administrator ACCOUNT, not verification of that administrator’s password. Recover and resume never accepted the current password; their OS-directory/TTY checks are custody, not independent application authorization. The relevant planner/journal/CLI source was unchanged from4521cb3 to772fca6: this was an overbroad prior report, not a new regression. Those local recovery/continuation writes are now disabled at CLI and core boundaries with local_recovery_authorization_required.

Only genuine first initialization remains available through the procedure below. Recovery of a forgotten password, corrupt/missing identity, backup or interrupted initialization remains required in the product but is currently unavailable until independently provisioned proof and authenticated backup/journal policy exist. Do not delete state, identity markers or pending files to bypass this refusal. No remote reset endpoint exists. Normal enrolled login/account administration still uses actual current-password verification and its existing typed gateway.

## First initialization

Use the OS owner of an existing private0700 directory,0600 regular single-link files and safe ancestry/ACLs. Stop Happy before taking the exclusive store lock. A controlling terminal and exact single-use plan confirmation are required. This is first enrollment, not a forgotten-password authority. Only absent or valid non-enrolled schema2 source with no enrolled marker/pending journal or running/unknown jobs qualifies; schema1, enrolled/corrupt/fenced state cannot initialize. Full malicious same-UID state/binary/memory replacement or deletion resistance is not claimed; filesystem custody does not prove past history after destruction of all evidence.

Prepare exactly username, displayName, newPassword, confirmPassword strings in an explicitly chosen private JSON file, with an explicit local password policy. Do not put secrets in argv, environment, URLs, logs or screenshots. Input bound8KiB, strict Unicode/duplicate/type/field validation; passwords use existing Argon2id/NFC/admission policy. No real user enrollment is performed by development fixtures.

    happy -data DATADIR -identity-action initialize -identity-input INPUTJSON -password-policy POLICYJSON

Review the public plan and type its exact ID in the controlling terminal. Three-minute absolute expiry, one use, cancellation and source-change fences apply. Enabled service configurations remain but are disabled; re-enabling requires normal approval. No management/service listeners or bootstrap token are started/created by this CLI.

## Interrupted outcome and diagnostics

Pending initialization evidence still blocks ordinary startup. Unknown results may already have committed the initial account, but no automatic replay/reset/rollback is permitted. When journal cleanup completed, ordinary login with the chosen initial credential may work; when a pending journal remains, preserve all files and use only read-only diagnostics. Parsing or a journal checksum is never proof of authorization/authenticity.

    happy -data DATADIR -recovery-inspect PRIVATE_CANDIDATE_JSON

This command only reads an explicit private bounded candidate, returns safe metadata/blockers and grants nothing. See recovery-inspection.md. Both `-identity-action recover` and `-identity-action resume` safely refuse before reading secret files, obtaining custody or opening a terminal. Direct core Preview/PreviewFile also refuse; Execute cannot consume historical non-initialization approvals. No runtime flag/private alternative restore writer was added.

## Qualification

Native synthetic tests reproduce previous credential-free reset and unsigned resume RED, then verify refusal GREEN, retained original login, pending/corrupt/enrolled startup fences, unchanged source/journal/marker, repeated attempts and initialization fault stages. The controlling-PTY fixture tests actual initialization cancel/confirm plus recover/resume refusal despite a usable terminal. Actual compiled component rendering tests all six languages/three auth modes for truthful guidance. No protected new browser credential entry/confirm/submit, real account change, native foreign-platform qualification or complete account-system acceptance is implied. See evidence/recovery-containment.md.
