# Local initial enrollment and unavailable recovery

**Security correction, 2026-10-30:** Earlier evidence at4521cb3 required a valid existing administrator ACCOUNT, not verification of that administrator’s password. Recover and resume never accepted the current password; their OS-directory/TTY checks are custody, not independent application authorization. The relevant planner/journal/CLI source was unchanged from4521cb3 to772fca6: this was an overbroad prior report, not a new regression. Those local recovery/continuation writes are now disabled at CLI and core boundaries with local_recovery_authorization_required.

First initialization normally happens in the browser: a fresh instance starts in setup mode and its setup page creates the first administrator, open only while no owner exists. The procedure below is the offline alternative for a stopped instance. A forgotten password is reset on the machine through the admin socket (`happy account reset-password`); there is no reset over HTTP. Recovery of a corrupt or missing identity, a backup or an interrupted initialization remains required in the product but is currently unavailable until independently provisioned proof and authenticated backup/journal policy exist. Do not delete state, identity markers or pending files to bypass this refusal. Normal enrolled login/account administration still uses actual current-password verification and its existing typed gateway.

## First initialization

Offline initialization of a stopped instance. The usual way is the setup page of a running instance (see the Docker and native guides). When a policy file replaces the built-in baseline, first use [the offline password policy check](password-policy.md#check-a-policy-before-first-initialization) to verify it without opening the account store.

Use the OS owner of an existing private0700 directory,0600 regular single-link files and safe ancestry/ACLs. Stop Happy before taking the exclusive store lock. A controlling terminal and exact single-use plan confirmation are required. This is first enrollment, not a forgotten-password authority. Only absent or valid non-enrolled schema2 source with no enrolled marker/pending journal or running/unknown jobs qualifies; schema1, enrolled/corrupt/fenced state cannot initialize. Full malicious same-UID state/binary/memory replacement or deletion resistance is not claimed; filesystem custody does not prove past history after destruction of all evidence.

Prepare exactly username, displayName, newPassword, confirmPassword strings in an explicitly chosen private JSON file, with an explicit local password policy. Do not put secrets in argv, environment, URLs, logs or screenshots. Input bound8KiB, strict Unicode/duplicate/type/field validation; passwords use existing Argon2id/NFC/admission policy. No real user enrollment is performed by development fixtures.

    happy -data DATADIR -identity-action initialize -identity-input INPUTJSON -password-policy POLICYJSON

Review the public plan and type its exact ID in the controlling terminal. Three-minute absolute expiry, one use, cancellation and source-change fences apply. Enabled service configurations remain but are disabled; re-enabling requires normal approval. No management or service listener is started by this CLI.

## Linux ACL capability evidence

Linux still requires both POSIX ACL attributes to be absent on each held descriptor. The existing ENODATA path is unchanged. Only actual tmpfs descriptors with both attributes returning exactly EOPNOTSUPP may instead use a fresh, bounded proof from the running kernel's built-in configuration that tmpfs POSIX ACL support is compiled out. Positive attributes, mixed errors and other filesystems never receive this exception.

The proof requires genuine proc-root identity, a same-mount restricted open of fixed `/proc/config.gz`, complete descriptor-bound statx mount identity, and a complete single gzip stream. It requires unique built-in IKCONFIG, IKCONFIG_PROC, TMPFS and TMPFS_XATTR and explicit disabled TMPFS_POSIX_ACL. Missing facilities, denied syscalls, unavailable configuration or any incomplete/ambiguous evidence retain the previous refusal. No override or cached source acceptance exists. Each observation still opens and validates the real proc/config descriptors, fully reads the bounded compressed bytes, and revalidates both held descriptors. Only the pure strict parse result may be reused, through one private detached key matched by exact equality of the complete freshly read bytes; read errors, oversized or changed input never borrow a prior success. This trusts the conforming running kernel and privileged host administrator, not a version string or remote attestation. All ownership, modes, links, pathname/descriptor identity, lock, approval, terminal and journal checks remain required.

This compatibility is not native qualification of arbitrary kernels, per-file bind-overmount attacks, Docker runtime delivery or acceptance of the original CLI initialization lifecycle. Those remain separate verification gates. Recovery and resume remain unavailable.

## Interrupted outcome and diagnostics

Pending initialization evidence still blocks ordinary startup. Unknown results may already have committed the initial account, but no automatic replay/reset/rollback is permitted. When journal cleanup completed, ordinary login with the chosen initial credential may work; when a pending journal remains, preserve all files and use only read-only diagnostics. Parsing or a journal checksum is never proof of authorization/authenticity.

    happy -data DATADIR -recovery-inspect PRIVATE_CANDIDATE_JSON

This command only reads an explicit private bounded candidate, returns safe metadata/blockers and grants nothing. See recovery-inspection.md. Both `-identity-action recover` and `-identity-action resume` safely refuse before reading secret files, obtaining custody or opening a terminal. Direct core Preview/PreviewFile also refuse; Execute cannot consume historical non-initialization approvals. No runtime flag/private alternative restore writer was added.

## Qualification

Native synthetic tests reproduce previous credential-free reset and unsigned resume RED, then verify refusal GREEN, retained original login, pending/corrupt/enrolled startup fences, unchanged source/journal/marker, repeated attempts and initialization fault stages. The controlling-PTY fixture tests actual initialization cancel/confirm plus recover/resume refusal despite a usable terminal. Actual compiled component rendering tests all six languages/three auth modes for truthful guidance. No protected new browser credential entry/confirm/submit, real account change, native foreign-platform qualification or complete account-system acceptance is implied. See evidence/recovery-containment.md.
