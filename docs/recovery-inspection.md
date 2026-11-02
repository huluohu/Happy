# Offline recovery preflight (read-only)

Run a local build:

    happy -data DATADIR -recovery-inspect PRIVATE_CANDIDATE_JSON

Both directories must already exist, be owner-private0700, and contain regular same-owner0600 single-link files without unsafe ACL/symlink ancestry. The candidate is explicit, bounded8MiB; no automatic backup/Keychain/credential discovery. This command needs no controlling terminal because it performs no write. Explicitly empty inspection flags fail before startup; do not combine it with identity-action, identity-input or password-policy, even if those flag values are empty. It branches before management/service startup and never creates a directory, lock, bootstrap token, migration backup, journal, account or listener.

The JSON report contains format/schema/counts and blockers only. `mode=read-only`, `grantIssued=false`, `applyAvailable=false` are deliberate. A parsed Book or checksum is not trusted provenance or recovery authorization. No usernames, verifier, password, token, epoch, private hash, path or raw backup content appears in the result. A valid input can still be unusable: external XDB/site blobs, history consistency, backup freshness/provenance and rollback semantics are NOT qualified by parsing this file. A concurrent source/marker/pending change rejects the observation; the report is never an approval or stable transaction snapshot for later writes.

Source missing/corrupt with an enrolled marker cannot become a fresh install. Pending journals are only flagged, never replayed. Candidate identity is explicitly untrusted, even when well-formed. Legacy schema1 is configuration-only; the read-only operation does not upgrade or restore it. Standard startup currently has a separate historical automatic schema1→2 backup/migration/listener path; do not use startup as an offline inspector.

## Recovery authorization gap

Latest requirement is stronger than the previous local-CLI trust model. Existing recover/resume accept OS-directory custody and a controlling terminal without an independent application credential; their unsigned journal checksum detects corruption, not malicious same-UID edits. The following containment stage now disables that legacy recover/resume path at CLI and core boundaries; it does not qualify or replace it with a backup-restore mechanism. No new restoration/write path is connected. See evidence/recovery-containment.md.

An independently provisioned recovery proof and authenticated backup-origin/identity policy are required before missing/corrupt identity restoration can be enabled. An old verifier supplied by the same untrusted backup cannot choose its own administrator/trust anchor. Existing trusted-current-account proof may support an intact-store path, but does not solve all-credentials-lost or corrupted-identity recovery. Those capabilities stay required in the final product, with design and write implementation outstanding. Development fixtures do not create/modify real identities or recovery credentials.

Current scope: diagnostic/authorization boundary only, not migration application, account restore, rollback, forgotten-password completion, native foreign-platform qualification or protected browser new-credential acceptance. See evidence/recovery-inspection.md for exact tested boundaries.
