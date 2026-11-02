# Read-only recovery and legacy-migration preflight

Parent explicitly requests a small independently testable account stage, latest constraint: directory possession must not become credential-free identity takeover. Routine planning/execution was delegated; this is an implementer choice, not approval of a new restore authority. Existing account worktree d5439db is clean; stable/layout/vault are untouched.

## Inventory and risk

Normal Open currently creates/validates an exact schema1 backup, upgrades to schema2, normalizes interrupted jobs and restores enabled service listeners; it is not a read-only/offline restore inspector. OpenLocalIdentity rejects corrupt identity and schema1 initialization. Existing local recover/resume trust OS-private-directory custody plus controlling-terminal confirmation, not an independent application credential. Its journal checksum detects corruption, not origin/authentication. That legacy path does not meet the NEW stronger recovery authorization constraint; it is not silently grandfathered or reused as backup-restore authorization. It needs a separate hardening/migration decision before broader restoration.

No independently provisioned recovery credential/trust anchor or authenticated backup manifest exists. A verifier from an untrusted backup cannot choose the restored administrator, role or trust anchor. Current username/password can prove authority only against an already trusted intact current identity; corrupt/missing identity cannot be authenticated that way. Actual restore/credential reset, journal replay and schema1 migration application remain blocked until their authentication contract is designed/qualified. Forgotten-password capability remains required, not removed from final scope.

## Approaches and bounded choice

Rejected using normal Open for inspection (writes/restores listeners), or restoring whichever Book appears in a syntactically valid backup (self-authorizing attacker-controlled identity). Choose a distinct read-only local CLI and typed core assessment. It reports parsed format/current fences/unresolved jobs and blockers without issuing an approval or performing a write. Cost: this first stage diagnoses a recovery path but does not yet apply it.

## Contract

`InspectLocalRecovery(directory,candidatePath) (RecoveryInspection,error)` opens existing owner-private roots and bounded regular0600, same-owner, single-link/ACL-checked files through existing rooted private-input ownership. No mkdir/lock/bootstrap/policy/credential creation, ordinary Gateway.Open, listener, journal replay or identity mutation. Source state/marker/pending are read twice and compared to reject a changed observation; raw private hashes/bytes are never returned. Candidate is an explicitly selected private local file, not a trusted Library/user backup automatically searched or imported.

State projections contain only parsed format/schema, service/enabled/unresolved-job counts. Enrolled identity is recognized only as a valid schema3 Book, never shown as usernames/verifiers/epoch/token/fingerprint/raw fields. Reject duplicate/case/unknown outer keys, invalid UTF8/surrogate escapes, invalid schemas/services and legacy files smuggling identity. Format parsing is NOT authenticity, backup completeness, external blob presence, rollback authorization or application readiness.

Report mode is read-only; `grantIssued=false` and `applyAvailable=false` always. Blockers always require independent recovery authorization and a qualified apply path; pending/invalid marker, unresolved jobs, unverifiable source and untrusted candidate identity have explicit codes. Source missing with marker is never a fresh install. No proof is accepted from tool/log/report output.

CLI `happy -data DATADIR -recovery-inspect CANDIDATE` runs before ANY ordinary startup/listener/credential path and rejects simultaneous identity-action/input/password-policy flags. No terminal is needed for a non-mutating report. Existing initialization/recover/resume paths are not expanded by this command; legacy authorization gap remains explicit until separately addressed.

## Qualification

TDD parsed legacy/enrolled/corrupt/unsupported/identity-smuggling/surrogate/oversize cases; source marker/pending/unresolved and zero authority; no sensitive projection; actual private filesystem unchanged/no lock/token/backup/listener; unsafe paths/modes/ACL/hardlink and changed source; CLI real binary with deliberately invalid listen address proves early offline routing. One fresh whole-stage security review, full native/frontend gate and compile-only matrix. No UI change/new credential GUI acceptance or real identity operation. Subsequent stages: choose independently provisioned recovery authority, authenticated backup provenance/identity policy, reversible schema1 apply, corrupt-store restore and qualified rollback.
