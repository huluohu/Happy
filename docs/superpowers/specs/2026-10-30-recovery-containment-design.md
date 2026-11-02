# Contain unqualified local recovery writes

Parent authorizes investigation and fail-closed repair before migration. Inline implementation remains authorized; no new real credential/identity operation or routine approval is required.

## Findings and correction

`git diff 4521cb3..772fca6 -- internal/core/local_identity_plan.go internal/core/local_identity_journal.go cmd/happy/local_identity.go` is empty: no regression. Existing recover selects an active unrestricted owner record but never verifies its old password. Its argument is NEW password only. Resume accepts an unsigned canonical checksum journal, source/candidate byte hashes and local custody/TTY review, with no independent credential. Thus earlier “valid existing administrator credentials required” was inaccurate if read as a secret/proof requirement; the code required a valid owner ACCOUNT. Enrolled web login and typed account writes separately require actual password verification and are unaffected.

Threat: someone able to run the supported local command as the directory owner and use a terminal can reset an enrolled administrator without knowing an application credential. A fabricated canonical journal is not a trust anchor. Full same-UID process/memory/binary or state replacement resistance is not claimed; supported reset APIs must still not turn custody/terminal into authentication. Forgotten password, damaged identity and first enrollment are distinct. Only genuinely non-enrolled schema2/absent state without marker/pending/unknown jobs qualifies for initial enrollment. Existing fences cannot become a fresh install.

## Chosen containment

Immediately refuse recover and resume, before CLI input/policy/custody/terminal reads, and independently in public core Preview/PreviewFile and Execute. Remove reachable legacy recovery/candidate-apply code from the local planner, retaining only initial enrollment and historical journal parser for diagnostics. No runtime flag, private alternative writer or auto-generated replacement key bypass. New fixed error local_recovery_authorization_required. Normal account password management remains existing reauthenticated gateway only; not renamed forgotten-password recovery.

Alternative of merely requiring a password supplied by an untrusted candidate is self-authorizing; rejected. Full external recovery provisioning/signed journals now would invent lifecycle/trust policy without a qualified source; deferred. This intentionally trades temporary local recovery availability for no custody-only takeover. Final recovery scope stays required. Unknown initialization leaves its journal/state/marker intact and normal startup fenced until authenticated recovery exists; never advise deleting files. Completed cleanup state can login normally with the chosen initial credential.

Update real GUI guide/six translations to no longer advertise disabled recover/resume commands. No visual redesign, stable/layout/vault changes. Existing initialization fault tests retain their IO-stage coverage but assert safe refusal and preserved evidence rather than unauthenticated successful resume. Old successful resume/recovery contracts are superseded, not silently claimed still qualified.

## Qualification

RED actual synthetic reset/replay reproductions, GREEN core/CLI refusals including nonexistent secret paths and confirmation callbacks never reached, forged or interrupted journal bytes preserved, execute stale approval defense, initialization and corruption fences retained. One fresh independent review, full native/frontend gate, exact extended repetition/controlling-PTY test, compile-only matrix/workflow validation. No browser new credential submission or real identity action. Document corrected threat model and previous report explicitly.
