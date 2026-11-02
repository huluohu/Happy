# Public certificate export and pre-import inspection

Continue the approved complete Happy plan under existing isolated-data permissions. M05 remains partial; no real private keys/provider credentials, ACME requests, system trust or TLS deployment.

## Two useful units

1. Export only an authorized saved object's exact public PEM bytes. Bind requests to current configuration version and saved SHA256; reject stale selection, unknown/fenced state and invalid material. Session/role/object authorization applies to every request. Enabled, disabled, expired and not-yet-valid public certificates are exportable for inspection; exporting says nothing about trust or deployment.
2. Make the existing ephemeral inspection API usable on a selected public file before importing it. Reuse one report component for stored and unsaved sources, explicitly distinguishing source and saved revision. Add an inventory refresh path and explicit stale-read recovery, rather than silently dropping reports when another session has changed configuration.

## Approach

Reuse Go1.27.3 x509/pem and the existing typed Gateway/strict HTTP policy. No external CLI, URL fetch or dependency. Export is a read, creates no config/job/key/audit mutation, and follows the existing scoped audit-export read pattern. A new download response uses application/x-pem-file, a deterministic safe ASCII attachment filename, no-store/nosniff, exact SHA256 and configuration-version headers. Caller supplies no filesystem destination. Limits remain64KiB public bytes,2 core certificate inspections/1HTTP certificate decode; no unbounded batch/ZIP/private-key export.

Core freezes authorized material/version under its mutex, validates it under the certificate admission budget, then rechecks lifecycle/version/hash before returning. An HTTP disconnect after return cannot revoke delivered bytes; the artifact is explicitly a versioned snapshot, not a claim of live state. An in-flight change returns config_conflict whenever observed before result publication.

Browser transport bounds streamed bytes, validates content type/filename/version/SHA headers and computes the received-byte digest before creating a local Blob. Reuse a shared Blob download owner with audit export. Certificate download preparation is explicit and the link expires after60s; recheck token/expiry on click and revoke URLs on replacement, version change, navigation, logout/unmount. This local expiry is resource/UX policy, not a replacement for server ACL. Do not persist PEM/domains/URLs in browser storage or imply that a user file was saved without a completed download.

Pre-import inspection is read-only and needs a valid bounded file, not an inventory name or mutation approval. Show 'selected file / not imported', all-chain time and hostname observations with the same explicit trust/revocation/key/deployment limits as stored reports. Changing file, query, configuration or session invalidates relevant asynchronous identities. Inspection must never activate an object or create an approval.

Use canonical four theme tokens/six keyed catalogs/native controls/shared ConfigurationReview and request gates. No new visual palette, unrelated redesign or private-material echo. The public export and draft inspection choices are implementation decisions within the authorized sequence; all full certificate/27-module gaps remain.

## Acceptance

Exact downloaded bytes/digest/filename, viewer+object ACL/session expiry, disabled/expired cases, stale version/hash, concurrent update/export, closed/fenced/busy/corrupt data, strict HTTP/method/Origin/size; client corruption/mismatch/oversize/expiry/stale response/URL revocation; actual browser download file verification and unsaved inspection without state changes. Fresh independent review, one TDD fix pass, current full checks/scans/compile/workflow/package evidence, clean stable fast-forward. No new permissions are needed for these units.
