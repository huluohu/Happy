# M14 in-memory lease transaction closure

Base: central55e1c023bb09f98f48663bb146f67ca05bf3b892. This batch is not full M14 acceptance.

## Existing boundary and confirmed defect

The existing shared HTTPS listener uses independent verified Basic business authority, approved ResourceID/private os.Root custody, stable approved account-epoch/business-subject namespace, exclusive Resources.Begin snapshot and final Access.AdmitMutation. Management cookies are not business credentials. The pinned x/net/webdav dependency remains0.62.0 and no dependency or public schema/Spec changes are required.

LOCK creates exclusive depth0/infinity memory leases with unpredictable UUIDv4 tokens; Refresh/UNLOCK operate on those leases; the internal cap is five minutes. If currently accepts exactly one positive untagged token. Tagged lists, multiple conditions/lists, Not and ETag If forms are explicitly rejected, not evaluated as successful conditions.

Original boundedLocks.rollback only retired newly created tokens. It did not reverse a Refresh or UNLOCK performed before file preparation/final authority admission. Real owned HTTPS RED: denied UNLOCK503 then un-tokened PUT incorrectly204; denied refresh503 extended an originally one-second lease, later PUT incorrectly423.

## Approved minimal design and implementation order

The parent approved an in-memory, no-schema transaction closure rather than durable locking or widening If in this batch.

1. RED: reproduce rejected UNLOCK/refresh effects through real HTTPS and private filesystem. Keep a committed-refresh positive control.
2. GREEN: while the existing resource transaction exclusively owns the entire domain, snapshot only the current subject's live lease table. Rebuild independent library nodes with the original absolute expiry and unchanged external tokens/metadata. All protocol lease updates run on that isolated table. After tx.Prepare, final live AdmitMutation checks context, commits the file snapshot, retires DELETE/MOVE source paths on the isolated table, and publishes the table pointer under the service mutex before returning. Preparation, callback/commit or admission failure never publishes that table. The pointer publication is bounded memory-only work; fsync remains outside the authority lock except for the existing bounded manifest commit. No new reentrant calls or OS path input.
3. Verify/freeze: entire affected protocol package under race, real shared-TLS approved business credential rotation/recreation and existing final-publication linearization regression. Independent reviewer replays the original failures and probes absolute TTL preservation separately.

In-place undo was rejected because re-creating removed locks could introduce a new token, refresh expiry, or partially undo multiple leases. Durable storage is intentionally a separate architecture batch. Exclusive Resources transaction custody is a required public provider contract, not a newly assumed concurrent implementation.

## Wire timeout correction discovered by controls

The pinned handler renders its requested creation duration, even when LockSystem clamps the actual duration. A legal Second-99999 therefore returned Second-99999 while the actual lease expired after300seconds. Normalize only already-valid default/Infinite or uint32 oversized first timeout candidates to Second-300 before the unchanged handler. Malformed forms are left to the existing parser and still fail. Ordinary HTTP trims an all-whitespace field to empty, so it retains the existing default behavior. First-candidate and duplicate-header compatibility are retained. Refresh responses and both lease duration caps remain unchanged.

## Durable-lock architecture still not implemented

The current private manifest has exact Schema1/Service/Limits/Scopes and no lease state. It would be unsafe to bolt on an unrelated second lock file, silently accept unknown fields, persist a service-generation map without its namespace epoch, or restore stale locks independently of uncertain file publication.

A follow-up can introduce a separately reviewed private-manifest version, not a max-version/public-schema widening: an explicitly versioned subject-epoch lease table with opaque token, normalized root/depth/owner, original absolute deadline and bounded limits, atomically published with the existing resource snapshot. It needs exact old/new recovery decoding, caller-held descriptor custody, after-rename/directory-sync unknown fencing, no token in generic public State/audit/config exports, explicit wall-clock rollback/restart policy, and single service-domain ownership through drain/reopen. The current five-minute maximum bounds individual leases but is not proof of safe restart/clock recovery. Parent must choose this private recovery contract before implementation. Old Schema1 must not be silently treated as durable locks.

Other actual protocol gaps remain: full If Boolean/tagged/ETag/multi-resource semantics; the pinned DAV:lockdiscovery live property has no implementation; public LOCK lockroot currently reflects the library's stripped path and requires mount-aware interoperability review; URI-to-lease scope handling on refresh/UNLOCK needs explicit RFC-level closure. OS WebDAV clients/litmus, hardware/platform and production large-file qualification remain unverified. No full product-delivery claim follows from these focused tests.
