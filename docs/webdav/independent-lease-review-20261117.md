# Independent WebDAV lease-transaction review

Reviewed production freeze: ea2ddd95e6e7da7e74a6d0066bae2199a9a7b4ed, parent55e1c023bb09f98f48663bb146f67ca05bf3b892. Review clone: happy-webdav-lock-independent-review. No author source, central source, public schema, dependency, network/permission configuration or persistent lock format changed by this review.

## Conclusion

No unresolved blocking finding within this in-memory transaction correction. Original rejected Refresh/UNLOCK effects independently reproduced and then closed with the original assertions unchanged. This is not complete WebDAV/RFC/durable-lock or production-client qualification.

## Independent original counterexamples

Test-only commit9177b649dc871173b96234d933ddc96731ac6b64, on the original55e1c02 production:

- Owned real HTTPS LOCK succeeds and publishes an unpredictable original token. Final admission rejects UNLOCK with503; the original external token must remain and its absolute expiry must be exactly unchanged. The original implementation deletes it: RED.
- Final admission rejects refresh with503; the original absolute expiry must be exactly unchanged. The original implementation extends it: RED.

Both probes use no timing sleep and preserve success controls: authorized LOCK/refresh/UNLOCK and token-bearing PUT succeed; absent-token PUT remains423. Their observed absolute expiry is read under the existing service/lease mutexes in test code only, without a production test seam. Baseline evidence: `webdav-lock-evidence/independent-01-baseline-red.log`, race FAIL0.123s.

After taking the exact author fix, the original two assertions pass. `independent-02-fixed-race.log`: the whole affected webdavservice package passes race,30 top-level tests,8.150s. It includes the author's preparation failure, commit-callback failure, held final-admission/concurrent PUT, expiry, two-token/subject isolation, successful refresh and timeout parser/cap compatibility controls, plus original revocation/stalled-body and immutable snapshot tests. No all-refused false positive.

One further deterministic test creates independently valid in-memory library leases at a synthetic explicit timestamp: snapshot at+30s preserves the original external token, owner/depth/root metadata and absolute expiry, omits an already-expired token without modifying the published source map, and builds independent library nodes. Candidate refresh/UNLOCK cannot alter the source; source confirmation succeeds at+59s and fails at exact+60s. No sleep or deadline change. Together with the two HTTPS probes: `independent-03-absolute-expiry.log`, race3/3 PASS1.167s.

## Publication/concurrency reasoning

The required Resources.Begin exclusive domain transaction is acquired before snapshotting and held through Rollback. The clone rebuilds each unexpired library node using `expires.Sub(now)` while preserving external token/details/absolute expiry. It does not refresh the original table. All mutating protocol operations, temporary condition locks and rollback cleanup operate on the clone. Prepare failure, protocol failure, final admission refusal or tx.Commit error cannot publish it.

The successful path commits the file snapshot, retires DELETE/MOVE source leases on the clone, and publishes the clone pointer while still inside the existing final AdmitMutation callback and exclusive resource transaction. Another conforming resource request cannot observe the new lock table before the corresponding resource commit. New service mutex work is bounded memory publication; snapshot reconstruction is outside the authority lock. The existing Access/Resources contract forbids callback reentry. No new supported reentrant flow is claimed or introduced; violating that contract was not used as a fake regression oracle.

## Genuine shared-HTTPS identity/revocation check

`independent-04-shared-tls-authority.log`: race2/2 PASS7.280s:

- TestWebDAVSharedTLSLeaseSurvivesCredentialRotationButNotSubjectRecreation.
- TestWebDAVFinalPublicationLinearizesWithRealCredentialReplacement.

These use the actual existing approved resource initialization/shared HTTPS listener and business credential replacement. Old credentials fail, approved same-subject rotation preserves lease authority, and deleting/recreating the display name does not inherit the retired subject token. They do not use a management cookie as business authority.

## Exact scope and remaining limitations

The review production diff against ea2ddd95 for locks.go/service.go is empty. Only independent test/document additions are retained. No external connections, deployment, Mac, OS permission changes or new persistent lock schema. The five-minute cap and timeout response promise agree in the covered default/Infinite/oversized cases; malformed/duplicate first-candidate behavior remains the pinned parser's existing contract.

Locks remain memory-only and do not survive restart. Full tagged/Boolean/ETag If semantics, DAV:lockdiscovery, public lockroot/URI-scope interoperability, crash/durable recovery and real OS-client/litmus qualification remain explicitly outside this correction, as documented by the author. The synthetic callback-failure controls do not establish after-rename/directory-sync crash recovery; existing provider fencing remains responsible for uncertain publication.

Reproducer: offline cached Go toolchain, `go test -race ./internal/webdavservice -count=1 -v -timeout=90s`; independent subset `-run '^TestIndependent'`; core subset `go test -race ./internal/core -run '^TestWebDAV(SharedTLSLease|FinalPublication)' -count=1 -v -timeout=90s`. Full commands use the same existing GOMODCACHE/GOCACHE as central. No whole-core/full-product rerun or qualification is claimed.
