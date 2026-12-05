# Independent review: narrow PUT If AND and strong content ETag

Exact author production freeze4a57ece91e69f2ba5f8da7e12b272a78d9c60243, based on reviewed ea2ddd95 plus9a8fec4 design/original probes. Independent clone happy-webdav-if-independent-review. Conclusion: no blocking finding in this approved narrow slice. Production, original author probes and public/private schema are unchanged by this review.

## Independent original RED and fixed result

Independent test-only commit05e4bed4147284171bd3c1f30aa7e12a1a42dee0 was first run on exactea2 production, through real owned HTTPS:

- PUT ETag must equal the independently computed SHA256 of the full actual representation, not merely a nonempty opaque/prefixed tag. Original mtime/size tag fails.
- Well-formed false token+ETag conditions must return412 without changing bytes or the original external token/absolute expiry; original unsupported400 fails. Correct token+current tag succeeds in both condition orders, so all-refused cannot pass the complete probe.

`webdav-if-independent-evidence/01-baseline-red.log`: both RED, race0.165s. The original test assertions were retained when the exact two author commits were taken. `02-fixed-service-race.log`: whole affected service package,46 top-level tests (author44 plus independent2), race PASS9.282s. Includes the author's original same-size/same-mtime collision, wrong/weak/stale/path/subject/expired conditions, malformed/duplicate/unsupported400, HTTP If-None-Match weak comparison, concurrent byte-changing contenders with exactly204/412, post-write-hash cancellation/live revocation, quota/final-admission failure and legacy lock transaction controls.

Independent probes additionally prove exact GET/HEAD/PUT full-content digest agreement, PROPFIND agreement, and206 range bytes=cdef with the unchanged full-representation ETag. Every false predicate checks exact original bytes/tag and the original lease's exact absolute expiry; both successful condition orders preserve that lease without refreshing it.

## Additional independent validator controls

`03-independent-budget-race.log`: four independent roots PASS1.516s, including both original probes and:

- One valid conditional PUT with independently correct new digest charges exactly old-byte-count plus new-byte-count through observed validator descriptors; it does not change the original lease expiry. This counter measures validator reads, NOT the resource provider's pre-existing snapshot-clone I/O, fsync or total disk cost.
- A controlled short-read fault on a real transaction-opened file returns one real prefix byte and prematureEOF. No digest or heuristic fallback is minted, io.ErrUnexpectedEOF is returned, only that actual byte is charged (five of six budget bytes remain), and the failed read descriptor is closed exactly once.

Author offset/budget controls were independently replayed in the full package: separate read-only hash descriptors leave serving seek offsets untouched; repeated hashes share a per-request byte budget rather than cache; admitted size and synthetic >1GiB metadata fail before read; cancelled context fails without budget use; repeated PROPFIND properties cannot exceed admitted total. The >1GiB case is a synthetic metadata rejection branch, not an actual1GiB file/device performance run.

## Publication, authority and bounds

The closed parser admits the new form only for an existing regular-file PUT and exactly one untagged positive token plus one ETag in either order. It evaluates the strong ETag in the exclusively owned source snapshot before truncate, normalizes only the already-successful conjunction to the original single-token path, and leaves actual token/path/expiry/subject confirmation to the original strict lease adapter. Duplicate physical fields and unsupported forms fail closed. Existing independent HTTP If-Match/If-None-Match preconditions remain applicable; no complete HTTP entity-tag list grammar claim is made.

Stat/Readdir/serving FileInfo consistently provide the same regular-file ETager. Hashes open only the current checked transaction FS, use<=32KiB reads, check both request context and live Access per block and after hashing, reject short/changing observed metadata, and do not cache by mtime/size or across requests. Resources.Limits is an internal immutable admitted capability, validated/snapshotted at New; it is not a client/HTTP selector. Per-file<=admitted MaxFileBytes<=1GiB, PROPFIND aggregate<=admitted MaxTotalBytes<=4GiB, PUT old+new<=2*MaxFileBytes<=2GiB. Original request deadline and exclusive Resources custody persist. No content hashing moved inside the final authority lock.

After any staged write/hash error, the buffered protocol result cannot pass Prepare/final AdmitMutation/Commit, and reviewed ea2 lease snapshots remain unpublished. Author post-write hash barriers use real HTTPS/native file I/O but synthetic pause/fault decisions; client cancellation waits for server observation, and live context/Check revocation is separately covered. These tests do not establish hard cancellation of an arbitrary native disk syscall.

`04-core-shared-tls.log`: TestWebDAVSharedTLSIfANDUsesCurrentApprovedBusinessSnapshot race PASS5.030s. This independently replays actual approved resource initialization and existing business-authenticated shared HTTPS listener: valid+stale conditions, old rotated credential401, same approved subject/new credential using the original token, and correct current bytes/tag. A management cookie is not used as DAV authority.

## Qualification and semantic limits

Strong content ETag is not a durable mutation revision or ABA counter. A content-equal rewrite may legitimately retain its tag; the one-winner concurrent test applies to contenders that change the original representation. The author's broad design sentence is being qualified in a separate doc-only follow-up and is not treated as a production defect.

This adds complete-file validator read I/O, potentially old+new on PUT, in addition to existing snapshot work. No microbenchmark/production CPU, throughput or device-performance improvement is claimed. Directories remain outside the new regular-file validator/PUT subset. Tagged/OR/Not/multi-resource/other-method AND, complete HTTP list grammar, lockdiscovery/URI client interoperability, durable/restart locks and crash recovery remain outside this slice. No real OS client/litmus/browser/hardware/platform/production deployment qualification follows.

`05-vet.log`: affected service vet exit0; git diff --check passes. Frozen production and original author tests have empty diff against exact4a57. No external network/account, installation, permissions change, arbitrary host path, schema change, deployment, long full-Go or download experiment occurred.

Reproduction with the existing offline toolchain/cache: `go test -race ./internal/webdavservice -count=1 -v -timeout=90s`; `go test -race ./internal/webdavservice -run '^TestIndependent' -count=1 -v -timeout=45s`; `go test -race ./internal/core -run '^TestWebDAVSharedTLSIfANDUsesCurrentApprovedBusinessSnapshot$' -count=1 -v -timeout=90s`; `go vet ./internal/webdavservice`. Only the last two additional independent tests were added after the46-root package run; all four independent roots were then run together. No later48-root whole-package run is claimed.
