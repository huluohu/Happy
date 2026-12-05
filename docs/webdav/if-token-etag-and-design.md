# M14 design proposal: same-resource positive token + ETag AND

Status: **parent-approved narrow implementation; independent review pending at freeze**. Base ea2ddd95e6e7da7e74a6d0066bae2199a9a7b4ed, isolated happy-parallel-webdav-if. The separate frozen ea2 lock-transaction branch remains unchanged. No public/private schema, Spec, ACL, App/api or dependency changes are proposed. The earlier lease transaction review takes priority over this batch.

## Verified source and normative boundary

The installed x/net/webdav0.62.0 if.go parses each list into an AND of conditions and lists into OR. webdav.go confirmLocks passes the list to LockSystem. But memLS.lookup chooses a node matching any supplied token, and TODOs Not/ETag; forwarding two conditions to it would silently drop half the intended predicate. Our adapter currently rejects everything except one positive untagged token before this path, and leaseSystem.Confirm enforces that restriction.

Current GET/HEAD/PROPFIND validators use x/net findETag: optional FileInfo ETager, otherwise quoted mtime-nanoseconds concatenated with size. Our PUT precondition path duplicates that fallback formula (service.go355). Private snapshot cloning preserves each file's mtime with Chtimes (private.go449), so an unrelated snapshot need not invalidate the file validator. This is **not** a collision-proof resource version: equal-length different contents with equal observed mtime retain the same advertised strong tag. There is no per-file durable revision in private Schema1. A test-only owned native timestamp collision demonstrates this, without changing OS settings or real user files.

RFC4918 section10.4.3 requires conjunction inside each list;10.4.4 binds untagged conditions to Request-URI, allows choosing strong or weak entity-tag comparison, and treats unmapped resources as having no matching state. This proposal chooses strong comparison. Source read directly: [RFC4918 sections10.4.3–10.4.4](https://www.rfc-editor.org/rfc/rfc4918.html#section-10.4.3). HTTP validator generation and comparison: [RFC9110 section8.8.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.3). These references inform the subset; they do not turn it into complete RFC implementation.

## Options and recommended narrow path

A. Reuse the mtime/size heuristic and add Boolean AND. Smallest code, but preserves a reproduced lost-version detection hole. It can be described only as AND over an existing heuristic, not robust prevention of lost byte updates. Not recommended for the user's complete-module goal.

B. **Selected/approved:** strengthen regular-file validators with one streaming content digest and implement only one same-resource PUT AND path. No persistence change; opaque ETag format changes safely invalidate old cached/precondition tags. Extra bounded file reads are the real cost and must remain explicit in tests/performance qualification. Do not add a global cache keyed merely by mtime/size, which would recreate the defect.

C. Add durable per-resource revisions to private manifests/journal. Potentially faster validation, but requires a separately approved private recovery format and metadata correctness on every PUT/COPY/MOVE/property path. This is not the minimal no-schema batch and should not be coupled to pending durable locks.

## Proposed API/protocol scope

- Keep existing no-If and single-token behavior. Add only PUT for regular existing Request-URI resources, one untagged list with exactly one positive state token and exactly one entity tag, either order, e.g. `(<urn:uuid:...> ["sha256-..."])`.
- Closed, bounded parser (proposed raw If cap4KiB, exactly one header occurrence for the new form; multiple physical If fields must fail closed rather than silently drop a condition). No delegation of a multi-condition list to the library. Parse raw opaque entity tags without backslash-unescaping. A well-formed weak ETag compares false under chosen strong comparison and returns412, not a fake successful match. Malformed/unsupported/tagged/OR/Not/extra-token/ETag-only forms remain400 with no mutation.
- Parse/check under the existing Resources.Begin exclusive transaction. Validate the current source regular-file ETag before any truncate/body mutation. Missing resource, wrong/stale/weak ETag return412. Normalize the already-successful AND predicate to the single positive token form; the existing lease adapter/library still checks token equality, actual request-path coverage, expiry and confirmation. Wrong/expired/other-subject/path token must also return412, never turn successful ETag into token authority.
- Unrelated HTTP If-Match/If-None-Match headers, when also present, must still independently pass. Use one validator helper instead of reproducing the legacy mtime formula. No ETag check or content hash belongs inside Gateway/authority locks.
- The resource domain stays exclusively owned from source read through body streaming, preparation and final admission, so competing writes that change the prior representation cannot both satisfy that same old content ETag. Content-equal rewrites may keep the tag; this is not a mutation revision or ABA counter. Final business authority revocation, cancellation/quota/prepare/commit failure preserves both original bytes and published leases via ea2's transaction closure.
- Do not advertise tagged/multi-resource COPY/MOVE, LOCK refresh AND, full OR/Not, lockdiscovery, durable locks or client interoperability as closed by this subset.

## Validator implementation shape, not yet code

Within the existing checked resource adapter, wrap regular FileInfo with the optional x/net ETager. checkedFS.Stat, checkedFile.Stat and checkedFile.Readdir must all produce the same regular-file validator wrapper, or GET/HEAD/PROPFIND and PUT would disagree. ETag performs a separate read-only open in the same exclusively pinned transaction snapshot and computes SHA256 over the representation bytes using32KiB buffers and live access/context checks on every chunk. It does not consume the GET stream or change its seek position. The returned quoted opaque digest is transient; no token, content hash cache or per-file revision is added to public State or recovery DTOs.

No hash result is trusted after subsequent writes. Initial implementation should avoid caching; future optimization must demonstrate correct invalidation for truncate/write/COPY/MOVE/delete. Quota/FileSize limits already bound data, and the same request timeout/cancellation applies. Failures do not fall back to the heuristic. Directories remain outside this new regular-file PUT path. GET/HEAD/DAV:getetag/PUT response and both precondition paths must agree. Content-equal rewrites may legitimately keep the same content validator; unrelated file/lock changes should not invalidate it.

## Test plan and current actual RED

Prepared test-only if_and_design_test.go, real owned private filesystem and HTTPS:

1. Correct current token+server ETag PUT should204; currently400 (confirmed RED).
2. After a legal prior token-authenticated PUT, old ETag+current token should412 with unchanged bytes; currently400 rather than evaluating false (confirmed RED).
3. Two legal same-length PUTs followed by a controlled owned-file mtime collision must yield different strong ETags; currently identical (confirmed RED). This is a synthetic filesystem-observation collision, not a claim that the kernel naturally repeated a timestamp during the run.

Parent approved OptionB before production edits. Added strict-parser negatives/order/weak-tag tests, wrong/expired/other-path/subject token tests, GET/HEAD/PUT/PROPFIND consistency, unrelated snapshot/refresh stability, concurrent same-old-version exactly-one-success, late revocation/cancel/hash read failure and quota rollback. Reuse the existing actual shared-TLS business-user/resource approval fixture for a true integrated positive+stale path; package authority fault fixtures alone do not establish production account lifecycle. Run affected package race and focused core tests, freeze small commits and hand to independent reviewer. No repeated entire Go suite, external clients, public listener, installation, account or deployment.

The initial9a8fec4 design/test commit intentionally exposed threeRED mechanisms. Later implementation makes them green and is frozen separately for independent review, not full protocol/product acceptance.


## Concrete approved budgets and actual follow-through

Resources explicitly includes the existing PrivateResources.Limits() getter.
New validates and snapshots immutable admitted bounds; no new schema/config is
introduced. File hashes use only the exclusive tx FS and a separate checked
read-only descriptor, preserving stream offsets. Each read request is at most
32KiB, and context/authority are checked per block and after hashing. Actual
file reads cannot exceed observed size, admitted MaxFileBytes or1GiB; a final
stat rejects changed size/type/mtime. Truncated reads fail closed. Each request
shares byte reservations/refunds: PROPFIND at most MaxTotalBytes (existing
upper bound4GiB); PUT old+new at most2*MaxFileBytes (upper bound2GiB). Original
timeout applies. No content cache crosses requests or relies on mtime/size.

An interacting actual test also exposed the existing HTTP If-None-Match
weak-comparison omission: valid WebDAV AND plus W/current tag wrote204 instead
of412. RFC9110 section13.1.2 requires weak comparison for that HTTP field. A narrow
matcher flag fixes it; If-Match and WebDAV AND remain strong. This does not
claim a complete HTTP entity-tag list parser rewrite.

Final actual gates/source are recorded outside this clone in
webdav-if-evidence/REPORT.md. No real browser/OS client/litmus/deployment,
production throughput or hard native-I/O cancellation is asserted.
