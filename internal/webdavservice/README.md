# Controlled WebDAV protocol/resource foundation

This package and its controlled core vertical slice are **not full M14 acceptance**. The package does
not install a listener, accept management cookies, import arbitrary OS paths, or
reuse the file-browser's blob directory. The core integration installs it in the existing shared HTTPS listener with an
independent business authority; management UI/full-module acceptance remain.

## Interface

- `New(Config) (*Service,error)`, `Service.ServeHTTP`, `Service.Close(ctx)`.
- Config: `Prefix`, `ServiceID`, `Authority`, `Resources`, `MaxRequestBytes`,
  `RequestTimeout`; `AllowLoopbackHTTP` defaults false and only permits a real
  loopback remote peer when explicitly enabled. No forwarded headers are trusted.
- `Access`: immutable service/subject IDs, live context/check,
  `AdmitMutation(func() error) error`, close. Subject must be an approved stable
  opaque business-subject ID plus account/resource identity epoch, **not merely
  a display name, username, management-cookie principal or runtime generation**.
  Credential rotation may preserve the approved subject; deleting/recreating a
  business user must not implicitly reclaim its old namespace.
- `Resources.Begin(ctx,subject,write)` returns one exclusive snapshot transaction.
  `Prepare` flushes/finalizes staged data outside the authority lock; `Commit`
  only publishes prepared metadata, inside final live authority admission.
  `Rollback` always releases the snapshot and performs old-generation cleanup
  outside the authority lock. Do not reenter authority/resources from callbacks.
- `CreatePrivate(parent *os.Root,serviceID string,Limits)` exclusively creates a
  private new resource root. Call **only after explicit approved initialization**.
  `OpenPrivate(parent,serviceID)` reopens only that module-owned root. A missing
  root is not automatically created. Parent admission must enforce reviewed
  ancestry/ACL and an exclusive data-directory lifetime lock. Hold parent
  lifetime until `Service.Close` drains, then `PrivateResources.Close`.

One service instance must exclusively own a resource domain and its lock leases;
replace/drain the old service before installing a replacement. Native filesystem
calls cannot be promised hard cancellation. The HTTP writer must support
ResponseController read/write deadlines, directly or through `Unwrap`.

## Implemented protocol behavior

Authenticated OPTIONS, PROPFIND, GET, HEAD, PUT, MKCOL, COPY, MOVE, DELETE,
PROPPATCH, LOCK and UNLOCK traverse real `x/net/webdav v0.62.0` and a private
`os.Root` adapter. GET/HEAD use streaming/range/conditional serving. Mutation
responses are buffered until prepared metadata has passed final admission and
publication. Failed/oversize/interrupted transfers and recursive-copy failures
cannot publish a partial snapshot. Overwrite defaults, PUT ETag preconditions,
collection dead-property copies and descendant-lock protection explicitly cover
known missing behavior in the pinned library.

Lock tokens are unpredictable opaque URIs rather than the library's predictable
counter. The legacy single positive untagged lock-token If list remains supported.
For existing regular-file PUT only, one untagged list with exactly one positive
token AND one ETag (either order) is also supported. Its ETag is validated before
truncation in the same exclusive transaction, using strong comparison: a
well-formed weak tag is false (412). Only after that conjunct succeeds is a
single token forwarded to the existing lock confirmation. Tagged, Not, OR,
ETag-only, extra-condition and other-method AND forms remain explicitly rejected
(400); duplicate physical If fields fail closed. This is an intentional closed
subset, not full RFC4918 compliance or a claim that unsupported400 is normative
handling for every valid RFC form. Leases are
exclusive, depth 0/infinity, maximum five minutes, and memory-only: they do not
survive restart. A successful resource deletion/move retires source-path leases.
Lease changes now use an isolated snapshot under the exclusive resource-domain
transaction and publish only after the file commit inside final live business
authority admission. Failed preparation, callback/commit or admission cannot
remove/refresh the published leases. Absolute expiry and external tokens are
preserved across successful unrelated writes. The public LOCK timeout is also
capped consistently with the actual five-minute lease. This is an in-memory
transaction guarantee, not durable/restart locking; see
`docs/webdav/lease-transaction-20261117.md`.

Regular-file GET/HEAD/PUT/DAV:getetag now share a quoted SHA256 content ETag,
not the library's timestamp/size heuristic. Each validator opens a separate
checked read-only descriptor in the current transaction, preserves other
handles' offsets, and reads at most admitted MaxFileBytes (hard1GiB) in32KiB
chunks with live context/authority checks. Resources must expose their immutable
already-admitted Limits(); construction rejects absent/default/invalid bounds.
All hashes in one PROPFIND share admitted MaxTotalBytes and request timeout.
PUT's old-plus-new validator budget is2*MaxFileBytes (hard2GiB). No content cache
crosses requests; even repeated validators consume the request budget.
This adds whole-file read I/O (up to old+new for PUT), and an ETag format change
makes previous opaque precondition tags safely stale. Production throughput,
large-file device and native hard-I/O-cancellation qualification remain open.
See docs/webdav/if-token-etag-and-design.md. Ordinary HTTP If-Match remains
strong and If-None-Match uses weak comparison independently of the WebDAV AND.

Default limits: 64 MiB/file/request, 256 MiB committed payload across all business
subjects, 1024 entries across all subjects, 64 subject domains, depth 32,
2048-byte paths, 255-byte segments, 64 dead properties/resource, 16 KiB encoded
dead properties/resource, under 1 MiB total property state. Mutation staging can
need twice the committed payload plus metadata. Requests have a two-minute
transfer budget by default, configurable up to one hour. Storage is serialized
per domain: long reads/writes queue other operations; cancellation and timeout
release admission. This is not a throughput or production-scale qualification.

## Recovery and custody contract

The private manifest has exact case-sensitive keys `Schema`, `Service`, `Limits`,
`Scopes`; Limits has `MaxFileBytes`, `MaxTotalBytes`, `MaxEntries`. Exactly one
JSON document is allowed. Duplicate keys at **every** object/map depth, aliases,
unknown/missing keys, invalid UTF-8/surrogate escapes, wrong shapes/nullability,
noncanonical numeric representations and trailing documents fail closed. The
same exact decoder protects persisted dead properties. JSON whitespace, object
order and equivalent string escapes are accepted. The codec does not silently
repair or rewrite corrupt state.

Every directory/file is private and owned by the effective UID; ordinary files
must have one hard link. Symbolic links and unsafe entry types are rejected;
`os.Root` also prevents escapes. The current native adapter is Linux-only and
requires exact absent access/default ACL observations on its filesystem
allowlist. It deliberately rejects tmpfs returning EOPNOTSUPP: sharing core's
reviewed, descriptor-bound kernel proof remains an integration task, not a new
permissive fallback. Other platforms are unavailable pending native review. Core may instead pass its existing reviewed native
`DescriptorCustody` primitive through the trusted `WithCustody` constructors;
this is never a configuration, environment or HTTP selector. `Limits()` returns
immutable admitted limits for approved-guard matching, and `AuthorityState()`
reports a memory-only fence/closed state under authority locks.

Snapshot files/properties are flushed before an atomic manifest rename and
parent-directory sync. An unconfirmed metadata publication fences the provider
and retains evidence. Unexpected or stale generation files on reopen are refused
rather than automatically adopted or deleted. Crash reconciliation, retained-
evidence management and durable mutation receipts/journaling still need product
integration. Existing file-browser ACL/journal rules are untouched.

## Evidence and remaining acceptance

Focused tests use owned workspace directories and real loopback HTTP/TLS clients,
including range requests, all methods, subject isolation, concurrent whole-file
publication, quota rollback, early disconnect, live revocation of a still-open
upload, timeout of a stalled body, denied final admission, strict recovery, and
symbolic-link refusal. Mechanism RED/GREEN logs are outside this clone under the
parallel `webdav-evidence` directory.

Core preview/execute/audit, final revocation-lock integration, schema22/private
root registration, approved stable business subjects/replacement retirement and
existing shared-TLS wiring now have focused loopback evidence; see
`docs/webdav-controlled-runtime-20261117.md`. Still NOT VERIFIED/NOT IMPLEMENTED:
management UI/i18n, OS WebDAV clients/litmus, actual target devices, production large-file
performance, platform adapters, durable locks, full RFC If semantics beyond the documented PUT subset, crash/fault
reconciliation, and full-suite/product acceptance. Focused package tests are not
product delivery or a replacement for centralized full gates.

For the Linux offline operator copy that chooses only manifest-referenced
storage after an interrupted write, see
[WebDAV storage recovery](../../docs/webdav/native-storage-recovery.md).
Ordinary startup still rejects unexplained files, and recovery does not
re-enable a listener, preserve transient locks, or modify the original.
