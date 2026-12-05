# M14 controlled WebDAV runtime: integration checkpoint, 2026-11-17

This is a working protocol/resource/Gateway vertical slice, **not complete M14
product acceptance**. No public listener, real account, real private user file,
external service, Mac, deployment, dependency installation, push or CI was used.

## Delivered execution chain

1. An enrolled owner previews `PreviewWebDAVInitialization(p, service, version,
   usernames)`. The returned `WebDAVInitPlan` binds an opaque resource ID,
   separately generated stable opaque subject IDs, exact capacity limits,
   service, configuration/identity versions, expiry and digest. Preview creates
   no directory. Returned slices do not alias the retained approval.
2. `ExecuteWebDAVInitialization(p, planID, "k-"+32hex)` saves its running guard
   and idempotent receipt **before** exclusively creating a fresh private root.
   It then saves ready status, succeeded receipt and audit. Unknown persistence
   fences the Gateway and retains evidence; root creation failures never become
   success or cause automatic adoption. Cancel and original-receipt APIs exist.
3. `ListWebDAVResources(p)` provides an owner-only, path-free inventory containing
   resource/service/phase, original plan ID, approved subjects and limits, and a
   blocked flag. It does not confer initialization or re-binding authority.
4. `Spec{Kind:"webdav", WebDAV:&WebDAVPolicy{...}}` references only this approved
   ready resource. It requires HTTPS, a non-root explicit mount, a business host,
   Basic-only business authentication, and no exemptions/proxy target/strip
   prefix/unsafe response-header or plaintext policy. Material live edits require
   stop/re-enable. A raw `newForward` cannot open an unmanaged WebDAV listener.
5. Gateway uses its existing shared HTTPS listener, certificate/material leases,
   route/host/path/source checks, request cancellation, logging wrappers and
   lifecycle. There is no WebDAV-owned listener or management-cookie gate.
6. The dedicated business authority reuses `businessAuthRuntime`'s verifiers,
   verification budgets, source rate limiting and live binding. A verified
   username only selects an already approved subject binding. Management
   credentials/cookies never become business authority.
7. Bulk snapshot work and data fsync happen in `Transaction.Prepare`, outside
   `g.mu`. `Access.AdmitMutation` checks the live exact business generation,
   identity/account epoch, ready resource and non-retired subject under `g.mu`,
   then performs final prepared-manifest publication under that **same** mutex.
   Actual credential replacement/identity revocation/stop/fence use that mutex.
   Old-generation cleanup and handler draining occur outside it.

## Subject identity and recovery

Subject IDs are not username hashes, display names, management sessions or
credential-runtime generations. Initial resource approval explicitly binds each
business username to a random stable subject within the owner/account epoch.
Credential rotation preserves a currently approved subject. A user absent from a
replacement credential group is permanently retired across retained resources
for that service. Re-adding the same username does not silently reclaim its old
namespace. Changing away from WebDAV also retires that service's bindings.
Adding/re-binding a business subject to an existing root still needs a separate
explicit workflow; the current slice refuses implicit claims.

Schema 22 privately stores the root guard, origin receipt and subject bindings.
Registry, guard, subject and initializer-receipt codecs reject duplicate/case-
aliased/unknown/missing keys and trailing documents. Private root manifests and
properties additionally use the exact bounded package codec. No private host
path or owner/epoch claim enters public State. On reopen, resource identity and
**exact approved limits** must match the guard; corruption or unexpected/stale
files fail closed. Existing file-browser ACL/journal behavior is unchanged.
The common private-files gate now accepts any explicitly supported schema at or
above its feature floor, so the central merge can combine OIDC 21 with WebDAV 22
without discarding an existing private-files feature.

The trusted constructor accepts core's existing reviewed descriptor custody
primitive, including its descriptor-bound Linux tmpfs ACL proof. It is a Go
construction capability, never a configuration/environment/HTTP override. The
package's default native adapter remains strict Linux-only. Existing native
Darwin primitives can be selected by core, but **no Darwin execution was run**.
Shutdown cancels/drains WebDAV handlers before releasing resources and the data-
directory lifetime lock. Native filesystem syscalls can still block; there is no
claim of hard native-I/O cancellation or an instant filesystem commit.

## Verified evidence and bounds

Owned loopback HTTP and TLS clients exercised all listed methods in the package,
plus the real Gateway owner/certificate/material/credential approval chain for
PUT/GET, separate business subjects, rejection of management and anonymous
credentials, private-state reload, credential rotation, durable deletion/re-add
retirement and native custody fencing reflected in runtime health. A deterministic
real-Access test holds the actual `g.mu` during prepared filesystem publication,
queues an approved real credential replacement, confirms mutual exclusion, and
then verifies the revoked generation cannot invoke another publication callback.

The package also tests interrupted and stalled network bodies, live revocation,
request time budgets, concurrent whole-file versions, range reads, ETag PUT
preconditions, quotas, recursive copy rollback, strict recovery, symlinks, lock
conflicts and non-guessable standards-shaped UUID v4 lock tokens. RED/GREEN logs
are in the parallel `webdav-evidence` directory. Focused tests and `go vet` are
not a substitute for centralized whole-product gates. The existing whole-Go
failure/timeout and TinyWindow EOF issue were not changed or declared fixed.

Default committed limits are 64 MiB/file, 256 MiB across subjects and 1024 entries,
with 64 subject domains, bounded paths/depth and bounded dead properties. Staging
can temporarily need twice committed payload. Gateway policy bounds request
bytes and transfer time; serialized resource admission trades throughput for
atomicity. Actual boundary tests use smaller owned fixtures, not a production
64 MiB throughput or large-store performance qualification.

## Explicit remaining full-module gaps

- Full RFC `If` semantics: only one positive untagged lock-token list is accepted.
  Tagged, Not, ETag and multi-condition/list forms are rejected rather than
  silently mis-evaluated by the pinned x/net implementation.
- Lock leases are exclusive, depth 0/infinity, bounded to five minutes and
  memory-only. Durable locks/restart lock reconciliation are not implemented.
- Explicit subject addition/re-binding, resource deletion/archive, retained
  unknown/crash reconciliation, durable per-file mutation receipts/journaling,
  and capacity/performance expansion remain.
- HTTP management endpoints, the complete Vue/i18n/operator review workflow,
  schema-21/22 central merge, packaging/native support declarations and final
  centralized gates remain with the integrating owner thread.
- Actual OS WebDAV clients, litmus, browsers, target devices, public/production
  HTTPS, non-Linux execution and cross-platform native filesystem qualification
  were not run. This checkpoint must remain partial until those are resolved.
