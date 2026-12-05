# M26 controlled rclone candidate boundary

The owner-only local copy and verified download workflow is integrated in the
management UI; it is not completion of M26. External AI/MCP writes, scheduled
operations and provider credentials are not enabled.

## Component provenance and actual qualification

The preinstalled `/usr/bin/rclone` reports `rclone v1.60.1-DEV`, SHA256
`20df3d5eac5d4e187ce638e4216354e7fa6778c3c51f0caf48c48acca9686354`.
It is owned by `nobody:nogroup`, mode0755, has no dpkg package ownership, and
is NOT used for this implementation's successful component tests. Discovery
and help were inspected before the provenance finding; further execution of
that unqualified binary stopped.

The official binary-download endpoint timed out under the existing network.
The explicitly permitted official Go registry source route succeeded, with
sumdb verification enabled, no direct/mirror fallback and no elevation:

- Source: `github.com/rclone/rclone@v1.76.0`
- Source sum: `h1:Gabl7KmhxyOXyMtFNA/s6wZ3LZ/2x0NP7xZLNEW3Guo=`
- go.mod sum: `h1:PoNZIA6Rv+01jY+WxLTz08i/QBEPz/6L5s1aD24Z5tc=`
- Official tag origin: `e982ff36668f5130d94b4f70409babb3d964df42`
- Build: unmodified official complete CLI, Go1.27.4 (the source tag defaults
  to version output `rclone v1.76.0-DEV`; it is not the vendor precompiled zip),
  `go install -p 2 github.com/rclone/rclone@v1.76.0`
- This build SHA256:
  `d24792d86f4777f594d50d47df371da5719814fe4b6213f75a44785750923810`

The private component is not committed to the source repository. Trusted
startup selects its absolute `BinaryPath`, expected SHA and provenance once;
no request can select a binary. Open and every component invocation verify the
pin and permitted file owner/mode. Hash matching alone is not source provenance.
The fallback unqualified system binary fails the ownership check on this host.

Real tests require `HAPPY_RCLONE_BINARY` and
`HAPPY_RCLONE_APPROVED_SHA256` matching that provisioned official build. They
passed with the real component, not a fake CLI. Without explicit provisioning
these tests skip and that is not acceptance. No production/security-advisory,
all-provider or full-device qualification follows from a successful local run.

## Private DTO and adapter contract

- `Open(ctx, Options)` uses a startup-fixed pinned binary, application-owned private custody
  root, Linux exclusive lock, mandatory Authority and mandatory Journal.
- `CreateResource` mints an opaque ID inside that custody root. `Import` receives
  a bounded leaf and reader, never a host path; no import while a transfer runs.
  These are trusted custody adapter primitives, not public upload APIs.
- `Request` permits only copy/sync/check/list. Source/destination are minted IDs;
  crypt references resolve only through `Credentials.CryptPassword`.
- `Preview` validates owned trees and exact filters/crypt references, performs
  bounded component dry-run for copy/sync and read-only inspection for other
  operations, records source/destination content revisions, then seals a plan. Physical copy/sync reservation includes both owned trees
  and bounded crypt framing; a 16MiB maximum upload remains round-trippable.
  A plan projection is copied, cannot mutate the stored request, expires after
  two minutes and has no executable argv field. Sync requires explicit deletion.
- `Execute` requires PlanID, exact Digest/Binding and idempotency key. Authority
  must bind the application's existing owner/session/version/expiry approval to
  that digest. There is no permissive adapter. Approval text, IDs or a scope
  alone are not credentials or authorization.
- `Journal.Claim` must durably reserve core job/audit/idempotency before dispatch.
  The private companion also fsyncs pending before launch. `Journal.Complete`
  receives the terminal observation. Any persistence ambiguity fences writes.
  Callbacks must be bounded, must not recurse into Manager, and core must call
  Manager without holding Gateway locks (manager -> Gateway lock order).
- `CancelPreview`, `Progress`, `Cancel`, `Wait` and `Reconcile` use typed IDs/results. Host API
  adapters must still enforce object ACL before exposing a manager job ID.
  This package has no per-request principal selection and must not be shared
  as a directly accessible public service.

## Lifecycle, uncertain results, retry

At most one operation runs, with a bounded deadline, process kill/cancel and
joined wait. Live Authority.Context cancellation and periodic exact approval
checks stop the worker. Caller contexts for asynchronous Execute must be the
captured authority lifetime, not an HTTP handler context that ends on return.
The binary is hash-checked immediately before every component invocation.

Local journal pending/running becomes `unknown` after reopening. A key retry
returns its original receipt only, never redispatches. An executed PlanID cannot
be reused with a new key. rclone internal retries are fixed at one. A successful mutation must additionally
pass an independent read-only download/check of the exact filtered logical
contents before its receipt sets `ResultVerified=true`. A failed verification
is conservatively unknown, never automatic replay. Failed or
cancelled mutations are conservatively unknown because partial destination
writes/deletes may have occurred. Nothing is automatically rolled back or
replayed. Reconcile performs a fresh read-only `check` (copy uses one-way),
reports matches/not_verified and exit code as an observation (failure never proves equality), and never changes the original unknown
receipt into success. Recovery/retry needs a fresh exact preview and approval.
Core must also reconcile its own pending claim if companion persistence failed;
absence of a private receipt does not prove no action happened.

## Process and credential custody

Every invocation has a new private command directory and explicit private
`--config`, cache and temp locations. Environment is rebuilt from a tiny list;
no inherited HOME/rclone remotes/password-command/provider credentials/proxy or
loader environment is forwarded. Only fixed typed arguments are constructed.
No raw CLI, backend string, shell, network provider, TLS-disable, symlink-follow
or host mount operation is accepted.

Crypt passwords are short-lived custody values, obscured through component
stdin, then supplied through per-command environment rather than argv or
persisted config. Obscuring is NOT encryption and per-process environment is
NOT a hardened secret vault. Same-user/host-admin process inspection and Go
memory erasure are not defended or claimed. Application root permission and
ownership, exclusive lock, no symlink ancestors/entries and bounded regular
files protect against ordinary request-controlled path escape, not a hostile
host administrator replacing files concurrently.

Stdout is capped. JSON logs are parsed only for numeric stats/event counts;
raw messages, object paths, errors and contents are never journaled. Stderr is
not returned by public errors. Crypt command config contains only fixed type
and the owned path and is deleted after each joined invocation.

## Acceptance still missing

- Real official-component owned local copy/sync/check/list, nonzero JSON byte
  progress, cancel/unknown, crypt/filter round-trip, failed check/fresh recovery,
  authority revocation, joined close and receipt restart tests passed. This
  qualifies only those fixture journeys, not the complete M26 module.
- Core owner/version/session-bound adapters, durable audit, authenticated
  routes and six-language GUI are integrated for the bounded local-copy
  workflow. Managed storage retention and general remote jobs are still outside
  this slice.
- Providers beyond owned local/crypt-local, credential rotation/revocation,
  provider retries/rate limits/reconnect/TLS and actual accounts are unavailable.
- FUSE/mount is deliberately unavailable. No privilege elevation, FUSE
  installation, host mount or network changes were performed. The official
  component was built only in the private application workspace.
- No additional-version interop/security-advisory qualification, platform/device
  matrix, performance, crash-fault injection or 72-hour stability is claimed.

Official component behavior references (read-only):
https://rclone.org/docs/ , https://rclone.org/crypt/ ,
https://rclone.org/commands/rclone_obscure/ . Current upstream documentation is
not a field-by-field product reference baseline. The official source build is
v1.76.0; the old preinstalled DEV binary remains unused and unqualified.
