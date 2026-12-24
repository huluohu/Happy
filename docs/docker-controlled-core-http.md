# M27 controlled Docker core/HTTP slice: qualified fixture, not Engine acceptance

**2026-12-03 addendum:** Docker Engine 29.2.1 (API 1.53) in an isolated Linux host covers owner-approved inspect, statistics and start/stop in an isolated Linux host. The older scope below is the original controlled-protocol fixture. The latest stop-specific header timeout is five seconds, not the original three; other request headers and absolute operation budget are unchanged.

## Frozen scope and source

The isolated branch is based on c7bbb66, with terminal schema31 present. It adds
only explicit schema33; central integration must retain its independent schema32
union. It must not accept historical13–15, missing28–30 or arbitrary future numbers.
No App/api.ts edits, Docker daemon installation, host permission, external account, registry,
image pull/push, live deployment or real daemon connection is included.

Engine v1.53 REST contract is [official Docker API](https://docs.docker.com/reference/api/engine/version/v1.53/).
The downloaded official OpenAPI source has SHA256
6e79a473bdd4f0ef5394b069aa3a065e92a7fa947e940e78fa0af2100384afbe.
The official moby/moby/client SDK v0.6.3 was evaluated. A bounded stdlib adapter
keeps only Info/Inspect/Start/Stop, no environment/negotiation/raw method interface;
no new dependency or copied protocol implementation is used. TLS daemon credentials
are high-impact host authority, as explained by
[Docker daemon access protection](https://docs.docker.com/engine/security/protect-access/).
There is no authorization here to obtain/use any real host daemon's credentials.

## Operator input and custody

`core.OpenDockerManager(absoluteInputPath)` snapshots an exact owner-private
input with the existing strong private-file reader (ownership, restrictive file
and ancestry permissions, no symlink replacement/ACL expansion). This performs no
network I/O. Outer JSON is exact `config,caFile,clientCertFile,clientKeyFile`;
material paths are canonical absolute owner-private paths. CA must contain only
CA certificates, and client cert/key must match. Original buffers are cleared;
Go TLS key object retention is not a claim of physical memory erasure.

`config` exact fields (case sensitive) are `Name,OwnerID,Address,ServerName,
ServerSHA256,EngineID,Targets`. Address is a literal private/loopback IP:port,
port>=1024. ServerName, explicit CA, exact server-leaf SHA, EngineID, one client
identity and complete immutable target list are required. Each Target has exact
`Name,ContainerID,ImageID,RequiredLabels,SecuritySHA256` fields. Targets are1–16;
labels1–8 must have `io.happy.` prefix. IDs are full64 lowercase hex; ImageID is
sha256:full64hex. Browser values never create/replace this configuration.

The ownership transfer is `g.ConfigureDocker(manager)` once. Configured OwnerID
must be a current enabled unscoped owner. On error the caller closes manager; on
success Gateway owns cancellation and Close. Native startup explicitly opts in
with `--docker-input=/absolute/private/operator.json`; absent flag is off, not
a default socket/env lookup. Persisted state never recreates a manager or replays work.

Endpoint is dialed directly, no DNS/proxy/HTTP redirects/Unix/SSH/npipe/plaintext,
no default Docker socket/env fallback. Each connection rechecks CA/hostname/leaf;
each observation rechecks daemonID. TLS roots/certDER/config/labels are copied,
not aliases into caller mutable objects. Fixed API1.53 is never negotiated down.
A trusted TLS daemon or another authorized daemon actor can still lie/race; Docker
provides no atomic inspect-and-start compare-and-swap. This is not an OS sandbox.

## Exact target and security envelope

Info must identify Linux and enabled default/builtin seccomp. Only explicitly
fixed existing containerID AND imageID AND required labels AND full security digest
qualify, never a label alone. Digest includes entire Config (including Env,
Entrypoint/Cmd), HostConfig, image, mount/launch metadata. Env/Cmd/daemon response
bodies/keys/endpoint paths never enter public or persisted DTOs.

Closed official Config/HostConfig/Inspect-root field surfaces reject unknown
fields. Nonroot numeric User, readonly rootfs, network none, private Pid/Ipc/UTS/Cgroup modes,
no added caps/devices/DeviceRequests/binds/mounts/volumes/ports, ALL caps dropped,
no-new-privileges, bounded memory/swap/CPU/PIDs, no restart/autoremove, logging none
are mandatory. Host namespace modes (Pid/Ipc/UTS/Userns/Network/Cgroupns), unconfined
SecurityOpt, sysctls/cgroups/extra hosts/DNS/storage options/privileged flags and
all other nonzero unreviewed HostConfig fields are rejected. ProcessLabel and
MountLabel must both be explicit empty strings and are included in the digest;
nonempty SELinux contexts are unsupported pending separate review, never treated
as ordinary mutable metadata. UsernsMode must be
empty (no explicit host override); daemon userns remapping is not attested and host
user-namespace isolation is not claimed. Required kernel masked
and readonly paths are checked. Mount list is empty; malformed NetworkSettings or
none endpoint object fails. This deliberately rejects normal Docker defaults that
have not been reviewed; it does not prove the approved image/command is benign.

## Approval, execution and evidence

Formal issued current full-owner identity/session is required, not management
cookie alone and not a generic HTTP/FTP credential purpose. Inspect captures only
safe state/fingerprints. Preview has no POST and binds original owner/session,
identity-book/main/module versions, immutable manager/target/security fingerprints,
state fingerprint and two-minute expiry capped by session expiry. One active
mutation, four pending plans and lifetime64 ledger entries are bounded.

Execute requires exact planID+digest+idempotency key. It re-observes, verifies all
bindings and state, writes original running Job/record/idempotency key to durable
state BEFORE worker dispatch. Manager observes once more and calls fresh Gateway
admission immediately before fixed start/stop. Stop explicitly uses `t=3`. Requests
are absolute8s, connect/TLS/header3s, bounded1MiB JSON/depth16/duplicate-free Unicode,
HTTP1 without keep-alive or retries. Public HTTP has independent2 request budget.
Success means204 followed by fresh desired-state/same-spec inspection, not inferred
from socket write and not proof of future health or exclusive causality.

After admission every EOF/timeout/cancel/bad reply is possibly executed, so it
retains unknown. Revocation/expiry/Close synchronously cancel captured network
leases and unsubmitted approvals. They cannot recall a request already accepted by
Docker, nor silently send an inverse stop/start. A successfully started container
continues until a separately approved stop or external operator intervention;
this slice does not claim a daemon-enforced runtime lease/automatic expiry stop.

Any unknown Docker Job fences new Docker mutations. A failed/uncertain state write
additionally uses Happy's global persistence fence, denying even fresh login until
reopen. Restart changes durable running Job to interrupted/unknown, does not adopt
current daemon state, and never resends a POST. Successful durable terminal write
remains success even when its sync return was lost. Unknown is not cleared by a
later matching state observation. There is no force/reconcile/retry resolver in
this slice: operator investigation is required, not automatic replay.

`DockerReceipt(freshPrincipal, originalPlanID, originalDigest)` is owner+identityEpoch
bound and needs no original execute key or manager. It returns exact original Job,
moduleVersion, target and before/optional-after safe metadata. Foreign owners and
scoped subjects cannot read/execute it, nor discover private evidence through
PublicState/QueryAudit. JSON schema/Job/record/snapshot decoders are closed, exact
operation/status/code/timestamp/ID/digest tuple checked. Records have contiguous
module revisions and one-to-one exact original Jobs.

## Dedicated HTTP contract

All paths below are POST only, actual HTTPS, exact Host/Origin, one current
`X-Happy-Session` and `X-Happy-Owner`, one authenticated cookie, JSON media type,
closed duplicate-free/Unicode-valid object, max4096 bytes, no query/RawPath/ranges
or trailers. HTTP read8s/write9s; generic legacy APIs are unchanged.

- `/api/docker/status` `{}` -> DockerStatus, no daemon I/O.
- `/api/docker/inspect` `{target}` -> safe current Snapshot.
- `/api/docker/preview` `{operation:"docker.start"|"docker.stop",target,version}`
  -> DockerReview; target is only an operator-configured opaque handle.
- `/api/docker/execute` `{planId,digest,key,confirm:true}` -> original Job. Unknown
  intent-persistence outcome keeps original Job metadata rather than generic loss.
- `/api/docker/cancel` `{planId}` -> `{cancelled:true}` (cancels local authority,
  does not claim remote rollback).
- `/api/docker/receipt` `{planId,digest}` -> fresh owner-bound original DockerReceipt.

Future UI must capture a detached immutable original capsule immediately before
actual HTTP dispatch, retain multiple unknowns, discard pre-dispatch cancellations,
keep execute key only live, and settle only via fresh exact original receipt. A
terminal execute reply may pin original Job ID/time but must not settle recovery.
Do not enable schema33 UI by a numeric whitelist without complete strict decoders.

## Actual verification and remaining qualification

Environment check found no docker CLI or standard Engine sockets. No real daemon
was queried/installed/started. All Engine protocol tests use owned Go loopback mTLS
HTTP fixtures, never Docker. Separate formal HTTPS management login tests call the
real handlers/Gateway through those fixtures. Verified: start/stop approval and
original receipt; security/command drift rejects; wrong leaf/daemonID/redirect and
no proxy; accepted POST+EOF/Close uncertainty; cancellation/expiry before dispatch;
revocation after accepted POST; four before/after pending/terminal persistence
windows; restart locked/no replay; foreign actual created-account state/audit ACL;
closed ledger/Job and explicit schema rejection; malformed HTTP/confirm/transport
boundaries. Focused race/vet logs live beside the clone under docker-evidence.

Not verified or delivered: actual Engine/daemon/API-default compatibility, Unix
socket custody, other OS/runtimes/rootless profiles, actual container start/stop,
external mTLS endpoint/network permission, Docker Desktop, daemon access grants,
central integration qualification, product UI/navigation/strict public decoder,
unknown manual-resolution workflow, create/pull/exec/logs/delete/restart/network/
volume management. No full M27 or complete27-module delivery claim is supported.


## Native/private-container production startup follow-up

`--docker-input` is default off and requires explicit native management HTTPS
`--management-origin` plus private `--management-tls-input`. Docker opt-in conflicts
with healthcheck, recovery inspection and local identity lifecycle. Container mode
requires paired canonical same-port container bind plus an explicit valid private
management CIDR, including the existing actual socket-endpoint admission. Missing,
empty, unmasked/public CIDR, mismatched-port and plaintext modes reject. Rejections occur
before creating the data directory for conflicting CLI modes. Normal invalid
startup may create its private directory/lock, but no state rewrite, restored
service listener or Engine request.

The private Docker manager is loaded without network I/O before binding management.
`OpenOptions.DockerManager` is trusted in-process operator custody, not HTTP data.
The locked decoded identity book must contain the exact configured enabled,
unscoped full owner before any migration/save/listener restoration. A missing
book or a foreign owner rejects; with the Docker manager requested, startup
refuses while no owner exists (`docker_owner_required`). Gateway
configures and owns this manager before restoring saved services; formal issued
HTTPS account sessions and bound approvals are still required for every API call.
No Docker target is observed or mutated merely by startup or metadata status.
On startup failure the caller closes the manager; on normal exit Gateway cancels
and joins its operations and closes manager before releasing custody. Main keeps
an idempotent deferred Close as a failed-startup safety net.

Tests invoke the actual production run() in isolated subprocesses and additionally
support the separately built native executable through the test-only
`HAPPY_DOCKER_NATIVE_BINARY` environment variable.
Local first enrollment uses OpenLocalIdentity's preview/explicit execute, not a
manually forged authenticated principal. HTTPS login, cookie/stamp/owner binding,
private operator CA/client-key input and exact real routing are exercised. The
owned Engine fixture is still a Go mTLS HTTP server, NOT Docker Engine.

Actual sequences include: no flag -> unavailable/zero Engine traffic; explicit
input -> configured but zero traffic before inspect/approval; start and stop ->
fresh original receipts; accepted POST+EOF -> unknown; no-flag reopen -> locked,
original multiple receipts, no replay/Engine traffic. Bootstrap, wrong owner and
public operator input reject without state mutation or Engine traffic.
Signal shutdown during an accepted blocked POST must close its network request,
join safely, retain original unknown on reopen, never send inverse mutation, and
release the management listening socket. No public tunnel/host daemon/account or
external credential was involved. Built unchanged baseline web assets merely make
the real executable embeddable; this is not UI/browser qualification.


## Bounded container-installation compatibility correction

The initial native-only Docker startup guard was a conservative unqualified
installation floor, not a Docker API/mTLS protocol requirement. It also blocked
Happy's standard container CMD. `dockerDeploymentAdmission` now admits a qualified
private-container configuration only if it retains the same native fixed HTTPS
origin/TLS custody and canonical management port AND explicitly configures a valid
private management CIDR and matching container bind. Both accepted socket endpoints
must be in that network (or the existing paired-loopback health/native path); HTTP
headers cannot supply or override either address. No CIDR, empty/partial flags,
public/unmasked network, plaintext, missing TLS, port mismatch still reject before
private input or a listening socket is opened.

This does not grant daemon authority: current formal full-owner sessions, exact
configured owner, target labels+container/image/security digest, fixed private-file
mTLS Engine identity, no env/socket URL/proxy/redirect, original receipts and unknown
fencing are unchanged. It does not install a daemon, mount a Docker socket, weaken
host permissions or authorize any real host/container/registry access.

The original real-CLI refusal (`docker_native_only`) is retained as RED evidence.
The corresponding GREEN CLI intentionally supplies a missing TLS file, so admission
must reach private TLS custody and fail before net.Listen; it never opens a wildcard
or real-LAN listener. Independent pure socket-address malicious cases exercise both
endpoints. A real owned-loopback TLS listener wrapped in the exact production
managementListener applies the private-container policy, uses actual local identity
enrollment/owner and viewer logins and operator-private mTLS Engine fixture, then
runs inspect/start/stop/original receipt/accepted-EOF unknown/new-write fence/Close.
Non-owner calls cannot connect to Engine. This establishes policy/protocol behavior,
not actual Docker/container/bridge/NAT/mount or real daemon interoperability. Those
platform qualifications remain explicitly outstanding.

## One owner-scoped resource sample

The selected running target may be sampled once on explicit request. The backend
uses the same authorized Engine ID, client mTLS, operator-approved container ID,
image, labels and security digest as inspection. It asks the pinned
[Docker Engine API 1.53 stats endpoint](https://docs.docker.com/reference/api/engine/version/v1.53/)
for one non-streaming sample, then observes the target again and suppresses the
result if container state or scope changed. Only raw memory usage, memory limit,
process count and sample time are displayed. Missing fields are not rendered as
zero; this is not Docker CLI cache-adjusted memory, CPU percentage, or a chart.

The owned mTLS fixture and native management process exercise the feature. No
real Docker daemon has been qualified by that test.
