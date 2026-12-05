# Controlled Docker Engine API foundation, not complete M27

Uses only the official documented Engine v1.53 HTTPS Info/Inspect/Start/Stop API.
The official moby/client SDK was evaluated; this bounded stdlib adapter intentionally
has no FromEnv, negotiation, raw HTTP method, exec/create/pull/delete, registry,
mount/network mutation or arbitrary URL interface. No new dependency is added.

Open requires a trusted startup mTLS configuration, exact literal private/loopback
IP:port, CA/ServerName/server-leaf pin/Engine ID, explicit target owner, full container
IDs/image IDs/required Happy labels AND admitted full security digest. It performs
no discovery or connection. Unix/SSH/npipe/plaintext and proxy/redirect/version
fallback are unsupported, not silently enabled. Real daemon credentials would confer
high-impact host authority and require separate explicit operator authorization;
this foundation does not obtain such authority or install/configure a daemon.

SecurityDigest validates the closed official HostConfig/Config field surface,
rejects unsafe/non-reviewed values and binds entire Config (including Entrypoint,
Cmd and Env), HostConfig, immutable image, mount and relevant launch metadata.
Only nonroot/read-only/network-none, private Pid/Ipc/UTS/Cgroup modes and no explicit
host userns override, zero host mounts/devices/
added capabilities/port publication, ALL caps dropped, no-new-privileges,
no-restart/no-autoremove, logging disabled and bounded CPU/memory/PIDs qualify.
Unknown security fields fail closed. This is deliberately narrower than general
Docker management, not an OS/kernel sandbox or proof an image is benign.

Observe verifies mTLS/daemon identity and exact target. Apply re-observes before
its caller-supplied admission gate; after gate issuance every timeout/EOF/unexpected
reply is possibly executed, with Dispatched=true and Verified=false. It never
retries. Success requires received204 plus fresh same-spec desired-state read.
Docker has no atomic compare-and-swap across inspect/action; other direct daemon
actors can race outside this facade. The outcome does not prove exclusive causality
or future container health. Revocation cannot recall already accepted daemon work.

The caller must journal intent before Apply, bind formal current owner/session and
approval, cancel leases on revocation/Close and preserve unknown without replay.
Private-input custody/core/HTTPS approval integration is documented in
`docs/docker-controlled-core-http.md`; it is not a daemon qualification or executable
UI or central release integration. Native default-off startup is covered by
owned subprocess fixtures in that document. Response bytes are bounded and never projected wholesale;
no Env/Cmd/private key/error body enters public DTOs. Reference release/clear is not
physical memory-erasure assurance.

Current evidence uses an owned Go mTLS HTTP fixture speaking these API paths,
not Docker Engine. Tests establish protocol/safety/state-machine behavior only.
Docker CLI and standard engine sockets are absent; no real engine, image, public
service, registry account, host namespace/mount/privilege or daemon permission was
touched. Native engine/platform/API-default/client and full module qualification
remain blocked. Official schema source and hash are in the design document.

Empty UsernsMode forbids an explicit host override but does not attest daemon
user-namespace remapping; this adapter does not claim host user-namespace isolation.

ProcessLabel/MountLabel must be present strings and empty in this first qualified
profile, and are included in the security hash. Nonempty SELinux profiles (including
privileged spc_t), missing/malformed labels are unsupported rather than silently
admitted as metadata. Future profiles require separate explicit security review.

Owner-only resource reads use Engine v1.53 with `stream=false&one-shot=false`
for one response containing adjacent Linux CPU observations. The projected
`cpuPercentHundredths` is optional: 10000 means one full logical CPU.
Invalid, reset, stale, or unavailable readings omit CPU rather than using zero.
The same snapshot reports aggregate `networkRxBytes` and `networkTxBytes`,
as cumulative byte counters rather than a rate. Both require complete,
nonnegative counts for every interface within the bounded sample; an
incomplete or oversized pair is omitted, not zero. Raw counters, CPUs,
interface names, packet and error counts are not sent to the console.

The owner-initiated sample may show the last observed Engine health status
(`starting`, `healthy` or `unhealthy`) from the already pinned, matched running
container. No additional Engine request, health probe, or log fetch is sent.
Missing, unknown and stopped do not stand for healthy. Health check logs,
commands, and failure counts are never projected. This is the
[daemon's health status](https://github.com/moby/moby/blob/master/daemon/inspect.go),
not Happy's own app readiness or a Compose lifecycle result.

Resource snapshots additionally expose optional `blockReadBytes` and
`blockWriteBytes` from the Engine's cumulative block-device I/O accounting.
The pair is unavailable (not an invented zero) if counters are absent, partial,
duplicated, or exceed the browser-safe bound. The projection does not return
device numbers, diagnostic metadata or overlapping cgroup v1 totals, does not
sample a host filesystem, and does not change target admission or grant any
additional Docker action. See Docker's [reference calculation](https://github.com/docker/cli/blob/master/cli/command/container/stats_helpers.go).
