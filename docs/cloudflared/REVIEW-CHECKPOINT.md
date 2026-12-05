# Restricted connector review checkpoint

This is a modified, unsigned cloudflared `.2` candidate, not an official Cloudflare binary.
Candidate source `9c29d765a3b39d86e0f41da77f1a95aedb0f0bc9`, SHA256
`f010f0e7cb36798ba8d247dd7c24ccedbde8f80a20a3ee16e7264e89c99397ec`,
mandatory upstream build tag `happy_operator_localonly`, linux/amd64 only.
Original official offline admission remains separate and cannot launch this path.

## Implemented scope

- Explicit native private binary/credential/CA snapshots, sealed launch descriptors, fixed named tunnel HTTP2 argv and non-inherited environment.
- Explicit edge CA set (upstream `--cacert` branch does not append built-in/system roots). This is CA trust, not leaf pinning; ordinary resolver files remain an OS dependency.
- Prepare does not start. Native startup never starts. HTTPS `live/preview`, `live/execute`, `live/cancel`, `live/receipt` are separate typed operations.
- Issued original owner/session and source/identity/config/component/trust bindings. Stop review includes exact original run/start-job ID.
- Durable unknown intent before launch; second durable terminal receipt; save uncertainty fences and joins children. Missing receipt is not proof of non-execution.
- Configuration/source mutation, prepared-record replacement, revoke, Close synchronously close/join the owned process. Expiry cancels process context and lifecycle sweep joins/removes it (25 ms sweep, not a zero-latency scheduler guarantee).
- Existing generic schema28 with explicit31 preservation, no29/30 admission. Runtime is not persisted/resumed.
- Process existence is `not_connected`; no health/connected claim. Succeeded start job means process creation only.

## Actual qualification and exclusions

Core tests use real owned `/bin/sleep` processes, never actual provider Start. Native process acceptance runs formal local initialization, password login, HTTPS, private candidate admission and its real offline validator, owned Happy HTTP source, prepare, live preview/cancel, invalid execute, logout and separate public-CA readiness probe.

For defence in depth native negative execute uses both cancelled approval and structurally invalid key, so a cancellation regression cannot start the provider through this test. Core cancelled-approval execution has an owned launcher guard.

No Cloudflare account, DNS discovery, edge connection, public ingress, remote CA interoperability, Docker, browser or non-Linux platform acceptance. No frontend integration in this branch. No automatic renewal/resume. Child process group closure is not an OS sandbox and cannot guarantee termination of escaped daemon/session descendants.

Independent reviewer should challenge lock/Save/expiry windows, resolver completion after revocation, same-name stop/restart binding, retained input races, schema/private audit projection, forwarded-header downgrade and live receipt namespace. Source/global version closure is conservative; unrelated configuration changes also close existing runs.
