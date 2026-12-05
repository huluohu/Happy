# Controlled terminal (M16), work in progress

Linux fixed-profile PTY, formal-account management API and native HTTPS startup are implemented and targeted-tested. The standalone xterm UI still needs central App/API wiring and real-browser validation; this is not a complete cross-platform or unrestricted-shell terminal module.
- Official `github.com/creack/pty v1.1.24` (MIT) and `github.com/gorilla/websocket v1.5.3` (BSD-2-Clause), resolved through proxy.golang.org and verified sum.golang.org. Exact hashes in go.sum; license texts alongside this file.
- Only operator-selected immutable profile names may start. No browser-supplied process argv/environment/directory. Nonroot runtime, installed executable owned by a different identity with no group/world write, no effective write permission, retained executable and directory descriptors. Installation remains trusted; no protection against an administrator deliberately modifying an approved executable in place is claimed.
- PTY/session/process group is **not an OS sandbox**. The selected program has the service UID's filesystem rights. A distinct service identity/strong sandbox requires separately qualified deployment, not a hidden test bypass. Profiles must not provide arbitrary shell or interpreter evaluation. Native/API activation is explicit and defaults disabled.
- Maximum two sessions, up to10minutes, input up to1MiB/output up to8MiB; default5minutes/1MiB each. Per-input frame4096bytes, bounded output queue. Deadline/overrun/cancel stop and reap direct child, kill remaining members of its process group before reaping leader. Output is transient, not audited/persisted; Close clears queued output and joins pump. Escaped sessions/process-group descendants are not a claimed sandbox boundary.
- Linux actual PTY round-trip/resize, lifetime, bounded input, cancellation and retained-program replacement tests run. TLS WS/formal-account/native-process integration is targeted-tested below. Darwin/ConPTY/browser/Docker are NOT qualified.

Evidence root: terminal-evidence. 01 absent runtime API RED;02 actual PTY timeout exposed Go File.Fd resetting blocking;03 retained fd GREEN.04 post-Close buffered output RED;05 cleared/joined output GREEN.06 original replacement test falsely passed because kernel TTY echo did not prove child-program processing; replaced with real tr lowercase→uppercase output,07 actual replacement RED.08 root-only ownership assumption rejected cloud mapped-system UID65534;09 explicit non-service-owner/effective-write custody plus retained descriptors GREEN. No ownership or permission changes were made.

Runtime follow-up: every launch checks retained executable SHA256, file mode, effective write denial and absence of file capabilities; private cwd owner/mode is checked at preparation and each launch. Descriptor binding hashes name, fixed args, program digest and private cwd inode identity. Initial TempDir fixture was0755 and correctly rejected; fixture now creates explicit0700 child, not a production escape. Normal process exit preserves bounded final output until explicit Close, whereas revoke/cancel clears output. Finished sessions keep their bounded slot until Close, so unconsumed output cannot accumulate without bound.

Transport foundation: actual TLS WebSocket→fixed tr PTY→uppercase output→resize→revocation/handler join passes. Uses gorilla/websocket framing, no compression. Protocol happy-terminal.v1; first binary frame opcode2+64hex ticket, never ticket in URL/header. Subsequent input opcode0+1..4096 bytes, resize opcode1+two network-order uint16 dimensions; output opcode0+PTY bytes. Exact native HTTPS authority/Origin, no query and mandatory subprotocol. This adapter does not provide account authorization itself: server must first validate formal session, then callback consumes one-use bound ticket. Core/HTTP admission now supplies the formal original-session callback described below; bridge-only tests do not substitute for that admission.

## Management admission slice (Linux/native verified, central UI pending)

The controller requires an issued formal unrestricted-owner management session.
Bootstrap, scoped principals and business credentials do not become terminal
administrators. Preview is bound to the original principal/session, identity
version, configuration version and terminal revision. Execute saves durable
intent before spawn. A single short-lived connection ticket is returned only by
stamped HTTPS POST, retained only as a hash, and consumed in the first protected
WebSocket frame, never a URL. Uncertain save fences the gateway and synchronously
closes processes and registered WebSocket writers. Logout/revocation uses the
same canonical invalidation barrier. Restart never resumes a process or ticket.

Terminal records and private audit remain owner-specific; public receipts use
the existing actor pseudonym. Schema 31 is exact opt-in, not permission to accept
unknown intervening schemas. At most 64 historical records are admitted; the
remaining quota is explicit. No automatic pruning is implemented.

Evidence 29→30: actual HTTPS formal-login→approval→receipt→ticket→WSS→owned `tr`
uppercase transform→logout joined transport. Evidence 31→32: changing retained
cwd to group/world accessible after preparation is rejected at launch (earlier
candidate admitted it). Evidence 32 combined race: runtime 1.455s, core 6.776s,
HTTP 1.775s. Evidence 34 strict private native profile input race 1.151s.
Evidence 36 core ticket cross-session and closed-codec checks race 3.964s.
These are targeted tests, not a full-project/browser/Docker qualification.

No terminal input/output is added to durable logs or audit. This avoids storing
secrets, but does not sanitize an operator-selected command's output, erase
network/client memory, or make a trusted program safe. Operator profiles must be
reviewed for bounded non-daemonizing behavior and permissible data access.

## Native activation (verified Linux process path)

Default is disabled. Explicit `--terminal-profiles=/private/terminal.json`
requires configured native management HTTPS. The input uses the established
owner-private regular-file reader (private directory and ancestry checks),
32 KiB maximum, exact version 1 fields, no null/duplicate/case aliases:

```json
{"version":1,"profiles":[{"name":"upper","executable":"/usr/bin/tr","args":["a-z","A-Z"],"directory":"/private/work"}],"limits":{"durationSeconds":20,"inputBytes":4096,"outputBytes":65536}}
```

This example is a harmless fixed transform, not a general-purpose shell. The
installed program must meet runtime immutable-owner/digest checks and the cwd
must be private to runtime. Explicit profile flags conflict with healthcheck,
identity lifecycle and offline inspection, even when empty. Operator changes
require restart; existing terminal records do not regain execution authority.

Evidence 37 was a setup failure because clone lacked ignored embedded assets,
not a behavioral RED. Evidence 38 identifies borrowed central built assets used
only for Go compilation, not a matching frontend qualification. Evidence 39 is
the actual absent-flag RED. Evidence 40 targeted joined race: runtime 1.300s,
core 5.575s, server 1.522s, CLI 1.269s. Evidence 41 native process race 2.714s:
real owner initialization on private disk → helper subprocess runs production
`run()` with TLS and profile flags → CA-verified formal login → stamped
approval/execute/receipt → ticket → WSS and real PTY uppercase → logout closes
transport. No insecure TLS skip or auth bypass was used. This is not a built
Docker image, browser renderer or non-Linux terminal qualification.

## Frontend integration contract (standalone component, root wiring pending)

`TerminalManagement.vue` accepts active/blocked/locale/theme/context/currentContext/recovery and
an injected TerminalTransport. The central API owner must implement only six
exact POST routes status/preview/execute/cancel/receipt/ticket, use the existing
origin-wide authentication transaction, revalidate captured session+owner at
actual dispatch (including after queued lock acquisition), send both stamps,
use bounded strict JSON parsing, and reject stale failures before changing auth.
Do not route terminal operations through an unstamped generic request.

App owns recovery across view remounts and authenticated re-entry. Retain the emitted non-executable full-array original evidence while unknown;
never retain the execution key or full executable review. Reconcile only the
fresh dedicated original receipt and settle exactly its pinned tuple. Empty
collections/null are not clearance authority; never retry execute or silently
drop unknown. Pass current four-theme
key so the renderer refreshes colors without clearing the live session. The
component remains mounted across normal navigation; inactive/blocked/authority
changes close its socket and clear output immediately. Only explicit new user
connection obtains a ticket; never reconnect automatically.

Official `@xterm/xterm` 6.0.0 MIT is pinned in package lock, fetched from npm's
official registry with lifecycle scripts disabled. Integrity is
`sha512-TQwDdQGtwwDt+2cgKDLn0IRaSxYu1tSUjgKarSDkUM0ZNiSRXFpjxEsvc/Zgc5kq5omJ+V0a8/kIM2WD3sMOYg==`.
No clipboard/window/link addons; OSC52 clipboard and OSC8 links explicitly
consumed, all library logging disabled. No transcript storage, HTML injection,
automatic link activation or clipboard copying. Scrollback zero, total incoming
8 MiB, frame4097, renderer queue64 KiB, outgoing buffered64 KiB. Closing erases
retained queued byte arrays and disposes renderer; physical memory erasure is
not claimed. No native-browser renderer/AX/IME/full-screen-application claim yet.

Evidence 50→51 repairs finite command status: final buffered output remains
advertised attachable until the single attachment or 30-second expiry, rather
than marking it prematurely closed (core race4.306s). Evidence53 frontend10/10
includes compiled Vue real setup/render with synthetic transport: draft review,
first-invalid focus, unknown execute→original receipt only, and late401 ignored
for a new session. Socket tests use injected transport/renderer, not a browser.
Evidence54 typecheck and55 lint pass. The full frontend run (56) was cancelled
on coordinator instruction (exit130), not a pass; the whole-site gate belongs
to the central integrator. Evidence62 final targeted12/12,63 typecheck,64 targeted
lint and65 targeted format pass. Existing global format gate found unchanged
`tests/fixtures/waf-wire.json`; no unrelated reformat was made. Evidence60 app
build passes but does not include this unconnected component. Evidence66 is the
separate actual component+xterm library build (20 modules,1.72s), not an App or
browser qualification. No API/App public-entry file was modified by this lane.

Final lane audit: full static audit67 completed with one pre-existing finding
in RcloneManagement.vue:805 (`form.textarea-resize-missing`), not modified here.
Official premium strict audit70 on an isolated copy of the changed terminal
sources plus unchanged project contracts found0 errors/0 warnings. This scoped
static result is not a clean whole-site audit or browser qualification. Shared
entry, schema31 State adoption and closed Job grammar remain central work; see
public-wire-contract.md and the actual HTTPS fixture rather than inferring a
continuous schema range. No unrestricted-shell/OS-sandbox/cross-platform claim.

Stable UI candidate: targeted terminal tests14/14 (including actual HTTPS DTO
fixture, unknown receipt binding, canceled-review focus and clearing renderer
queued bytes), type/lint/changed-file format pass; independent component+xterm
production bundle builds successfully. Final evidence76–81 repeats only these
lane-scoped checks. Late callbacks from a disposed renderer capture its original
connection, so they cannot send input into a replacement connection. No further
module expansion is included. Independent UI review and real central-browser
execution remain required, not waived by mounted synthetic tests.
