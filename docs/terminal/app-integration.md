# Fixed-profile terminal: public App integration

This integration installs only schema **31**, in addition to already installed
schemas. Schemas 13–15 and 28–30, and unknown 32+, remain closed. It does not
publish private `State.terminal` or install FRP, SMB or cloudflared readers.

## Authority and transport

The terminal page requires a formally enrolled, unrestricted account owner
(`canManageAccounts` and `canWrite`), not the self-service Passkey capability.
Every one of the six management controls is a separate shared authentication
transaction. The raw adapter accepts only exact POST paths, pins the original
session and owner headers and serialized payload before the dispatch hook, and
rechecks the current root scope at dispatch. It bounds request/response/error
sizes, UTF-8 and duplicate-safe JSON parsing, and the complete eight-second
headers/body wait. It does not introduce a second session store or transport
queue.

Preview, execute, ticket and initial socket establishment need a fresh current
read. An **already established** socket alone may retain its original session,
owner, identity/config versions and unrestricted authority during pure state
reading. Failed reads, authority/version changes, leaving the page, logout or a
conflicting mutation revoke it. No new ticket or reconnect is allowed during
reading. The single-use ticket is consumed only as the socket's first binary
frame, never a URL or log field. The runtime does not reconnect automatically.

Private status, selection, review and runtime are independently invalidated on
base-authority changes even when freshness and runtime keys are already empty.
A same-authority refresh does not unnecessarily close an established stream.

## Detached recovery

The root retains at most the component's bounded collection of safe receipt
metadata, without idempotency keys, executable review, command, dimensions,
output or ticket. Empty/missing collections are not deletion instructions.
Only the dedicated fresh original receipt, validated against the complete
immutable tuple and any pinned Job fields, removes that exact record. Generic
state Jobs, error strings and receipt 404 cannot settle it. Same-owner historical
identity versions can be read without rebasing. A changed owner stamp cannot
adopt a historical capsule by account-name guessing.

**Known usability gap:** an execute which actually dispatched but received a
strict pre-commit 409, followed by receipt 404, remains unknown. No branded
not-accepted proof is implemented for terminal controls in this batch. This is
fail-closed, not a claim of complete transparent recovery.

## Verification qualification

The committed `terminal-native-cli-https-wire.json` comes from unmodified native
main at d1ff615, a synthetic owner enrolled through the original CLI's real
controlling-TTY approval, owned CA-verified HTTPS, and actual login cookie plus
session/owner headers. It covers fixed `upper` `/usr/bin/tr a-z A-Z` profile
start, fresh original receipt, approved stop and fresh stop receipt. It contains
no password, cookie, private key or ticket. It is distinct from the earlier
seeded synthetic-identity server fixture.

Actual compiled App tests pass those native DTO semantics through the canonical
raw adapter and use the actual socket class with synthetic WebSocket/xterm
boundaries. They cover dispatch/receipt, queue cancellation, historical
read-only recovery, schema closure, pure reading, first-frame freshness,
authority revocation and private inventory invalidation. This is not an actual
browser, production certificate, browser WebSocket or cross-platform terminal
qualification. A fixed executable profile is not an OS sandbox or arbitrary
shell service. Full-site tests are deferred to the later multi-module integration
run; this batch uses focused tests plus type/lint/format/build gates.
