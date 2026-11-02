# M04 controlled loopback STUN Binding

Baseline fbad8a2. Ongoing Happy development explicitly authorized without routine approval pauses. Tests ONLY owned synthetic peers/data on existing approved loopback/container flows. No router/NAT/UPnP/firewall/host network change, external STUN request, public traversal, credentials, upload/push/deployment or old-service action. Final module/platform scope remains intact.

## Real behavior and deliberate boundary

Use Go standard binary/net/netip/crc32 for a small audited UDP Binding subset, cross-checked against RFC8489 and independent published RFC5769 IPv4/IPv6 vectors. No new package dependency needed for this subset; full mature-client selection for authentication/transports/extensions remains open. Requests and actual replies use real wire protocol; fixtures are separate owned peers, not product success adapters. Only canonical127.0.0.1 or[::1] endpoints, port1024–65535 excluding management port. No hostnames/DNS/redirects. Fingerprint is framing CRC, NOT authentication. Server-reported mapping is an unauthenticated observation of one ephemeral local UDP socket, not public reachability/NAT type or actual forwarder-port evidence.

`STUNConfig = {server:string,timeoutMs:500..3000,attempts:1..3}`. ConfigSpec exactly `{kind:"stun",name,enabled,stun:config}`, no unrelated fields. New profile disabled. Enabling persists configuration only, no socket/probe/keepalive/startup network work. Scope remains existing service-name ACL via registered passive coreSpec. Ready runtime `stun_configured` means configured, not contacted/reachable.

User separately previews/approves ONE Binding transaction. Async running receipt persisted before dispatch; max4 global/1perprofile; fresh96bitcryptorandom transaction reused only for bounded retries at500ms then1000ms, overall deadline≤3s. New transaction needs a new single-use approval, different keys cannot reuse one. Connected loopback UDP source pinned to exact configured peer, before each Write current principal/scope/spec/enabled/cancel rechecked under gateway lock. Completion rechecks same authority/lease; stale results suppressed. Explicit cancel/disable/reconfigure/session revocation/gatewayclose prevent further sends; a packet already sent cannot be recalled. Close joins owned probes before releasing state lock. HTTP lost reply does not create automatic replay; original accepted job can be read/cancelled by scope. Running intents on restart become unknown, never send; no persistent probe grant/background task exists.

## Parsing policy

Max2048bytes/32attributes, exact20byteheader+multiple4declared length, top typebits/cookie/method/class/transaction, bounded TLV/padding. XOR-MAPPED length/family/port/IP strict, preserve arbitrary padding and ignore specified reserved address byte. Require exactly one XOR result on success; reject ambiguous duplicate key attrs, unknown comprehension-required attrs, invalid/trailing fingerprint and malformed error. Verify present FINGERPRINT last/CRC, optional absence explicitly reported. Codec can inspect presence of MI/SHA256 for RFCvectors; transport refuses authentication-dependent replies because no secrets/provider configured. Error3xx/ALTERNATE-SERVER never followed. Error text/SOFTWARE/USERNAME/NONCE/rawattrs discarded, only fixed failure codes exposed. Wrong transaction discarded with max16invalid packets/deadline; malformed matching response fails closed. IPv4/IPv6 wire decode covered, actual IPv6 loopback only where native kernel supports it. No ICE/TURN/fullRFC/realNAT qualification implied.

## Gateway and API

CoreSpec adds stun pointer, deep copies; existing generic `/api/preview`,`/api/execute`,`/api/cancel` configure passive profile and versioned history. No contact during config or probe preview. `stun.binding` operation separate typed executor; generic Execute rejects it to avoid treating a probe as configuration. Config/identity/session/version/expiry/ACL sealed in existingPlan; runtime observations do not consume config snapshots or increment config version. Async state uses existing typed job/audit/main volume and16KiBrecovery reserve (at most4 bounded results); uncertain persistence fences and cancels probes, never dispatches before intent durability. Result cannot authorize anything.

POST `/api/stun/probe-preview {name}` -> core.Plan Operationstun.binding.
POST `/api/stun/probe-execute {planId,key,confirm:true}` -> core.Job `running` (or prior result on exact idempotent replay), then bounded owned worker.
POST `/api/stun/probe-result {jobId}` -> scoped publicJob, no actor/key/raw packet.
POST `/api/stun/probe-cancel {jobId}` -> `{jobId,cancelRequested:true}`; poll to terminal, acknowledgement is not proof of undo.
Job adds optional `stun:{scope:"loopback-only",server,mapped,observedAt,elapsedMs,attempts,fingerprint:"valid"|"absent"}` only on succeeded; code enum on failure, no observations on unknown/stale/cancelled. Standard running/succeeded/failed/unknown statuses. No automatic retry of unknown job; new explicitly approved observation remains distinct.

## UI and full-scope tracking

StunView existing navigation + same canonical native fields/ApprovalReview/focus/loading/error/keyboard/unknown receipt ownership, four theme tokens/sixlocale messages. Config list/edit/copy/new disabled default; actual one-shot review/execute/status/cancel/history, management/foreign/public endpoints refuse. Public observation label never says authenticated or NAT traversal succeeded. Scope filters profiles/results; unimplemented keepalive/mapping-change/STUNexternal/fulltransports/auth/NAT/publicqualification remain visible in27module ledger. No new user material delivery.

Primary references: https://www.rfc-editor.org/rfc/rfc8489.html (wire/transactions/binding/retries/XOR/FINGERPRINT); https://www.rfc-editor.org/rfc/rfc5769.html (independent testvectors); IETF Trust legal provisions for extracted vector/license notice. Protocol facts do not imply production trust or traversal.
