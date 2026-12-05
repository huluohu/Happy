# Passive forwarding diagnostics v1 (implementation contract)

Baseline a167f02. Add optional `State.forwardingDiagnostics: Record<serviceName, ForwardingDiagnostic>` through existing Snapshot/PublicState and authorization scope. Current server always emits an allocated map (including `{}` when there are no entries); only older servers omit the field. Entries exist only for current TCP/UDP forward owners (including current failed owner if retained); no entry for stopped/no instantiated forward, HTTP, or unauthorized services. Reads never probe, mutate config/version, append jobs/logs, or persist counters. Old server missing field is not evidence of zero traffic.

Each entry:
```
{
 version: 1,
 protocol: 'tcp' | 'udp',
 instance: string, // 48 lowercase hex chars from existing core.NewID; no identity/endpoint
 startedAt: string, // RFC3339Nano UTC
 sampledAt: string,
 code: string, // last non-neutral observation, initially 'no_traffic'
 at?: string, // observation timestamp; absent before traffic
 tcp?: {
  accepted, connected, active, bytesToTarget, bytesToClient,
  dialFailures, transferFailures, sourceRejected, localRejected, globalRejected
 },
 udp?: {
  received, forwarded, replied, active, bytesToTarget, bytesToClient,
  sourceRejected, oversized, sessionRejected, globalRejected,
  dialFailures, writeFailures, readFailures, replyFailures, replyOversized
 }
}
```
All counters are nonnegative JSON safe integers saturating at 9007199254740991; active is exact bounded current accepted TCP worker sessions or UDP association sockets, not TCP socket count. TCP accepted counts admitted workers; connected is actual successful target dial. TCP bytes count each positive underlying local socket Write result immediately, including a partial result returned with an error. Active connections can therefore show bytes before EOF when an authorized reader refreshes the snapshot. Reads do not count; deadline retry suffixes count only newly accepted bytes, and copy completion does not add the total again. This is not proof of application delivery or a live-throughput measurement. UDP received counts listener datagrams (including later rejected/oversize), forwarded/replied count successful full local socket writes; neither proves remote delivery. `readFailures` counts unexpected association read failures, not a dropped-datagram count; natural idle and management close are neutral. No per-client list or raw error/address/payload is stored.

Fixed code enum (unknown future code should render generic unknown, not raw reason):
`no_traffic`, `traffic_observed`, `source_rejected`, `local_budget_rejected`, `global_budget_rejected`, `dial_failed`, `transfer_failed`, `datagram_oversized`, `session_budget_rejected`, `upstream_write_failed`, `upstream_read_failed`, `client_write_failed`, `reply_oversized`, `listener_failed`.

Code is latest observed event: TCP admission/dial/positive local writes or UDP received/accepted write may replace older failure code; cumulative failure counters remain. Administrative close, normal TCP EOF/half-close and UDP idle expiry do not generate errors. Listener unexpected failure has bounded code only. All timestamps are server observations, not client clock.

Per-running-forward memory holds its own independent observer. TCP hot target/spec change creates a new observation generation for future admissions; existing admitted workers retain their old observer and cannot contribute to new-generation counts. Active therefore describes only sessions admitted under this observation generation. UDP policies/target require existing stop/recreate flow. Disable/recreate/restart resets counters and opaque instance. No new goroutine/timer/queue/probe, no persistent schema bump.

UI: distinguish no entry/runtime absent vs unavailable old/malformed data vs initial no_traffic; explicitly label active observation generation and meanings above. Existing config/runtime/job receipt remain separate. Manual state refresh uses existing session gate and must not change draft or submit plans.
