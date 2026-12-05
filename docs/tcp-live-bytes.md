# TCP active-connection byte observations

The existing `bytesToTarget` and `bytesToClient` fields now accumulate each positive underlying local socket `Write` return while a TCP connection is still active. A reader can see this progress on an authorized snapshot refresh; the runtime adds no polling, probing, rate calculation or timer. Positive partial writes count even if accompanied by an error or followed by a failed shared-idle deadline renewal. Reads never count and completing `io.Copy` never adds bytes again. Counts mean local write acceptance, not delivery to the remote application.

## Implementation boundary

A small `tcpObservedConn` write decorator sits **inside** the existing `tcpIdleIO` wrapper. Every underlying write passes through it before idle renewal or suffix retry handling. Each retry accounts only its newly accepted suffix; a zero-byte write changes no byte total. The outer wrapper continues to expose only Reader/Writer to `io.Copy`, so optional copy fast paths cannot bypass observation or idle renewal. The shared 60-second idle behavior and original sockets' half-close operations are unchanged. Copy completion separately retains the existing transfer-error classification.

Each direction captures the original forwarding observation. A hot target change creates a new observation for new connections without reattributing old active traffic. Stop filtering, exact active-session release, service-scope visibility, safe-integer saturation at 9,007,199,254,740,991, runtime-only storage and snapshot copies remain unchanged. No API, schema, permission or persistent fields were added.

## Verification scope

Real cross-family TCP connections exchange two successive chunks and expose exactly 16 then 33 bytes in both directions while active and before EOF. Half-close and completion retain 33 rather than doubling the count. The corresponding pre-change test failed with active=1 and both byte counters at zero after the first real 16-byte echo.

Additional real-socket tests cover hot-target old/new generation separation, stop/budget release and a successful six-byte write whose subsequent shared-deadline renewal fails. Separate scripted syscall-result tests cover positive partial deadline/error results, suffix retries, permanent/network timeout errors, EOF, short/zero writes, read exclusion, stopped observations and saturation. Scripted tests do not substitute for actual network tests. A real server Handler test checks active seven-byte JSON observations, passive repeated reads, unchanged configuration/version/job state, viewer/service scopes and no completion duplication.

The unchanged default-idle integration tests were re-run under race: an actually idle connection closed and released its reservation after 60.01 seconds, and one-way active traffic continued for 63.28 seconds before half-close and reply. The targeted core race suite passed 28 root tests and the Handler suite passed 3 roots. The separate full `go test -race ./...` gate is recorded independently; targeted passes are not a full-repository pass.

An observation mutex update per positive underlying write introduces overhead that has not been throughput-benchmarked. This change is cumulative byte visibility, not a complete traffic-statistics system. Qualification is limited to synthetic cloud Linux loopback and the recorded tests; no deployment or physical/private/public-network verification is claimed. Historical verification documents retain their original completion-only semantics.
