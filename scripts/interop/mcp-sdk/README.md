# Independent owned MCP Streamable HTTP witness

This isolated test provider uses the version-locked official MCP TypeScript SDK
(`@modelcontextprotocol/sdk` 1.25.1, protocol `2025-11-25`) for session
initialization, message processing and tool dispatch. The HTTPS wrapper only
binds the single fixture address, checks synthetic credentials, and counts
observations. It serves a static version string, not a machine operation.
Never deploy this provider to a LAN, the Internet, or a customer system.
This fixture is not an OAuth server and uses no account or production token.

1. Use two disposable Linux guests connected to each other only via one
   isolated link with no default route. Give client `192.168.54.1/30`
   and server `192.168.54.2/30`; do not use a host/LAN interface or
   a bridged public network. A loopback-only QEMU socket backend works.
2. Prepare an ephemeral owner test CA, a TLS leaf for SAN `mcp.sdk.test`,
   and put the peer provider files, its leaf/key and the dependency tree in
   the server guest's `/app`. Use only local TLS fixture material. Install
   dependencies from the included lockfile with `npm ci --ignore-scripts
   --no-audit --no-fund` before staging them offline. Execute
   `node /app/provider.mjs` in that guest. Do not stage the CA secret.
3. Build the Linux Happy binary and `go test -c ./cmd/happy` from one
   clean source revision. Stage them and the public CA in the client guest.
   Only inside this isolated guest create `/app/happy-owned-isolated-mcp`
   containing the exact single line `two-owned-guests-no-external-route`.
   Supply absolute paths in `HAPPY_EXTERNAL_MCP_WITNESS_BINARY` and
   `HAPPY_MCP_OWNED_PEER_CA`. Run
   `mcp-witness.test -test.run '^TestNativeMCPIndependentSDKProtectedReadAndRevoke$' -test.v`.
   Use a private temporary directory owned by the executing OS user.
4. Run `node verify-peer-observations.mjs peer.log client.log` on the
   guest serial streams. The client guest init should emit
   `MCP_CLIENT_APPROVAL_DISCONNECT_WITNESSED` after the test exits
   successfully, and `MCP_CLIENT_EXIT:0` on clean power-off.

Credential A is rejected at the resource after its first successful
approved call. Credential B remains valid at the provider while being
locally removed by Happy. The fixture compares their distinct outcomes
and records the exact protocol sequence, including absence of further
provider requests after local removal and process restart. It does not
qualify other protocols, site/browser combinations, commercial services
or OAuth consent.

## Optional real browser check

Stage signed system Chromium headless-shell, Python with websocket-client,
and NSS certutil in the client guest. Set
`HAPPY_MCP_OWNED_BROWSER_WITNESS=/app/browser.py` with this script in the
guest. The test supplies its short-lived public management CA and accepts
only the exact isolated HTTPS loopback origin. Chromium uses a new private
profile and verifies certificates. It explicitly approves the action that
the remote SDK refuses, checks the specific Chinese or English message,
and captures a screenshot in the private guest. No TLS check is bypassed.
The peer serial verifier expects the same exact number of RPCs either way.

## 浏览器 OAuth 与独立 SDK 二进制验证（独立回环进程）

The separate `provider-consent.mjs` fixture exposes an actual consent page
and an independent official SDK resource. Copy it into an isolated npm
working directory with this lockfile; install pinned dependencies there.
Run `run-consent.py` with the local Happy binary, that directory, Chromium
headless shell and NSS certutil. The runner creates private synthetic
identities and two trusted loopback HTTPS origins and never uses other hosts.
Provider consent and Happy tool approval are separate clicks. The witness
checks exact resource binding, explicit provider rejection, and local
disconnect across a real Happy restart. This synthetic provider must never
be deployed on a LAN or used with production accounts.
