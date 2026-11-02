# Verified upstream HTTPS and bounded WebSocket continuation

Goal: extend the real proxy without adding user credentials, changing system trust/network, or removing final scope. Existing private-key/listener certificate provisioning is not yet available; deliver verified HTTPS upstreams first and keep frontend HTTPS explicit as pending.

1. Tests first for fixed HTTPS upstream with per-service approved public trust roots, hostname verification, untrusted/expired/wrong-name failure and restart. Add scalar public TLS policy fields to typed Spec; no private key or credential field. Defaults remain HTTP. Never use InsecureSkipVerify or environment proxies. TLS policy changes on an active same-address listener require an approved disable or new port, avoiding mutable transports.
2. Tests first for explicit WebSocket opt-in, valid version/key/Accept/origin, bidirectional traffic, global cap release, disable/target change, handshake-close races and bounded lifetime. Track both hijacked downstream and upstream before exposing101; close both on stop, policy change or deadline. Unsupported upgrades stay rejected; no unbounded arbitrary tunnel.
3. Add the existing shared GUI controls and six keyed messages for upstream scheme/public CA/server name and WebSocket lifetime. Full approvals and persistence remain unchanged; preserve inputs, expose clear capability limits. Never send/store private credentials through these fields.
4. Independent review of TLS trust and tunnel lifecycle, regression fix pass, complete format/lint/typecheck/build/race/scans/compile/workflow checks, actual loopback TLS and WebSocket browser/CLI fixture evidence. Test CAs remain in memory or /tmp; never install them into OS/browser trust. Extend weekly regressions and evidence.

Frontend HTTPS, managed certificate import/vault/ACME, public domains and credentials remain separate tracked work, not silently claimed complete by encrypted upstream support. No new external credentials or deployment is authorized.

Execution result: all four steps delivered for the stated upstream-only scope. Evidence and independent-review limits are recorded in docs/evidence/tls-websocket.md. Frontend TLS/ACME remains pending.
