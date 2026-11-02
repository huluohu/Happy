# M02 explicit HTTP→HTTPS and route plaintext policy

Baseline16461be, only M02 active. M04 stash/backup and old services remain untouched. User selected continuous inline serial implementation; this design records developer choices, not permission for real credentials/security/deployment.

## Scope and choice

Close explicit same-port HTTPS upgrade with exact-domain defaults and longest-prefix route restrictions, complete GUI/approval/failure/stop/restart. Other M02 wildcard/IDNA/multi-target/auth/static/protocol/platform fields remain in the full ledger, not silently removed or included in this task.

Considered relaxing fixed-target redirects (rejected: same-port loops and arbitrary URL semantics), automatically redirecting every TLS listener (rejected: weakens implicit plaintext policy), and explicit domain defaults plus typed per-route restrictions (chosen). Keep the existing fixed-target redirect machinery/loop restrictions unchanged. A protocol upgrade is not a proxy target, and never derives authority from a request/forwarded header.

## Domain and route contract

Add RedirectHosts []string to the TLS-group draft/policy/public view/review, plus PreviousRedirectHosts and a bounded Routes public review list (service,host,prefix,enabled,plaintext,query). HTTPHosts permits normal plaintext business; RedirectHosts receives plaintext only for HTTPS upgrade. Both are disjoint canonical unique exact subsets of current SNI hosts (128 combined). Neither list means plaintext denied. Every enabled GUI proposal supplies both lists explicitly; legacy omission cannot silently replace an existing redirect permission. Domain policy affects all matching routes and is approved as a complete group.

Add optional Spec.HTTPPlaintext *HTTPPlaintextPolicy {Mode,Query}. Modes inherit/deny/redirect; Query preserve/drop when inherit or redirect, empty for deny. Nil retains legacy domain inheritance, but an existing nonnil route policy cannot be replaced by an omitted object: explicit inherit is required. Only HTTP rules with enrolled protected frontend intent may use it, including stopped drafts. Deep copy at every Spec/payload/approval boundary. Domain deny cannot be overridden by a path; domain redirect cannot be weakened to plaintext proxy by a path. Inherit follows domain default; deny refuses even when the domain permits HTTP; redirect upgrades only that route. Longest segment prefix, source authorization, stopped-route503 reservation and no-fallback still apply. Route policy changes retain existing stop-before-active-edit and object approval/version/unknown semantics.

Schema7 is required for RedirectHosts or nonnil route policy; old4/5/6 load unchanged; no lower-schema downgrade in generic/account/recovery/TLS writes. The whole group has identical redirect list, immutable runtime and complete digest/review. Unknown writes affecting current/previous/new allow or redirect reception close both protocols; conservative sibling reconnect behavior remains. Key/source expiry and restart still lock the entire listener, never serving a redirect without valid configured TLS destination.

## Request behavior

Choose a route with current exact Host/port, longest canonical prefix, source ACL and enabled reservation before any upgrade. Validate existing proxy request shape and canonical decoded/escaped path before responding; no absolute URI, CONNECT, opaque URL, malformed/encoded separators/double decoding, dot traversal, control characters or oversized input. Redirect target is assembled structurally as https:// + approved Spec.HTTPHost + original canonical path, with original explicit port; never Host/X-Forwarded-Host/Proto/Forwarded from the request. Preserve valid raw query bytes by default or explicitly drop them; query validation4096 and final Location8192 bounds. No credential, body or secret reflects into Location, logs or receipts.

Use308/no-store/no-referrer/zero body for bodyless GET/HEAD only; deny non-GET/HEAD405, credential-bearing Cookie/Authorization/Proxy-Authorization/X-Happy-Session403 and body/transfer-encoding400. WebSocket upgrades on a redirect-only plaintext route receive426 wss_required (no implicit reconnect or insecure upstream handshake); approved allow routes keep WS, TLS routes keep WSS. Actual TLS requests never execute protocol-upgrade logic, preventing same-port upgrade loops. Normal configured fixed redirects continue their own explicit policy; reject incompatible route-redirect + fixed-redirect configuration instead of ambiguous precedence. Existing fixed redirect loop graph remains unchanged; no broad relaxation for HTTP→HTTPS.

Existing open plaintext connections close conservatively when domain permissions change from allow to redirect/deny or redirect to another mode, including WS; TLS/WSS stay intact. Route edits require stopping that rule first and retain existing cancellation/tunnel cleanup. In-flight accepted requests cannot be undone. No new timers/admission limits or TLS-error fallback.

## GUI and failed draft

Reuse FrontendTLSView/ApprovalReview/native fields and App's existing HTTP editor. Separate current configured transport from the pending draft. Domain allow and redirect controls are explicit/disjoint and show all effective path rules in complete before/after review. Per-route native selector follows exact current prefix and shows inherited-domain limitation/query behavior. Four themes/six keyed languages, keyboard/validation focus/narrow/error/empty/busy/unknown, data-orb-avoid risk text remain canonical.

Close the known failed-receipt Minor: do not install a rejected candidate as if confirmed. After known failure clear attempted staged material and require a version-matching authoritative read before another TLS preview; populate the editable draft from that current binding. If that read fails/stales, keep a clear reload-needed state with an available read button, no write or replay. Same-owner unknown receipt stays check-only; another listener/session is never populated by late results. Initial failed TLS conversion may persist a stopped protected intent, so previous review alone is not treated as actual state.

## Closure and restrictions

Native tests and actual browser/owned ARM64 Docker: exact-domain default redirect plus allow/deny paths, unchanged longest-prefix/source/stopped rule, preserved Unicode/escaped path/raw query/explicit port/drop behavior, malicious Host/forwarded/open-redirect/loop/method/body/credentials/WS rejection with measured zero upstream contact, real following HTTPS and WSS, approval cancel/expiry/duplicate/unknown/failure, held WS closure, stop/expiry/restart/fresh import and failed-draft authoritative refresh. Full final check.sh, compile matrix/scans/design audit, one sequential read-only review and exact clean-source build/lifecycle/owned cleanup.

Only synthetic short-term keys/test identities/owned loopback or existing internal disposable networks. No real private key/factor/ACME/trust/public listening/OS or device setting, old peer/MySQL/Redis/engine change, upload/package/push/release. Native NAS/router install/service/upgrade/uninstall/data/CPU/OS/libc/resource qualifications remain required; no Docker-specific core path/network/permission assumptions. OS43High/required-module advisory/manual/remoteCI/platform limits retained; M02/M05 still partial after this closure.
