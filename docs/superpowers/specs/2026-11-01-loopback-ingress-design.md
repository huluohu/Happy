# Restricted loopback business ingress

## Intent and chosen approach

Make one explicitly published TCP/HTTP/WebSocket business endpoint usable from the Docker host while preserving the existing Happy typed approval and disjoint management policy. Existing direct multi-network mapping is not a positive feature. The parent authorizes independent design/test/implementation of this bounded gap; no additional design approval or real network permission is inferred.

A new core bypass mode would duplicate gateway policy and increase the authentication surface. Relaxing management-network listener/source reservations undermines the existing security contract. Choose an **optional operator-configured HAProxy TCP adapter**, using a fixed official maintained LTS image, before the already approved Happy business listener. It has no Happy state, management credential, control API, admin socket, certificate key or dynamic target. Mature-component integration is already the approved product architecture. This is an implementation choice, not an assertion that the user selected HAProxy.

## Topology and authority

Default Compose and existing management flags are unchanged. A separate profile, used only with the existing private-network example, adds an ingress-only bridge172.30.87.0/24 and an adapter. Adapter ingress172.30.87.2 receives only host127.0.0.1:<port> publication; source ACL permits the explicit bridge gateway172.30.87.1/32. Adapter has a second fixed address172.30.86.3 on a dedicated internal transport bridge and forwards only to Happy172.30.86.2:<same port>. Happy also retains its separate backend business bridge172.30.88.0/24. Adapter never joins the real-backend bridge; a matching adapter-side TCP probe must not complete a direct backend session in the qualified topology; this is not a general firewall claim for other backend routes. It never joins172.30.89.0/24 management. No public host bind, privileged, host networking, socket or daemon/firewall setting.

Happy business listener still starts **only after owner preview/approval** and admits adapter172.30.86.3/32; actual upstream target/CIDR/TLS remain approved by the existing typed gateway. Adapter startup is deployment configuration like a port mapping, not authority to create an application service or contact its real backend. Before approval/after cancel/disable, the fixed target is absent and no business request can succeed. It cannot route a requested CONNECT/absolute URL/Host/path to the management API. No PROXY protocol, XFF trust or automatic identity delegation. NAT/adapter addresses identify socket peers, not original users; all authorized local host processes share this route. No per-person authentication is claimed.

For HTTP, approve HTTPAuthority127.0.0.1:<port>; the same port is used at host/adapter/Happy to fit the existing strict authority rule. TCP passthrough changes no headers, so Happy retains Host/Origin/secret filtering. The profile port is explicit environment input, default18085; source/target networks are literal and fixed in the reviewed example. Operators must consistently revise all addresses if their network conflicts; validation must reject unreviewed widened mappings/configuration.

## Limits and behavior

Adapter is nonroot/read-only/cap-drop/no-new-privileges, no volumes with private data, bounded connections/memory/PIDs/queues/timeouts, retries0, no request logging. Only fixed immutable target; no credentials or TLS termination. Adapter cannot keep a stream authorized after Happy closes it; verify WS expiry and disable through the entire path. Restart restores only approved Happy state; old sessions and pending approvals remain invalid. Adapter restart grants no application authority. Health/config checking is not called a positive end-to-end check.

This initial adapter carries TCP, HTTP and WS; generic UDP publishing, public access, end-user auth, downstream HTTPS/WSS/ACME and native NAS remain pending final scope, not removed. Existing43High remain open. New adapter image needs its own provenance/license/version and separate OS-package scan or exact blocker; an OS scan does not cover custom-built C HAProxy binary CVEs.

## Acceptance

Actual host127 bytes before approval/cancel/expiry/stop/restart, unauthorized peer/Host/Origin/CONNECT/absolute-URL refusal, exact fixed target and no management API reachability, management-cookie/header filtering and Set-Cookie refusal, independent WS expiry vs administrative stop, restart pending approval invalidation, and owned resource cleanup. Retain all27 modules and other-platform CI. No old D-state peer/MySQL/Redis operation or OrbStack restart.

Design ruling: use a dedicated internal transport bridge rather than placing the adapter alongside real backends. This reduces a direct network bypass path while adding no gateway privilege or public listener. First prototype test had a Python http module/function naming error before business traffic; fixed, no product security behavior weakened.

NAT finding/ruling: actual default masquerading prototype allowed outsider TCP echo and management89/auth/mode read. Internal-only bridge publication does not work. The official per-network source masquerade=false option restored host positive and all observed rejections without global changes; enforce it in preflight, and repeat negatives after Happy/adapter restart. Do not infer general firewall isolation or multi-network-backend protection from TCP no-return-route behavior. Normal ingress traffic remains fixed-target and subject to Happy approval; backend authentication/firewall is independently owned.
