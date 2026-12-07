# Explicit native management HTTPS

Default remains `http://127.0.0.1:16666`; the existing Docker HTTP healthcheck is unchanged. HTTPS is opt-in. This feature does not open a public listener, change CIDR policy, trust a reverse proxy, issue certificates or provision DNS.

Prepare an owner-private directory (0700) and owner-private regular JSON file (0600), following the same native ACL/ancestry custody rules as local identity input. Symlinks and nonprivate input are refused. The file has exactly two string fields: `certificatePEM` (leaf first, optional ordered issuer chain) and `privateKeyPEM` (one matching supported key). Do not put PEM/passwords in command arguments or environment variables. The chosen host must be an exact certificate DNS/IP SAN, not merely a wildcard match. Current origin syntax requires lowercase ASCII DNS or canonical IPv4 plus an explicit port equal to `--listen`; IPv6/IDNA inputs are not enabled by this change. The existing native socket bind remains literal IPv4 loopback unless the separate explicit container bind policy is selected.

Example, after provisioning the private input:

```sh
happy --data /private/happy --listen 127.0.0.1:16666 \
  --management-origin https://happy.example.test:16666 \
  --management-tls-input /private/input/management-tls.json \
  --passkey-origin https://happy.example.test:16666 \
  --passkey-rp-id happy.example.test
```

Passkey flags remain optional. If set with HTTPS, Passkey origin must equal the management origin exactly and RP validation must pass. The legacy explicit localhost HTTP development flags retain their old restrictions. Identity initialization and offline recovery inspection cannot be combined with management TLS flags; initialize first using the existing controlling-terminal ceremony. TLS input is not a replacement for account initialization or password policy.

The TLS listener wraps only the already-approved socket. Minimum TLS1.2, exact DNS SNI (IP clients may omit SNI), normal client certificate verification, no plaintext fallback, and actual TLS enforcement before all management route dispatch are required. Host/Origin are the configured authority; Forwarded headers are not trusted. The files/icons handlers and OIDC callback URL use the same configured origin. Session/login-intent cookies on actual HTTPS are Secure. Existing authenticated clients must still send the normal session stamp and pass the original account authorization checks.

The key uses the existing in-process sealed TLS provider and opaque signing references, not a new persistent secret store. Close locks signing and waits for active signer use through the provider lock. This is not guaranteed OS-memory erasure. The default reads the input at startup. Native HTTPS can opt in to [reloading locally installed renewals](management-tls-reload.md) without restarting. This does not perform automatic CA renewal, add HSM support or qualify other platforms.

## Credential-free HTTPS readiness

```sh
happy --healthcheck --listen 127.0.0.1:16666 \
  --management-origin https://happy.example.test:16666 \
  --management-ca /public/happy-ca.pem
```

Omit `--management-ca` to use system roots. The probe reads only the explicitly supplied public certificate bundle, not the server TLS JSON, state or custody. It dials the approved literal socket while verifying the selected DNS identity and sends a single matching Host/SNI. It does not use environment proxies, follow redirects, skip verification or add server Host aliases. Passkey flags and server TLS input are not accepted in this HTTPS probe mode.

## Evidence boundaries

Owned loopback tests include real TLS, actual software-authenticator ECDSA registration/login, real account persistence and Secure cookies. A compiled-main smoke also used the real controlling TTY initialization ceremony, verified TLS password login and credential-free probe. These are not browser/WebAuthn hardware attestation, external IdP, public LAN deployment, Docker-image, Windows or macOS qualifications. See the handoff report for exact tested revision/logs and remaining independent review.

Management HTTPS requires an explicit non-privileged port (1024–65535), matching the native listener policy. Port443 is deliberately rejected, including by the server constructor: browsers omit the default HTTPS port from Origin, so accepting an explicit :443 authority would break exact-origin validation. No implicit canonicalization or expanded bind authority is provided.

For one automatic renewal against an operator-owned test CA and local authoritative DNS,
see [DNS-01 issuance and scheduled renewal](acme/dns-alias-check.md#给原生管理端安排一次到期续签).
The DNS-01 option is separate from the existing HTTP-01 and manual rotation modes.
