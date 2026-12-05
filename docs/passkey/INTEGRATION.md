# M17 core/HTTP integration checkpoint, not complete Passkey

Chain starts at2401513 (design),096a186 (official real-library ceremony),60c46b3
(core WIP),591ad41 (strict schema27); later final core/HTTP safety commit is
required. Do not integrate the WIP alone.

Native API: `ConfigurePasskeys(passkey.Config{Origin,RPID})`, all-empty disabled.
The isolated native main now wires two explicit flags `-passkey-origin` and
`-passkey-rp-id` after Open and the original deferred Gateway.Close. No install or
secret in arguments. It never guesses origin from request, Forwarded/X-Forwarded,
environment hostname, wildcard or public suffix. Recovery-inspection and
identity-action reject either flag when explicitly supplied, even empty.

Native production HTTPS is NOT supplied: any HTTPS startup config returns
`passkey_https_listener_unavailable`, without insecure fallback. The ONLY native
exception is explicit `http://localhost:<port>` + RP `localhost`, same port as
literal `127.0.0.1:<port>` bind, with no container/private-network mode. Socket bind
remains literal loopback; Server has ONE exact fixed localhost Host and Origin
for both existing management and Passkey routes. There is no IP or health Host
alias. Default native/Docker behavior is unchanged when Passkey flags are absent.

For an already formally enrolled owned private store, development startup:

```
happy --listen=127.0.0.1:16666 --data=PRIVATE_EXISTING_STORE --passkey-origin=http://localhost:16666 --passkey-rp-id=localhost
```

The matching explicit read-only probe connects to the literal socket but sends
the SAME fixed localhost Host. It does not open data, read credentials, follow
redirects, use a proxy or create authentication authority:

```
happy --healthcheck --listen=127.0.0.1:16666 --passkey-origin=http://localhost:16666 --passkey-rp-id=localhost
```

An explicit incomplete/empty Passkey probe config is rejected; healthcheck still
rejects data/credential/component installation flags. The original unconfigured
Docker probe command stays unchanged. Actual native child-process acceptance now
covers local custody enrollment, these startup flags/probe, password login,
recent-password WebAuthn enrollment/confirm/receipt, logout, fresh signed Passkey
login and original formal account session. IP-Host requests to API AND readiness
are denied. This is LOCALHOST DEVELOPMENT, not HTTPS production or browser
qualification. No main request can enable arbitrary RP config at runtime.

Dedicated typed paths: GET /api/passkey/mode and /devices; POST /login-begin,
/login-finish,/login-cancel,/enroll-begin,/enroll-preview,/enroll-cancel,
/delete-preview,/execute,/cancel,/receipt. All belong under /api/passkey.
The early dispatch preserves base security headers and exact Host, direct TLS,
Origin, Sec-Fetch-Site, method, strict JSON/body/deadline/budget gates. No RP,
origin, accountID or key material is accepted as trusted configuration. Core
still owns formal authority, recent password proof and durable mutation.

Registration/deletion private routes require original session cookie + exact
X-Happy-Session stamp, duplicate cookies rejected. Login uses the original
server-owned HttpOnly login-intent lease, rate budget and original issueSession;
a newer password/OIDC/passkey attempt or logout invalidates an older attempt.
Actual TLS responses set Secure on original issued/intent cookies. No raw cookie,
password, attestation or signature enters logs. Credential metadata is private
but is not an encrypted vault; host-admin tampering/rollback is out of scope.

Enrollment response is only a bound plan. Execute requires confirm:true and an
idempotency key; uncertain write remains unknown/fenced and never auto-replayed.
Receipt is a fresh current-self read. Private native grant source remains tracked
before transport issuance, so concurrent Begin cannot erase deletion revocation.
Public registration metadata does not occupy the 2KiB secret store: the original
sealed intent contains a fixed64-byte exact key-digest marker and immutable
private candidate stays separately owned. Original limits are not increased.

Verification artifacts live in adjacent passkey-evidence. Actual ES256+CBOR
software-authenticator fixtures and actual owned HTTP/TLS requests are real
crypto/transport evidence, NOT browser, hardware, biometric or production account
qualification. Only existing synthetic formal accounts were used. No UI/App integration, real personal account enrollment, native HTTPS deployment, actual
browser authenticator ceremony, broad platform qualification or complete M17
claim is made. Recovery test uses the controlled RecoverOwner reducer to rotate
epoch, not a claimed full corrupted-backup restore qualification.
