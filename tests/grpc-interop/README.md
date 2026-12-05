# Real gRPC interoperability acceptance

This is a separate **test-only** Go module. It does not add grpc-go or protobuf
runtime dependencies to Happy's product module. The relative replacement imports
the current checkout, not a stale installed binary.

It uses the official grpc-go v1.85.0 generated
`interop/grpc_testing.TestService` client and server stubs, and protobuf v1.36.12.
Both peers use the actual grpc-go transport and protobuf codecs. No hand-written
HTTP/2 framing is counted as generated-client interoperability.

## Run

From this directory with Go 1.27.4 and the required module cache populated:

```sh
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off GOENV=off \
  go test -race -v -count=1 -timeout=90s ./...
```

For initial dependency retrieval use the official Go proxy and checksum service:
`GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org go mod download`.
Use a writable `GOPATH` and `GOMODCACHE`; do not disable module verification to
work around a permissions error. The product's existing Go dependencies are
selected by normal minimal-version selection, as recorded in this module's
`go.mod` and `go.sum`.

## What it verifies

All listeners are owned, ephemeral IPv4 loopback sockets. All accounts, passwords,
metadata and certificates are synthetic and test-only.

- Product HTTP login issues a real management session, followed by original
  Preview/Execute disabled-create and enable. Neither may connect upstream.
- Generated unary, client-streaming, server-streaming and simultaneously
  progressing bidi calls, with real protobuf serialization/deserialization.
- Repeated and binary business metadata, business Authorization, filtering of
  management Cookie / X-Happy-Session / Forwarded, and response identity fields.
- Verified upstream TLS 1.2+ / h2 / SNI, and TLS-name failure producing
  UNAVAILABLE without an application RPC.
- Nonzero status and Unicode/percent-containing error-message round trip;
  unimplemented method routing; early error before request half-close.
- Client deadline propagated to the upstream gRPC context; cancellation and a
  subsequent sibling call reuse the same original frontend physical connection.
- Active exact stop, persisted stopped reopen, re-enable without upstream probe,
  and Gateway.Close interrupt active bidi calls and release the upstream handler.
- Exact 14 upstream RPC dispatches and 14 successful TLS connections: 13
  implemented method calls plus one UNIMPLEMENTED method. Successful
  retries/replays cannot silently inflate these counts.

## Approved frontend TLS lifecycle

`TestOfficialGeneratedClientDualTLSCertificateLifecycle` also uses the original
HTTP public-certificate inventory, protected short-term material staging and typed
frontend TLS Preview/Execute APIs. A real generated client verifies the frontend
certificate and exact configured authority/SNI while Happy independently verifies
the upstream certificate/name/h2. All four stream modes, deadline/cancellation,
active certificate replacement, approved lock/restaging, certificate-inventory
disable and restart-locked recovery
are exercised. Old trust roots reject the independently generated replacement.
No test certificate or private-key path is accepted outside the existing custody
and approval workflow.

The gRPC configuration uses the already existing `frontendProtocol: "https"` and
`httpHost: "front.fixture:listenPort"` fields. The host is lowercase canonical DNS
and the port is the exact loopback listener port. A client should target that
approved authority and use ordinary TLS credentials; the fixture's custom dialer
only maps that hostname to its owned loopback socket. It does not skip TLS
verification. Plaintext fallback, HTTP/1 ALPN, missing SNI, and automatic downgrade
are not supported.

## Qualification limits

The temporary state starts from an explicitly seeded **synthetic initialized
identity image**. It does not prove first-time enrollment, a real user's account,
platform credential custody, or filesystem ACL behavior. The HTTP service and
Gateway are real in-process product code; this is not an original CLI process or
browser-JavaScript test. Existing original-process evidence remains separate.

The certificate is a temporary test CA, not a production certificate. This is one
Go generated client/server implementation, not Java/Python/all-language coverage,
the official full interoperability suite, or production deployment qualification.
The fixed target does not become arbitrary route matching, external network
access, gzip, reflection, gRPC-Web or unlimited streams. Frontend
TLS is now supported only through the existing approved certificate lifecycle;
client-certificate authentication is not added. Existing focused
product tests provide the separate quotas, raw wire adversarial, no-replay,
permission and sibling blocked-write coverage. None of those boundaries is waived
by this test passing. M20 must not be marked fully complete from this module alone.
