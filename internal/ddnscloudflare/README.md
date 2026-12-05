# Fixed-origin Cloudflare protocol adapter (not integrated)

This internal package is a **protocol component only**. No main/core/Spec/HTTP/UI calls it. It is not an end-to-end DDNS feature, authorization system, credential vault, scheduler or persistent receipt store.

## Official contract inspected

- GET https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/get/
- PATCH https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/edit/
- Zone-scoped API token: https://developers.cloudflare.com/fundamentals/api/get-started/create-token/

The transport fixes `https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{record_id}` and sends Bearer authentication. Public construction accepts only a token, not origin/TLS/proxy overrides. Tokens must be nonempty printable ASCII without spaces and at most 4096 bytes; this is header safety, not proof of Cloudflare account validity. The caller must supply correctly scoped custody and authority separately. No API-key compatibility or token discovery.

IDs are 32 lowercase hex. Names must already be canonical lowercase ASCII DNS/IDNA; raw Unicode, trailing dot and normalized alternatives are rejected rather than silently targeting a different record. A/AAAA addresses must be canonical, family-correct, without IPv6 zones or IPv4 mapping. Returned projection checks exact record ID/name/type, DNS-only `proxied=false`, valid content, true success and empty errors. Unknown bounded vendor fields are accepted but not exposed; duplicate keys/null critical fields/oversized or malformed envelopes fail closed.

## Results and limits

- `Read` is an explicit GET and never mutates. A matching current value is only current-state evidence, not an execution receipt or unique-history proof.
- `Update` sends one PATCH with **only content**. It does not list/create/delete, change TTL/proxied/name/type/metadata, or perform an implicit GET. Callers must validate/read the target and obtain explicit consent beforehand.
- All PATCH network-attempt failures, including TLS failure, cancellation, redirect, 4xx/429/5xx, truncated response, failed content match, are `cloudflare_outcome_unknown`. This intentionally over-approximates possible side effects. Invalid input or a context already cancelled before admission returns `cloudflare_invalid` without beginning a request. A cancellation race after that local check is unknown, not proof of zero effect.
- Complete matching HTTP 200 envelope is provider response evidence only. It is not durable Happy ACK, public DNS propagation, or proof of unique application. No automatic retry; no Idempotency-Key; no readback promotes previous unknown to success.
- This API has no documented Happy-style receipt/CAS contract. Concurrent external edits between preview/GET/PATCH can race; exact response checking does not make the unconditional PATCH atomic or undo an update if another actor renamed/retyped the record. Caller integration must disclose that risk.
- Two-second whole HTTP request, 8 KiB response headers, 64 KiB decoded JSON, nesting 32, verified TLS >=1.2; environment proxy and redirects disabled, compressed responses refused. The deadline is not a promise to revoke bytes already accepted remotely.
- No logging or persistence. Errors are fixed codes, formats redact the client, JSON excludes private members. Tokens remain Go strings in memory: **no physical erasure promise**. `CloseIdleConnections` only closes idle sockets, not in-flight authority; caller owns contexts and lifetime.

## Qualification

Owned TLS fixture tests use a private test-only dial route, trusted synthetic CA/SAN and synthetic token; the logical production host/SNI/path remain fixed. No `InsecureSkipVerify`, real DNS-account call, user token or public DNS mutation. Existing x/net/idna dependency is reused at the repository's unchanged locked version. Package tests are not core approvals/durable unknown/restart/secret-custody or real-provider interoperability acceptance.
