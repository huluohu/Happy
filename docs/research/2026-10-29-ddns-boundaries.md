# DDNS protocol and authorization boundaries

Status: research started only. No DDNS product implementation or provider compatibility is claimed. Worktree Happy-ddns/feat/ddns-foundation starts at verified stabledd6f8d0; the visual/navigation pilot is separate.

## Primary references checked

- [Lucky public DDNS module](https://lucky666.cn/docs/modules/ddns/), checked2026-10-29: the reference covers multiple providers/record types, provider-dependent TTL, callbacks and dual A/AAAA rules. Keep the entire provider/type matrix in the final parity ledger; the first A/AAAA slice must not silently remove later types or custom callback/header/auth/status semantics.
- [Cloudflare official update record API](https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/edit/), checked2026-10-29: PATCH on zone/record identity; A/AAAA conflict with CNAME, Unicode names represented as Punycode. TTL1 is an automatic setting, not literally one-second caching; normal explicit range60–86400, Enterprise minimum30. These are provider constraints, not universal DDNS rules.

## Authorized next executable slice

Build typed configuration/record validation and an isolated provider fixture, approval-bound dry-run/configuration chain with the same session/object/version/expiry/cancel/unknown audit owners. Actual tests may talk only to explicitly created loopback fake-provider endpoints and use synthetic addresses/tokens. No credentials, provider account, external-IP discovery call or public DNS mutation has been authorized.

Provider adapters must expose their record/TTL/zone constraints rather than place vendor assumptions into the global schema. Draft/preview must preserve input, show the exact destination and diff, and never claim external synchronization. Mock receipt/success must be labelled fixture behavior. Persistence of safe configuration must be distinguishable from provider execution/verification.

Before actual credential-bearing adapters: settle a typed secret-reference and minimum provider scope contract; do not put API keys in Spec, browser localStorage, URL, review, model context or raw error/audit. Custom callbacks need their own bounded HTTP destination/header/redirect/response-proof policy; no unrestricted outbound request feature is implied by this research.

## Next work

1. Freeze the exact first-slice schema and acceptance IDs; provider coverage remains full-scope pending.
2. Define tests for dual-family inputs, ambiguous/wrong-family names/IPs/TTL, duplicate record identities, explicit no-op, out-of-scope objects, expired/stale/canceled previews, idempotency and recovery.
3. Define fake-provider fault/timeout/readback tests separately from any real-provider acceptance. Only then implement the gateway/API/GUI slice and independent review.

No new dependency/library selected. No stable code change, remote push, publish, system network operation or real provider action.
