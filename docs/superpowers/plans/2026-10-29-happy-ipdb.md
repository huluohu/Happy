# M09 — offline XDB import and versioned lookup

Approved scope: implement the next real IP database slice, preserving the complete format backlog. No external data, outbound IP lookup, credentials, or public listener.

## Evidence and choices

- [Lucky IPDB](https://lucky666.cn/docs/modules/ipdb/) lists ip2region, zxipv6wry, geoip, qqwry, ipip, ip2location and CZ88, with address-family priority/fallback. [Changelog](https://lucky666.cn/docs/updatelogs/v2.X/) also mentions lkdb. These are separate adapters and acceptance obligations.
- Use the [official ip2region Go binding](https://github.com/lionsoul2014/ip2region/tree/6a276cc7c4f9/binding/golang), pinned to `v0.0.0-20261028042204-6a276cc7c4f9`, with Go checksum verification. Its [license](https://github.com/lionsoul2014/ip2region/blob/6a276cc7c4f9/LICENSE.md) permits Apache-2.0 OR MIT. Choose MIT for this unmodified dependency, retain notices. This does not establish redistribution rights to any geolocation dataset.
- Generate synthetic standards-conforming XDB fixtures using the official maker at that revision. No upstream geolocation dataset is bundled. Input provenance/license fields are operator declarations, not a legal verification result.
- Initially accept vector-index XDB structures 2 (IPv4) and 3 (IPv4/IPv6), 32-bit pointers. Reject other structures/policies. Validate every vector/segment/data boundary before using the official parser; its header verifier alone is insufficient for hostile input.

## Implementation steps and checks

1. RED/GREEN parser tests: official synthetic fixtures, both families, missing ranges, wrong family, truncation, pointer overflow, ordering, malformed UTF-8, limits. Keep IP address input literal-only.
2. Reuse the typed configuration gateway, subject/session/version/expiry approval, durable idempotency and audit. Treat `ipdb` as a configuration object with no listener. Preview freezes content hash; execute persists a private content-addressed blob before activating desired metadata. Restart verifies the blob, never silently substitutes data. Enforce explicit object scope and bounded staging/storage/active-memory budgets. Disable through the same approval flow.
3. Authenticated local upload/preview and versioned lookup APIs. No path, archive, URL, DNS or automatic network fetch accepted. Bound upload admission before decoding. Keep existing API limits unchanged.
4. Actual IP database screen: file selection, provenance/license, diff confirmation/cancel, real lookup with database checksum/config version, empty/error/loading states, six message catalogs and four shared themes. Preserve stale-response and unknown-outcome handling.
5. Independent review, negative/fault/race tests, browser API/UI checks, all project checks, scans, compile matrix and candidate-package validation. Update workflow gates, module/technical progress tables and evidence. Sync only verified commits.

## Explicit remaining acceptance

Real licensed datasets and large-file/performance qualification; all other adapters (including exact geoip/lkdb variants); multi-database family priority/fallback; automatic source updates and rollback/retention controls; log enrichment, Web text lookup templates and rule integration; native non-Mac runtime/ACL checks. M09 remains partial after this slice.
