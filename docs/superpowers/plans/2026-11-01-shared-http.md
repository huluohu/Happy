# Shared HTTP implementation plan

> Native execution under superpowers:executing-plans, tests first, independent final review.

Goal: independently approved/stopped HTTP services on one listener.
Spec: ../specs/2026-11-01-shared-http-design.md
Baseline: ec83231, existing isolated feat/business-network.

1. RED/GREEN core integration tests in shared_http_test.go. Add shared_http.go (listener lifecycle/request cancellation) and http_routes.go (matching/conflicts/permissions). Extend forward.go and gateway.go to stage HTTP rule handlers, publish a saved-state route snapshot, retain per-rule transports/stats/WS, close only last listener reference. Update config_validation.go adjacency/collision handling and management guards. Run focused race, persistence/source/stream cases and full Go suite; commit.
2. RED/GREEN shared editor model tests; App/native fresh/copy/load ownership and read-only loaded identifier, six-keyed copy/review hints, shared listener visible metadata. Real two-rule browser flow, conflict/cancel/unknown/edit isolation, themes/locales/keyboard/narrow; preserve legacy tests. Commit with evidence.
3. Independent whole change review, relevant full gates, clean committed-source internal Docker build/host127 shared-rule smoke, ledger/platform limits. No external materials, push/deploy, real settings or old peer operation. Update M02 finite checklist, not whole-module complete.

Review focus: disabled-rule fallback, hidden sibling permissions, source-union versus selected-rule ACL, staged route activation/storage uncertainty, sibling stream cancellation, routing graph cycles, state after cross-rule editing.

Ruling: keep each existing Spec an independent rule rather than nesting rules inside one Spec; object ACL/approval stays intact. Longest-prefix priority, not order-of-save. Stopped match reservation is explicit to avoid silent rerouting. Cloud skill workspace helper resource was unavailable; use this repository-owned durable ledger rather than block authorized work on that optional tooling.
