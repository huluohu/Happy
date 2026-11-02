# M02 bounded proxy workflow

Baseline: cc419aa; existing feat/business-network worktree, no stable or visual branch merge.

1. Separate listener/authority validation from upstream validation. HTTP may target literal private/loopback ports 80/443 in addition to existing high ports. TCP/UDP/DDNS and every listener retain their current high-port boundary. Preserve management CIDR, reserved-port and indirect-chain checks for low ports. RED/GREEN core and detached frontend validation tests; actual isolated fixture coverage, no host low-port bind or capability/sysctl changes.
2. Add one segment-boundary HTTP path-prefix rule with optional stripping. Empty retains the existing transparent path. Bind rules to approval/version and require a stop for live rule changes. Preserve query, reject ambiguous configured-rule paths before upstream contact. No regular expressions, multiple upstreams or hostname resolution in this slice.
3. Expose bounded, object-scoped passive request diagnostics from real traffic only. Never probe on refresh, store request URLs/headers, or describe no traffic as healthy. Extend existing App/service model/ConfigurationReview rather than introducing another form or mutation owner.
4. Real create → cancel → preview/approve → HTTP/HTTPS path use → failure/recovery → disable, including scoped denial, stale approval and duplicate submission. Browser checks use existing synthetic login, not new credential handoff. Four themes/six languages, narrow layout and focus verified; user visual approval remains separate.
5. Independent review, applicable regression/CI updates and full ledger evidence. Docker source package only after clean extracted build and smoke; do not block an honest stage report on unrelated image export or old D-state peers.

Management plane remains isolated. No public publication, global network changes, Docker restart, true credentials, old peer operations or remote push. OS CVEs from v3 remain open; this work does not erase them. M02 advanced routing/front TLS/ACME/public deployment remain incomplete.
