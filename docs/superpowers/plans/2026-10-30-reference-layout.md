# Reference layout pilot implementation plan

> Authorized isolated visual pilot; implement directly and hold integration for screenshot review.

**Goal:** A visible real Happy IP database page with the reference console hierarchy, preserving delivered security behavior.
**Architecture:** Vue shared navigation/status shell around unchanged API, account, approval and recovery owners. Semantic themes stay in themes.json. Native controls remain canonical.
**Tech Stack:** Existing Vue 3 / TypeScript / Go, no new product dependencies.

## Input evidence
Exact Library PNG libfile_67a0a090d95c8191806cf4c7922459ba, file_00000000aef481fd82264e1e1e3a7949, materialized via current official helper and actually viewed at Happy-layout-inputs/image(20261030-014827).png. 1909×861: 215px sidebar, 46px status bar, grouped icon navigation, footer identity, title/action row, four quiet statistics, compact query strip, unified list and stable footer. Geometry and hierarchy are the reference; Happy owns all branding, terminology and semantic colors.

## Approach
Choose the operational console structure over the previous spacious cards. Reusing old pilot wholesale would overwrite newer account safety changes; a new shared shell plus a focused real-data list gives reviewable evidence while retaining these owners. No merge or deployment.

## Review focus
- Scoped viewer and unknown authentication must never acquire management controls.
- Navigation and locale changes must not submit or lose frozen reviews.
- Long translated labels and narrow viewports remain reachable.
- Empty data and query failures must be honest, without fabricated metrics.
- Priority/enable actions still require canonical preview and explicit apply.

## Tasks
- [x] Add navigation catalog and bounded list model tests; observe RED.
- [x] Implement seven groups / all M01–M27, explicit unfinished placeholders; build shell with account footer and top preferences.
- [x] Recompose IPDB into API-derived counts, query strip, native table/status/actions and local bounded paging; keep existing import/history/review owners.
- [x] Update DESIGN/UX contracts with pilot scope and ownership; run configured frontend gates.
- [x] Exercise own loopback fixture on 16679 in background browser when lane is free; capture real desktop/narrow/theme/locale/empty/error states and save requested screenshots to Library.
