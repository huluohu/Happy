# Controlled redirect paths implementation plan

> Native execution via superpowers:executing-plans; TDD and fresh independent review. Existing isolated worktree/continuous authorization retained.

**Goal:** Path-only variables with permanently fixed approved origin.
**Spec:** ../specs/2026-11-01-redirect-path-design.md
**Architecture:** Existing sealed URL field; one template parser/render helper; canonical URL-string UI owner, no additional runtime permission.
**Stack:** Current Go net/url and Vue/TypeScript/native controls; four themes/six locales unchanged.

- [x] Task1 RED core template parser/render integration tests. Create http_redirect_path.go/test; extend redirect validator/handler and summary. Parse sentinel URL, change only decoded Path, strict incoming validation/final8192 bound. Focused/full race and review; commit.
- [x] Task2 RED client parser/helper parity tests. Extend service-redirect-model/App/review/6locale keys with derived mode selector (URL sole state); payload/reset/unknown unchanged. Actual create/preview/Location/path follow/drop/preserve/stop/24prefs/narrow/focus and old regressions, full frontend checks; commit.
- [x] Task3 extend existing private/host127 Docker helpers for real path-variable response/follow/noTargetcontact/badencoding/stop+restart. Fresh review, exact committed source ARM64 build/smoke/native vet/compile/CI/app scans as applicable; evidence/full27table/finiteM02/next task and clean docs checkpoint. No materials or real service changes.

Review focus: tokens outside path; caller RawPath/query/authority injection; once-only Unicode escaping and prefix preservation; header length expansion; derived select silently legitimizing invalid input; manager realm/shared-source/unknown config regressions. Every case gets a test before its implementation; no new foundation stack or credentials.

Final: core0e11f6b/source6385e4b, exact clean ARM64 qualification in evidence/redirect-path. Reviewer findings fixed and root/trailing selector removal preserves prefix. Native popup/manual/platform/OS risks retained; no materials.
