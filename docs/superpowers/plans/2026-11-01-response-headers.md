# Fixed response headers implementation plan

> Native executing-plans/TDD; fresh independent review. User continuous authorization removes routine confirmation.

Goal: typed fixed proxy response policy without changing protocols or safety boundaries.
Spec: ../specs/2026-11-01-response-headers-design.md
Stack: existing Go net/http +Vue/TS/native fields; no new dependency.

- [x] Core RED tests then response_headers.go validator/canonical/copy/equality/applier/stream trailer wrapper. Extend Spec/validate/Preview/copySpec/summary and ModifyResponse. Test actual multi-value/cookie/body/gzip/HEAD/stream/trailer/101/local error/deep sealed copy/stop/shared/restart/unknown. Focused/full race, fresh review, commit.
- [x] Frontend RED model/payload/deep draft tests. Canonical typed rows in App proxy-only fieldset, per-field errors/focus, add/remove max8, six-language public-value/replace/final-response boundaries in shared review. Actual API/request/edit/stop/unknown/cancel/24prefs/narrow/Tab and legacy regressions; full gates; commit.
- [x] Extend existing isolated private/ingress fixture/test for actual fixed response bytes/unchanged gzip/trailers/WS, source/stop/restart/management separation. Fresh whole review, exact committed-source cleanARM64 build/smoke, native vet/matrix/CI/app scans, full27/M02/evidence and clean checkpoint. No uploads/real services/public exposure.

Review focus: mutable row alias crossing sealed approval; mixed-case duplicates/reserved aliases; EOF trailers replacing fixed values; protocol101/stream/compression/length preservation; fields inherited across service/action/unknown; fixed values accidentally exposed to tools/logs. No change grants wider network access.

Completed: coreba9dce1 / complete source3e0d77c, all actual evidence in docs/evidence/response-headers. Native select popup, other-platform/remoteCI/OS risks remain explicit. No user materials.
