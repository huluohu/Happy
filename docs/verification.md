# Historical foundation verification (superseded by docs/progress.md continuation)

# Foundation verification record

Date: 2026-10-29. Host: macOS arm64. Actual tested tools: Go 1.25.6, Node 25.6.1, npm 11.9.0, Python 3.12.12 for Library helper/audit. This is a development checkpoint, not release approval.

## Source review

Library official helper materialized exact PDF v2 and ZIP v0 to local task inputs, applied identity xattrs, verified readable bytes. PDF pages 1–25 fully extracted/read; actual pages17–20 rendered/inspected. All eight PNG boards visually inspected, all 51 SVGs parsed without script/foreignObject, full HTML parsed and its 26 local references resolve. README/DESIGN/QA/theme/locale data inspected. Input SHA256 values are in design-summary.md. Project contains source copies under docs/reference.

## Actual functional evidence

Core tests use real ephemeral 127.0.0.1 echo listeners. Covers malformed endpoints/IDs, owner/viewer denial, session-bound/expired/cancelled approvals, stale config conflict, revoked role, same-key same-parameter retry and changed-parameter conflict, exact forwarded bytes, disabling listener, restart restoration, unknown interrupted state, future schema refusal, exclusive writer lock, migration backup/snapshots and identical-backup migration resume. HTTP tests cover login/logout, missing auth, Host/Origin denial, strict/trailing/large JSON, management self-target denial, explicit confirmation, read-only prompt injection attempt, headers and mandatory empty-state wire fields. Internal MCP adapter tests recheck scopes/expiry, reject writes and unknown arguments.

Background IAB browser on local test fixture (no foreground mouse/system networking): logged in; observed actual empty config; submitted `browser-echo` 127.0.0.1:18080→127.0.0.1:19090 through real API; reviewed before/after, config version and expiry; explicitly applied; observed succeeded job/configVersion=appliedVersion=1 and real listening state. A separate socket check transmitted and received identical `Happy GUI verified bytes` through the GUI-created listener.

Browser also switched all six locales × all four themes in settings: correct actual CSS backgrounds, translated headings and zero horizontal overflow at default viewport. It hid the orb, restored from settings, opened the panel, queried the test adapter with an instruction-injection string and received only actual state with writesAvailable:false/cloudSending:false. Escape closed the panel and returned focus to the orb. A 390×844 French/dark viewport and Chinese service form were checked; document width stayed below viewport and form input survived locale/theme/tab changes. These are focused manual/automation CUA checks, not a complete browser/a11y regression suite. Later hardening changes still require final smoke verification.

A real-browser check found omitted empty runtime map causing a blank authenticated page. Added TestEmptyStateWireContract RED→GREEN and fixed the server wire contract. Independent code review found false applied-version convergence, ephemeral-plan dependency of retries and premature persisted success; each was addressed with durable operation identity, whole-state convergence check and running-before-apply/final-success persistence. Regression tests and the full race suite are rerun below.

## Commands and outcomes

- Go format/vet/tests/race: actual results recorded in final evidence below.
- Frontend typecheck, ESLint, keyed-locale/resource/preference/outcome/theme-contrast tests and Vite production build ran successfully. Current initial bundle ~104 KB, ~41 KB gzip; this is bundle output only, not a performance benchmark.
- npm audit after updating vulnerable Vue/Vite/esbuild dependencies: 0 vulnerabilities at check time. Initial report had 4; they were fixed with compatible versions, not ignored.
- actionlint v1.7.12: pass on all three local workflows. Shellcheck/pyflakes integrations are disabled because those optional tools are unavailable; scripts receive separate shell syntax/local execution checks.
- govulncheck v1.7.0: **FAIL, 21 reachable findings in installed Go 1.25.6 standard library**, plus imported/unreached findings. Raw report: evidence/govulncheck.md. This blocks release. Current official Go download feed identifies Go1.27.3; upgrading/installation was not performed under this task's native-install restriction.
- Six-target Linux/macOS/Windows amd64/arm64 compilation: pass with existing compiler. Windows binary compilation is not runtime support: locking adapter intentionally fails closed.
- Local SBOM/checksum/package helper validation and static UI audit: results appended below. GitHub-hosted workflows have not run; no remote has been created or modified.

## Unverified / blocked

Patched-toolchain scan and new compiler regressions, full module acceptance, Windows runtime, real Linux/NAS/router hardware, IPv6/UDP/TLS/NAT, 72-hour soak, throughput/RSS benchmarks, disk-full/power-cut stress, automatic rollback, external MCP transport/Host/Client conformance, real model providers/cloud consent, keyboard pointer-drag/200%/screenreader/reduced-motion full matrix and qualified linguistic review. Brand candidates are not final trademarks; wordmark text still depends on fallback fonts. No full completion, production readiness or security-clear claim is made.

## Final checkpoint evidence

- `sh scripts/check.sh`: exit 0. Go format, frontend Prettier/ESLint/strict typecheck, 7 frontend tests, Vite build, Go vet and all 17 owned Go tests under race passed on this Mac arm64.
- `sh scripts/build-matrix.sh`: exit 0, all six compile-only outputs built. No non-macOS runtime claim.
- `sh scripts/package.sh validation-only`: exit 0. Four local validation archives contain core/npm CycloneDX, notices and rollback instructions; all SHA256SUMS were recalculated and verified. These are ignored test outputs, not published or approved releases.
- `actionlint v1.7.12`: exit 0. An additional deliberately offline attempt could not query Go module deprecation metadata; ordinary online verification was then rerun successfully. No workflow execution on GitHub is claimed.
- Premium UI strict static audit: exit 0, zero findings; evidence/premium-audit.json. DESIGN.md 0.4.0 lint: exit 0, zero errors/warnings. Color/token checks are separately exercised by the source-token contrast tests; design lint's declared external-token omissions are not mistaken for color validation.
- Final background browser smoke: upgraded schema1→2 with backup; actual service disable produced version2/succeeded audit; history rendered actor/action/status/time and version1 snapshot. Loading the snapshot filled the old enabled configuration, but cancelling the new preview left the real service stopped. ArrowLeft moved the orb to the left edge; opening/Escape returned focus to it. No foreground pointer input used. Pointer-drag gestures, full 200%/screenreader matrix remain unverified.
- Temporary Happy/echo test processes are shut down after verification. No production data directory or default credential was created in the user project.

M09 offline XDB evidence: [official formats, synthetic fixtures, negative/race/fuzz tests, real browser/native flow and limits](evidence/ipdb.md). Current source includes84 native Go test functions and16 frontend tests; native Windows test remains separately unexecuted here.

M09 order/restore continuation: [actual contracts, review fixes,99 Go/19 frontend tests and browser/native evidence](evidence/ipdb-order-restore.md). Runtime screenshots are recorded in evidence/runtime-screenshots.md; the parent confirmed user delivery.
