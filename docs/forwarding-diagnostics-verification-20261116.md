# TCP/UDP passive diagnostics: bounded integration qualification

2026-11-16, based on `a167f021cdc92fe627510dd07fa3cf09709dff70` plus the diagnostics source changes.

The service detail now displays authorized, per-runtime-generation TCP/UDP observations through the existing manual state refresh. Counters do not imply remote delivery, throughput or application health. Configuration mutation and receipt ownership are unchanged. The full contract is in `forwarding-diagnostics.md`.

Fresh integration checks after recovery:

- Exact 24-file frontend manifest: 317 passed, no failures, cancellations or skips.
- Type checking, full frontend ESLint and Prettier checks: exit 0.
- Exact 16 core test roots and one server Handler root, with race detection: exit 0. Includes real synthetic loopback traffic, generation isolation, admission limits, authorization and persistence exclusion. This is not the complete Go suite.
- Frontend production build into an isolated output directory: exit 0; 139 modules. The existing large-chunk issue remains (main JS about 1,011 kB, gzip 331 kB); no threshold was raised.
- All 11 backend and 13 frontend owned source hashes matched their frozen verification records. Independent backend static review found no actionable P0/P1/P2 regression; the earlier independent frontend review accepted the same source bytes.
- `git diff --check`: exit 0.

Qualification limits: no standalone combined application/browser workflow was run for this change, no AX/IME or physical NAS/router/other-platform acceptance, and no deployment or release. UI mounted tests and Handler/loopback tests are distinct evidence, not a browser end-to-end result. Existing TCP absolute deadline/IPv4 and UDP 8-KiB constraints remain in this recovered baseline.

Local detailed rerun evidence: `recovery-verification-20261116` in the companion recovery state directory. Historical tests and older feature reports are not promoted to current full-product acceptance.
