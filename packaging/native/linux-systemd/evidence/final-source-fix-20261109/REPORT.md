# Final native source review fix report

Status: **DONE_WITH_CONCERNS: unified fix wave implemented and verified; scoped independent re-review remains required.** This is source readiness evidence, not native Linux qualification or the final integrated public gate.

## Exact source and scope

- FIX_BASE: `a771e9c45fe2f0e379abc54d238a48874de7d2a3`; tree `da12f29507ddb2cc1de62ed8a32b0ad3cc2a40ca`; initially clean.
- Tested source/checkpoint commit: `f17848751e11aa36fdf51de294d7b7d90d6f7b5c`; tree `928781e96c7031df4429b66f9707d06112b6d3fd`; commit title explicitly marks it unreviewed. Clean at verification start. All checks below used this exact source.
- Branch: `feat/native-linux-installation`, independent SSD checkout `native-linux`. No push.
- Source closure: **84 files**, including all adapter source/tests/assets/docs/check script, go.mod/go.sum, scripts/go.sh and the dedicated design/plan. Before/after manifests are byte-identical, SHA256 `76b32dcc1131007ac4a6151593a2c4c833053c564bd1102f4219e76db2a399f2`. The evidence/report-only commit made after this report does not change any tested source file. Its final Git commit/tree are reported separately to avoid a self-referential hash.
- Changes are confined to the adapter and its dedicated native design/plan, plus this evidence. No internal/core, product schema/identity/server/web, cmd/happy, shared scripts, dependencies/lockfiles, CI or product integration changes. No subagents or native host operations were used.

## Resolutions

**I1: bounded attributed startup polling.** The existing 15-second deadline now covers repeated 500ms observations. Only a checked process with an absent management listener, or normal exit1 from the pinned product healthcheck, is retryable. The Linux observer rechecks process/manager identity even when the listener is not yet present. Malformed process/table evidence, foreign/nonunique listeners, unexpected probe execution failures and identity changes fail closed. Once a socket is attributed, its loss/replacement is not a fresh startup window. Two consecutive successful probes with matching observations before/after are still required. Controller tests prove delayed success issues exactly one ManagerStart and no cleanup stop, while deadline/foreign ownership performs bounded verified-stop cleanup and retains candidateMayHaveRun/pending provenance. No product readiness semantics or possible-run rollback changed.

**I2: retry the exact safely aborted upgrade candidate.** Stage now writes a dedicated immutable private publication proof only for a fresh owned upgrade. The approved closed format, locator serialization, bounds and lifecycle are documented in the design amendment. The locator combines exact release and full published root identity and only locates one record without scanning. Authority requires the record's original archived completed aborted_before_candidate transaction, successful restore-old-selection, no possible execution, matching old/new release/unit/owner and current old receipt, plus identical external bundle pin. Every original file/root/directory identity, owner/mode/kind, complete member set and byte hash is rechecked; exact files/directories/publication parent and proof/original/current transaction durability are re-established with before/after checks. A final source identity/rehash check closes the bundle-change-during-sync case.

There is no new public interface, generic opener, overwrite/adoption switch, schema change to existing records, candidate deletion, history scan or rollback permission. Existing candidates with absent/legacy/partial/mismatched proof still refuse. Failed proof publication remains pending and cannot fabricate an earlier stopped-inventory proof. The original records are retained; a legitimate new publication after uninstall/retained reinstall has a new full-root locator and does not replace old evidence. A complete identity collision refuses without overwrite. Reuse also restores candidate-size accounting for backup capacity checks. Four full abort→settle→same upgrade cases pass, including a separate old-version restart. Nineteen refusal cases cover proof/source/pin/object/ownership/sync changes, including a valid differently compressed archive with identical payloads. The lifecycle and publication-sync tests pass. A test-fixture update gives transition tests complete original ownership instead of the earlier empty ownership model.

**D1: backup directory kinds.** The expected member map now records kinds. Every walked object must match expected kind and root-private owner/mode, including empty data directories. Replacing an empty backed-up directory with a file is rejected. No restore permission is added.

**D2: nested documentation mode.** A portable policy used by the Linux validator classifies only happy/happy-native immediately below a release or staging root as0755. Nested docs/happy and docs/happy-native remain0644. The pre-fix behavior was reproduced after a behavior-preserving extraction, then corrected. Linux source was compiled for both targets.

**D3: genuine partial destination-write failure coverage.** A private filesystem Write boundary now handles backup destination writes; the test backend injects synthetic ENOSPC after7 actual copied bytes. The test proves an error, retained incomplete bytes, no verified receipt, unchanged source inventory, no candidate selection and no start. The old capacity-zero test is renamed insufficient-capacity so it is not described as mid-copy ENOSPC. This is not real disk exhaustion or storage interruption qualification.

**D5: eligible initial cancellation suggestion.** Read-only Reconcile adds finish-uninstall only for an ordinary never-executed initial install with complete original resource observations and the verified complete selected candidate. Missing manifest/provenance and retained reinstall do not get this suggestion. Settlement's stopped/empty-data/lock revalidation remains unchanged; a suggestion is not removal authority.

**D6: pending Diagnose not_assessed.** A successful pending reconciliation keeps transaction/status/actions but explicitly reports not_assessed. Existing redaction and error/unknown precedence remain; no product state is read.

**M7: bounded unresolved-jobs CLI reason.** The known admission refusal maps to upgrade_unresolved_jobs in Outcome before partial classification. The actual controller output is checked against a shared JSON contract; CLI emission preserves that code and transaction ID with exit4. Joined uncertainty still emits outcome_unknown with exit5. Arbitrary errors/private inspection detail never enter the JSON response.

**D4 remains parked.** The builder's canonical emission guarantee and verifier's exact external pin/member path/type/hash restrictions are unchanged. No claim is made that verification enforces every tar order/mtime serialization detail. No hypothetical ordinary attempt-prefix redesign was added.

## RED/GREEN honesty

`development-steps.json` records each exact focused test command, exit and classification. Behavioral RED exists for D1/D5/D6/M7 (`small-red`), D2 (`small-green-mode-red`), D3/I1 (`copy-readiness-red`), I2's four retry cases (`retry-red`), and bundle mutation during synchronization (`candidate-source-red`). The final `wave-focused-green` run passed, including the combined fixes and controller/CLI cases.

Two non-behavioral mistakes are explicitly preserved: `retry-green` was a compile-error iteration referencing a nonexistent manifest field; `candidate-hardening` had an invalid gzip-mtime alternate-pin fixture. That fixture was corrected to a valid different compression stream. The first small RED also had an incomplete-ownership setup failure corrected before GREEN. None is represented as a product regression or positive evidence. No final test failures or skips were omitted.

## Final verification

Environment: macOS arm64, Go1.27.3, installed toolchain explicitly on PATH; GOPROXY=off; existing module cache and checkout-local Go build cache; original private TMPDIR, GOTMPDIR unset. No downloads or directory permission repair.

- Full affected adapter package regression: **190 top-level /641 named tests PASS**, no failures/skips;146.847s wall (native package146.317s).
- Scoped affected/new race regression: **38 top-level /127 named tests PASS**, no failures/skips;205.704s wall (native package203.386s). This is explicitly a scoped race run, not the old full gate.
- Host vet and Linux amd64/arm64 vet all pass. Both helper binaries, both CLI test binaries and both native qualification-tag test binaries compile successfully. **No Linux binary was executed.**
- gofmt output empty; source before/after hash closure identical. Exact commands/exits follow; complete environment overrides and artifact byte/hash identities are also in verification-steps.json and artifacts.json.

- `sh scripts/go.sh test -json -count=1 ./packaging/native/linux-systemd/...` → exit **0**, 146.847s wall. Raw log `final-test.log.gz`.
- `sh scripts/go.sh test -race -json -count=1 -run '^TestReview|^TestReady|^TestColdBackup|^TestBackupFaults|^TestUpgrade|^TestSettlementSelectionFailure|^TestRetainedReuse|^TestDiagnostics|^TestCLI' ./packaging/native/linux-systemd/...` → exit **0**, 205.704s wall. Raw log `final-race.log.gz`.
- `sh scripts/go.sh vet ./packaging/native/linux-systemd/...` → exit **0**, 0.301s wall. Raw log `final-vet.log.gz`.
- `sh scripts/go.sh vet ./packaging/native/linux-systemd/...` with `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0` → exit **0**, 0.438s wall. Raw log `final-vet-linux-amd64.log.gz`.
- `sh scripts/go.sh build -trimpath -buildvcs=false -o /Volumes/ssd/Workspace/Happy-rebuild-20261107/native-linux/.cache/final-fix/happy-native-amd64 ./packaging/native/linux-systemd/cmd/happy-native` with `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0` → exit **0**, 0.561s wall. Raw log `final-helper-amd64.log.gz`.
- `sh scripts/go.sh test -c -tags=happy_native_qualification -o /Volumes/ssd/Workspace/Happy-rebuild-20261107/native-linux/.cache/final-fix/native-amd64.test ./packaging/native/linux-systemd/internal/native` with `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0` → exit **0**, 0.824s wall. Raw log `final-native-tests-amd64.log.gz`.
- `sh scripts/go.sh test -c -o /Volumes/ssd/Workspace/Happy-rebuild-20261107/native-linux/.cache/final-fix/cli-amd64.test ./packaging/native/linux-systemd/cmd/happy-native` with `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0` → exit **0**, 0.196s wall. Raw log `final-cli-tests-amd64.log.gz`.
- `sh scripts/go.sh vet ./packaging/native/linux-systemd/...` with `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0` → exit **0**, 0.421s wall. Raw log `final-vet-linux-arm64.log.gz`.
- `sh scripts/go.sh build -trimpath -buildvcs=false -o /Volumes/ssd/Workspace/Happy-rebuild-20261107/native-linux/.cache/final-fix/happy-native-arm64 ./packaging/native/linux-systemd/cmd/happy-native` with `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0` → exit **0**, 0.583s wall. Raw log `final-helper-arm64.log.gz`.
- `sh scripts/go.sh test -c -tags=happy_native_qualification -o /Volumes/ssd/Workspace/Happy-rebuild-20261107/native-linux/.cache/final-fix/native-arm64.test ./packaging/native/linux-systemd/internal/native` with `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0` → exit **0**, 0.801s wall. Raw log `final-native-tests-arm64.log.gz`.
- `sh scripts/go.sh test -c -o /Volumes/ssd/Workspace/Happy-rebuild-20261107/native-linux/.cache/final-fix/cli-arm64.test ./packaging/native/linux-systemd/cmd/happy-native` with `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0` → exit **0**, 0.195s wall. Raw log `final-cli-tests-arm64.log.gz`.

## Evidence custody and remaining limits

Privacy-reviewed evidence is committed under `packaging/native/linux-systemd/evidence/final-source-fix-20261109/`. `manifest.json` maps every raw log's original path, byte count and SHA256 to deterministic gzip bytes/hash. gzip uses an empty filename and mtime0; decompression was verified byte-for-byte. The uncompressed original logs remain under the local final-fix log directory. Source manifests, test counts, exact step metadata and compiled-artifact hashes are preserved alongside them. No binaries, screenshots, actual product logs/state, credentials or secrets are packaged. `REPORT.md` is an identical backup copy of this requested report.

Still unqualified: actual Linux syscall/ACL/mount/flock/UID transitions; real proc/cgroup/socket and systemd behavior; native helper execution, product healthcheck/TTY initialization; actual two-binary forward compatibility runs; cold install/upgrade/uninstall/reuse on amd64 and arm64; boot/restart/stop timeout behavior; real ENOSPC, interruption/fsync/power-loss/storage characteristics and device/NAS/router qualification. FakeHost and owned-temp tests establish only their stated source/model coverage. No actual systemctl, launchctl, sudo, account/service/security/device/network-target operation, original Happy modification, desktop input, push or deployment occurred. Task6 still owns shared scripts/CI/product wiring and the final integrated public gate.

No implementation action remains blocked. One unrelated sandboxed read inspection using a shell heredoc could not create its shell temporary file; the same inspection succeeded as a non-writing Python -c read. Authorized source/test/commit writes were not retried through a denied route.
