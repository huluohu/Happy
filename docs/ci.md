# GitHub workflow baseline

## 2026-11-09 Task6 portable integration wiring

`sh scripts/check.sh` preserves the existing product gates, then runs `python3 -B scripts/test-native-packages.py` and calls `sh packaging/native/linux-systemd/check.sh` exactly once. These are owned-tree/portable tests and Linux cross-compilation, never installation, accounts, service operations or foreign-binary execution. The `happy_native_qualification` tag is used with `go test -c` only; the isolated script refuses it in runtime GOFLAGS.

Candidate packaging retains `sh scripts/package.sh VERSION` and the four legacy names/layouts/build flags. The Linux native bundles consume those exact just-built product files. Additional native names and all six checksum entries are explicit; no stale archive glob is accepted. Build/metadata JSON records and strict inventories accompany the bundles. The verifier checks source/tree/actual compiler/ISA/CGO, actual evidence hashes, legacy/native product equality and deterministic archive reconstruction from existing inputs. It never rebuilds a second product or treats synthetic compatibility as release permission.

The candidate artifact uploader names the exact six archives and six JSON sidecars. The existing source vulnerability command includes the native adapter packages. Shared-check job watchdogs are45minutes because the unchanged public suite plus native normal/race checks exceed the earlier20/25minute budgets; no product, fixture, network deadline or test selection is relaxed. This is YAML/source wiring, not a remote GitHub run.

StageB on reviewed clean78e4dc6/tree4a351716 passed the complete shared check once in1790.296seconds: visitor Node11, management Node251, product vet/race, package fixtures8, native normal/race each658 passes/192 top-level/zero fail/skip. Six-target18-artifact compile matrix, independent product build, actual four legacy plus two native packages and strict deterministic same-product verification passed. All1,264 tracked hashes stayed identical through final scans. Later documentation-only closure is not a new artifact source and does not require a second long gate.

Current formal actionlint1.7.12 and Premium1.4.0 strict static checks pass. Explicitly authorized npm audit reports0 vulnerabilities; govulncheck1.9.0 reports0 reachable/0 imported-package vulnerabilities plus the unimported OpenPGP module advisory GO-2026-5932. Tool source/version/compiler/hash and original logs are retained. No product dependency/toolchain pin changed; locked npm dependencies were installed once offline with ignore-scripts. These are local scans, not remote GitHub or native Linux qualification.

See [Task6 StageB](../packaging/native/linux-systemd/evidence/task6-stage-b/REPORT.md) and [StageA](../packaging/native/linux-systemd/evidence/task6-stage-a/REPORT.md). The controlled build uses stable private regular inventories; the reviewed Lstat/Open FIFO-replacement Minor remains parked. Older entries retain their historical scope.

Local workflow files exist; no GitHub repository, remote push, secrets, release or deployment has been created. Remote workflow execution is unverified.

Exact-domain continuation adds core Host/port/path/header tests, real domainWS and strictOrigin cases, raw duplicateHost refusal, management direct/chain/startup checks and83frontend tests including cross-service omitted-field reset. Existing ingress smoke now tests the same host127 profile with approved businessHost/prefix, canonical upstreamHost, actual adapter-only XFF and httpProto despite forged headers/HTTPS upstream. Outsider probes must send the same valid Host AND /app/fixture path; otherwise a421/404 could hide a source-ACL regression. No new exposed interface or DNS configuration. Local check-proxy-host-browser.cjs is a named variant of the shared browser harness, using HAPPY_FIXTURE_PROXY_HOST_LEGACY=1 to prove actual older configurations omit new fields; it is not a claimed remote browser job. Latest instruction keeps development/evidence but removes routine ZIP/Library deliveries.

M02 path workflow: ordinary core/frontend tests now cover standard HTTP80/443 targets without low-port listeners or TCP/UDP/DDNS widening, management-CIDR/port chains, approval-bound segment rules/stripping, ambiguous encodings, selective observations, stop/restart, tool summaries and real WebSocket rule application. The existing Docker job's package-owned network helper now runs an actual nonroot port80/443 upstream fixture in its internal bridge; it observes that namespace's existing unprivileged-port setting and never changes sysctls/caps or publishes host low ports. Additional current local browser evidence is scripts/check-proxy-workflow-browser.cjs: actual UI create/cancel/approve, unknown committed receipt reconciliation without replay, path/query/error/recovery,24 preferences, narrow layout and stop. It requires the documented existing synthetic fixture/installed Playwright/headless shell; this is local evidence, not a claimed remote browser job. Current native OS/image qualification limits remain unchanged.

Fixed response headers: the existing native Go/frontend jobs now include sealed row-copy, canonical validation, reserved names, trailer/stream/gzip/101, shared-rule stop/restart/unknown and model-summary tests. The existing Docker lifecycle helper adds actual HTTP80/verifiedHTTPS443 single-value/trailer/gzip/source/lifecycle/restart checks; configured-header secureWS explicitly asserts no fixed header on101. No new job, credentials or expensive matrix. `scripts/check-response-headers-browser.cjs` is local installed-browser evidence (24preferences,390px keyboard/unknown/cancel), not a claimed remote browser execution.

Exact-origin CORS extends the same jobs: native core and frontend validation/copy/preflight/trailer/Vary/lifecycle tests, and existing owned Docker helper now exercises configured CORS on private HTTP80/verifiedHTTPS443, measured zero upstream fixture requests for preflight/denials, gzip and existing WebSocket. Local `scripts/check-cors-browser.cjs` uses distinct loopback Origins for genuine browser CORS/JSON preflight/credential blocking,24preferences and390px keyboard; it is not a claimed remote browser job. No new jobs/actions/credentials or publishing privileges.

Public response-header exposure adds native/TS reserved-name/copy/lifecycle/trailer/101/gzip cases to existing jobs and adds explicit selected exposure, empty/preflight/no-Origin, upstream-off restoration, stop/restart checks to the same owned Docker lifecycle. `check-cors-expose-browser.cjs` is a variant of the canonical CORS browser harness and validates actual `Response.headers.get` visibility (not strings alone), including selected fixed/dynamic/ETag, hidden unlisted/Auth/Cookie, safelistedType, approved Content-Disposition and upstream-off restoration; no-store test requests avoid stale public cache. Existing browser path remains a regression, not a claimed remote CI job. No extra job or credential/publication privilege.

Integrated M02 acceptance adds a local owned-child browser journey (`check-m02-journey-browser.cjs`) with real restart/old-session expiry, shared paths/domains/proxy/redirect/public header/CORS and upstream-failure→verifiedHTTPS repair. Test-only fixture persistence is private marked temporary storage, no reseeding; exclusive binding/child handshake/instance header required before requests, with a negative occupied-port ownership probe and independent bounded cleanup. The ordinary native job explicitly runs its directory-guard race tests; real installed-browser journey remains local evidence, not remote CI execution. No product feature, extra credentials or deployment action.

## Ordinary checks

`ci.yml` runs on PR, branch push and manual dispatch. The Ubuntu `checks` job runs Go format and frontend Prettier enforcement, Go vet, all owned Go packages with race, API/permissions/approval/retry/recovery/migration tests, frontend ESLint, strict TypeScript, unit tests, theme/locale tests and production bundling. Six cross-compiles run sequentially: Linux/macOS/Windows × amd64/arm64. Compilation is not a runtime support claim; Windows has a cross-compiled native handle-lock adapter, but credential ACL/durability and full runtime validation are still incomplete.

After `checks` passes, the dependent Docker preview builds the image and runs the existing acceptance checks on all three events. A branch push validates only: it does not export or retain an image. The private one-day preview artifact is produced only after successful acceptance for a PR or explicit manual dispatch. This is workflow configuration, not evidence of a hosted run.

`extended.yml` runs weekly or manually with at most two concurrent runners (Ubuntu and macOS), including10repetitions of17critical account/local-lifecycle cases, bounded parser fuzzing and a real test-owned controlling-terminal check. A separate native Windows job checks only handle-lock release; full Windows runtime, hardware NAS/router tests,72-hour soak and automated full keyboard/screenreader/24-state browser suites remain unqualified. Current browser evidence is the local CUA test in verification.md; CI does not pretend to run that human-environment tool.

`release-candidate.yml` is separate, triggered by version tags or manual dispatch on the default branch. It reruns quality and security gates, builds four unsigned Linux/macOS archives, per-binary Go build-info CycloneDX inventory, installed frontend build-dependency CycloneDX inventory, and SHA256SUMS. It uploads review artifacts to Actions retention only. It does not create a GitHub Release, deploy, sign or request write credentials. Publication requires a separately approved workflow, signing identity, release environment protection and configured repository rules.

### Check one downloaded candidate offline

From the Happy source checkout on Linux, you can compare one explicitly chosen archive against a separately obtained, independently trusted copy of the producer's complete `SHA256SUMS`:

```sh
python3 -B scripts/verify-release-artifact.py /chosen/SHA256SUMS \
  --name happy-v0.0.0-linux-amd64.tar.gz \
  --file /chosen/happy-v0.0.0-linux-amd64.tar.gz
```

Use the real basename exactly; the other archives need not be present. The helper opens only the two named regular files and never follows a manifest entry, opens an archive member, downloads, installs or restores anything. A missing, mislabeled, malformed or oversized candidate is refused. A checksum match is reported as **unsigned** and only means the selected bytes match that supplied manifest. It does not identify the publisher, prove authenticity or restorability, or replace the full package verifier and platform gates.

If you obtained the expected SHA-256 of `SHA256SUMS` through an independent trusted channel, append `--manifest-sha256 "$EXPECTED_MANIFEST_SHA256"` to either selection form. Use exactly 64 lowercase hexadecimal digits. The helper checks the exact manifest bytes before opening the archive, and reports `manifest_checksum_mismatch` separately. Do not derive this pin from the same untrusted copy you are checking. A pin does not verify a signature or certify the package's publisher, extraction, installation, or runtime.

## Supply chain and permissions

All actions are official GitHub actions pinned to exact commits verified against the upstream tag on 2026-10-29. All workflows use contents:read, checkout persist-credentials:false and have no secret references. No pull_request_target/workflow_run path executes PR code. Unsigned artifacts must not be called production releases.

Caches are intentionally disabled in the initial baseline, including setup-node automatic package-manager caching and setup-go caching. Release builds cannot consume PR-poisoned caches. If caching is introduced, keys must include runner OS/architecture, exact Go/Node/npm versions, go.mod/go.sum or package-lock.json hashes, cache schema and trust namespace; PR caches must never be restored by trusted release jobs. Cache paths contain downloads/build output, never credentials or state data.

Dependencies are locked by package-lock.json; npm lifecycle scripts are disabled on install. Go core pins the official ip2region XDB binding; certificate inspection uses standard-library crypto/x509 and encoding/pem. Scanner tooling is pinned to govulncheck v1.9.0 and actionlint v1.7.12 through the Go checksum database. npm audit and govulncheck need outbound access and upstream service availability; failures are blocking, not ignored. The compiler is pinned to Go1.27.4 with the official SDK checksum and matching immutable bookworm builder digest verified. scripts/go.sh selects the exact toolchain only in process-local environment and writable caches. The earlier govulncheck v1.9.0 source scan passed on Go1.27.3; no fresh Go1.27.4 scan or Docker/remote CI run is claimed. Current local gates and limits are recorded in [patch maintenance evidence](evidence/go1274-maintenance.md). Future findings block release.

Review action updates monthly or on advisories, verify upstream release + exact commit, change pins in a reviewed PR, and rerun ordinary and extended checks. No bot/service is enabled here. Future Dependabot/Renovate, CodeQL, dependency-review, signing, attestations and hosted registry publication require repository eligibility/settings verification first.

## Local equivalents

```sh
cd web && npm ci --ignore-scripts && cd ..
sh scripts/check.sh
sh scripts/build-matrix.sh
sh scripts/go.sh run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12 -shellcheck= -pyflakes=
(cd web && npm audit --audit-level=high)
sh scripts/go.sh run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./cmd/... ./internal/... ./web
sh scripts/package.sh candidate-local
```

Go race and real loopback binds need local execution permission. Shell scripts are POSIX, generated web assets are embedded, and packaged services require no Node runtime. SBOM scope covers Go binary module/runtime build info and the actual installed npm frontend build dependencies (including dev tooling, resolved by the pinned npm; not an emitted browser runtime component inventory); OS/firmware and third-party workers are not yet inventoried because they are not integrated. SBOM is not a licence or security attestation.

Scanner selection: v1.9.0 requires Go1.26+; its recorded validation used the project-isolated Go1.27.3 compiler. Go1.27.4 scanner requalification remains pending. The earlier v1.7.0/Go1.25.6 failure is historical evidence.

The extended workflow also contains a Windows-2025 job running only the native exclusive-handle lock contract. Its presence is not evidence of a remote run or full Windows support. SDK/action/scanner pins are updated together in reviewed changes; no floating latest compiler or vulnerability waiver is used.

## Current platform and publication matrix

| Target | Ordinary commit/PR | Weekly/manual native tests | Candidate archive | Current evidence |
|---|---|---|---|---|
| Linux amd64/arm64 | Both cross-compile; Ubuntu amd64 tests/race | Ubuntu runtime/repeated regressions | Unsigned review artifacts | Local cross-compile only; GitHub runtime pending |
| macOS amd64/arm64 | Both cross-compile | macOS14 native tests/race | Unsigned review artifacts | Mac arm64 actually tested locally; Intel/GitHub pending |
| Windows amd64/arm64 | Both cross-compile | Windows2025 exclusive-handle contract only | Excluded | Both test binaries compile; no native execution; credential ACL/durability blockers remain |
| NAS/OpenWrt/other legacy devices | Not qualified | Planned hardware matrix | Not yet | Full ledger retains capabilities and platform gaps |

Formal release is a future protected workflow: frozen complete acceptance/platform scope → clean quality/security gates → signed artifacts and verified SBOM/checksums → protected-environment human approval → publication and monitored rollback. The present candidate workflow is not that workflow. Signing identity, repository/environment rules, retention, registry/publication permissions and update-verification keys have not been configured, and no credentials are requested or fabricated here. Ordinary PR execution cannot access a publishing identity. No check marks are inferred from the existence of YAML files.

Current interaction coverage: source-key parity, all four source token roles/contrast, deterministic preferences/outcome tests are automated in ordinary CI. CUA local browser checks cover actual HTTP/TCP create/preview/apply/readback, cookie separation, hide/restore/Escape/keyboard movement,24 theme/locale settings combinations and a narrow viewport. Full automated browser/screenreader/200%/reduced-motion and all language/error/async state combinations remain explicit work, not claimed as CI passed.

## Verified upstream TLS and WebSocket gates

Ordinary quality checks now execute the real loopback TLS trust/name/expiry/private-PEM rejection, HTTPS restoration, WebSocket echo, reserved-cookie isolation, Origin/key/accept rejection, unsolicited101 rejection, lifetime/disable/retarget close, pending-handshake versus reconfiguration races, concurrent attach/close and HTTPS+WebSocket restart contracts. Weekly20 repetitions include these same tests. Pure frontend payload tests verify hidden protocol drafts are preserved but never submitted as unrelated TLS/WS policy. All new message keys participate in six-language parity and four-theme baseline checks. The background browser TLS+WS chain was observed locally; an automated CI browser suite remains pending. No remote workflow has run.

## Managed static-site gates

Ordinary and repeated core suites now include managed-root identifiers, no arbitrary paths, root/file/directory symlink rejection, hard-link/nonregular/dot/private-extension rejection, descriptor identity replacement regression, snapshot digest approval/execute/restart conflicts, immutable runtime bytes, stop/restart, encoded traversal/backslash/percent/NUL/colon rejection, strict Host, GET/HEAD, ETag304, bounded single ranges, no directory listing, file/count/total/depth/configured-site limits and viewer rejection. Frontend payload tests omit hidden proxy/TLS/WS fields and never trust the browser to supply content identity. Remote native/CI browser execution remains unverified. Windows binaries compile but static-site runtime explicitly fails closed pending a qualified file-boundary adapter.

## UDP association gates

Ordinary owned-core tests and weekly20 repetitions include no UDP bind/datagram during preview, owner/cancellation/idempotency boundaries, explicit normalized approval defaults, fixed literal target, empty/exact8KiB datagrams, reply-side and outbound oversize rejection, independent connected sockets for clients, non-target sender rejection, idle/session/global caps, published-session retirement regression,20-client concurrent traffic/close, occupied bind failure, actual restart, absent-target recovery and fatal-listener health/approved-reapply recovery. The global128 budget is shared with accepted TCP/HTTP connections; UDP closing sockets retain admission until actual close. GUI payload stripping, TypeScript and six-language parity are included. Browser configuration plus real UDP client traffic is locally observed; a hosted browser suite and native non-Mac execution remain pending.

## Scoped audit and export gates

Ordinary source/race gates and weekly20 repeats include stable encrypted current/next-page cursor replay, scope/session/filter/expiry/restart binding, exact subject bytes, frozen legacy attribution under new configuration, public-state/MCP scope bypass prevention, write-scope revocation, allowlisted projections, synthetic secret/header/private-key/Markdown/formula markers, supported locales and query capacity/concurrency limits. Frontend pager tests cover committed versus draft filters, failed-page preservation, stale successes and stale401 after a new login. Local browser evidence includes25/5 pagination under append, same-page actual Markdown download, filtering, keyboard/error/empty states and a French narrow viewport. Hosted browser/AX execution and full retention/raw-log modules remain pending; no remote CI run is claimed.

## M09 offline IP database gates

PR/push quality includes official-maker synthetic IPv4/IPv6 XDB fixtures, hostile vector/segment/data validation, scoped literal-only lookup, expiry/cancel/version conflicts, private blob symlink/hardlink/quota boundaries, concurrent reads, idempotency and all three ambiguous persistence phases. The weekly Linux/macOS jobs include the repeated race suite and a bounded 20-second/two-worker XDB fuzz run. The ordinary PR job runs fuzz corpus seeds through go test without a fuzz campaign. No actual licensed geolocation dataset is fetched in CI.

The official parser is an exact pseudo-version in go.mod/go.sum, not a floating branch. Review upstream release/advisory/license changes before advancing the commit, retain hostile-file regressions and regenerate only synthetic fixtures with recorded maker provenance. The candidate verifier now requires the XDB library in the binary SBOM at the pinned revision, and the elected MIT notice in all four archives. Existing minimum permissions, fixed Actions, no cache/PR-to-release secret path and release approval boundaries are unchanged. These files and equivalent local commands have been tested; no GitHub run has occurred.

## M09 ordered reads and historical restore

Existing PR gates now exercise persistent per-family priorities (including disabled duplicates and0 legacy behavior), frozen lookup version/trace, complete object scopes and failed-primary behavior. Historical restore tests cover selected snapshot/current base binding, blob mutation/missing data, unrelated-current-config preservation, priority collisions, operation-aware idempotency, cancellation/expiry/revoked scope and all before/after state-save uncertainties. Public job-operation projection stays allowlisted. Frontend tests cover same-object/ambiguous history filtering and asynchronous preview version binding. The existing weekly repeated suite and bounded fuzz job include these tests without adding a per-PR expensive matrix.

M05 checkpoint87f1948: ordinary check.sh automatically includes strict public-PEM, all-chain time, chain/hostname and authenticated no-mutation HTTP tests. Extended CI adds a separate bounded20s/two-worker certificate fuzz run. Local final gate106 Go Test functions plus seeds/19frontend passed; final10s certificate fuzz335356 executions and pinned govulncheck0. These workflows have still not run on GitHub.

M05 inventory checkpoint22ba495/7eeb623:115 native Go Test functions plus seeds/24frontend pass; capacity admission is tested before all3 durable phases, alongside true I/O fencing, concurrent/session/object approvals, repeated/restored content and strict API contracts. Native GUI/transport-fault coverage is recorded separately in evidence/certificate-inventory.md, not represented as a hosted browser CI job. Existing unconditional check.sh and bounded scheduled certificate fuzz cover the additions; no remote workflow run or new permission is implied.

Public-export checkpoint2356740/1ffa33b: ordinary gates include snapshot-bound public export, strict attachment/session-expiry and bounded client digest/Blob-lifecycle tests;119 native Go Test functions plus seeds/27frontend pass,20 repeated concurrent exports pass. No new dependency or privileged workflow is required. Actual downloads/pre-import inspection and the shared audit export browser check are local evidence in certificate-export.md, not claimed hosted CI.


Public DER checkpoint: ordinary check.sh now includes strict single-DER normalization, original-versus-PEM identity, object/session/approval/cancel/restart/export and explicit base64 HTTP contracts;123 native tests plus seeds/30 frontend pass. Existing scheduled FuzzCertificateInspection also exercises binary cert/key seeds and canonical DER identity without a new expensive job. All-six-locale error messages cover both encodings/limits. Actual fresh-session chooser, real download and restart proof remain local evidence/public-der.md; no hosted CI/platform runtime claim.

DDNS fixture gates now run in ordinary core/server race tests and frontend model tests: passive zero-I/O save/restart, approval/session/object/version/cancel binding, exact-once POST, independent receipt plus record readback, unknown/restart/old-approval fencing, durable-save faults, transport bounds and no redirect/proxy/credential forwarding. The opt-in scripts/ddns-fixture harness is local/manual only; GitHub does not claim CUA browser execution or real-provider compatibility. No credentials or external DNS are needed by these tests.


Account entry regression is included from its first stage: scripts/check.sh runs the actual native account/me authorization/expiry/revocation/concurrent-logout tests under race and web tests account-model/session-read-gate through the existing glob. Browser evidence is docs/evidence/account-entry.md; manual browser checks are not misrepresented as a GitHub run. Complete multiaccount/session/recovery gates must accompany their later implementation.

The internal password primitive is included by the same internal/... race/vet and source-scanning glob. Official x/crypto v0.58.0, x/text v0.43.0 and indirect x/sys v0.49.0 are fixed in go.mod/go.sum and verified using Go's checksum mechanism. Source scan finds0 reachable/imported-package vulnerabilities; x/crypto has module-only GO-2026-5932 for its unused, unmaintained OpenPGP subtree, all versions/no known fix. Do not call that an entirely clean module scan or suppress the advisory. scripts/check.sh explicitly refuses any dependency on that subtree, and normal govulncheck still runs. Updating these dependencies requires the same scan, verifier parser/failure/race tests and a fresh cost benchmark; a later parameter version needs explicit migration rather than parsing arbitrary costs.

The compile-only matrix now also compiles the internal identity test binary for linux/darwin/windows × amd64/arm64. That checks platform-selected crypto dependencies without running a foreign binary; it is not platform runtime or Windows ACL verification. Runtime jobs remain separately reported.

Identity state regressions now include canonical private codec/root envelope, durable marker and preflight capacity, last-owner CAS/tombstones, public exclusion, live epoch/authVersion/ACL, bootstrap rejection, identity-bound approval invalidation and revoke-during-DDNS-verification. Resource-budget-before-auth-lock regression prevents unbounded read queues. Core schema3 imports identity modules into actual binary inventory; package.sh and verify-packages.py now retain/check all three Go BSD notices. Four local candidate-identity-state archives and platform-specific linked-module SBOMs verified; no remote release or native Windows account/ACL result implied.

## Enrolled account login gates

The same ordinary quality/race gate now includes private enrolled-password verification, generic failures, strict login JSON, bounded source/account/global attempts, login-intent expiry/capacity/latest-version and logout invalidation, live authority recheck, current actual identity, opaque session/owner projection and X-Happy-Session cookie-switch rejection. HTTP and WebSocket regressions strip both management cookies and the correlation header from upstream traffic. Frontend unit gates cover session-owned resets, stale callbacks, receipt ownership and queued authentication cancellation; source-key parity includes the login failure/unsupported-browser states. Local background-browser verification is separate evidence, not an automated remote browser job. GUI authentication currently requires Web Locks on its local secure context; native API cookie jars must serialize their mode/login/logout sequence. Full enrollment, persistent sessions/revocation management, account-write approval and recovery remain future gates.

### Own-profile checkpoint

The ordinary check.sh glob now covers the own-profile reducer, sealed reauthentication proof, bound preview/cancel/execute/read API, one-save identity/job/audit receipt, scoped viewer reads, revocation and ambiguous persistence. Shared UI review and delayed identity-version preview tests are included. Final local198 Go test functions/47frontend pass; six application/identity-test compile targets and four unsigned packages are compile/package evidence only. No workflow ran on GitHub. Full account administration, enrollment and recovery remain pending.

### Account access administration checkpoint

The ordinary check.sh globs now cover owner-only account listing, exact access preview/cancel/execute, full-metadata binding, concurrent last-owner preservation, post-change session rejection and ambiguous-save recovery. Review regressions cover maximum identity metadata, demoted-receipt ACL and deleted-record exclusion. Full native race suite206 Test functions passed; final UI51tests/format/lint/typecheck/build passed separately after capability-aware route fallback. Six-target compilation and four unsigned candidate packages remain local evidence only, not native cross-platform acceptance. No remote workflow ran.

### Credential-write checkpoint

Ordinary check.sh covers explicit policy/private verifier/reserved-ID primitives, strict JSON Unicode, actor reauthentication and post-hash authority checks, atomic create/password receipts, logout/old-password rejection and before/post-rename recovery. Current full native suite222 Test functions and54frontend tests pass. Extended CI still runs the full suite once, then repeats six exact account approval/recovery/revocation regressions10times instead of repeating every slow network timeout20times; this bounds weekly cost while keeping full coverage. Protected new-credential GUI submission remains a manual acceptance item, not falsely automated in CI. No remote workflow execution or release occurred.

Account service-scope checkpoint: ordinary check.sh includes227native/55frontend cases. Extended CI adds actual mixed scope/demotion concurrency and before/after-rename scope recovery to the bounded10-repeat critical group. Local full gate, six compile targets and four unsigned candidates pass; remote CI/native foreign-platform runtime is still unverified.

Account session checkpoint: ordinary check.sh now runs236native/58frontend; extended weekly/manual critical group adds simultaneous revoke, unknown/restart and login-spanning-revoke (eleven selected tests,10 repetitions). Full local race gate and the exact extended command pass, as do six compile targets, four unsigned candidates/SBOM/checksums and pinned scans. Remote workflow/native non-Mac runtime remains unverified.

## Offline identity lifecycle gates

PR/push check.sh now exercises private local custody, strict input, one-use/expiry/concurrent initialization, actual owner recovery/epoch invalidation, journal startup fencing, corruption/source mismatch/capacity and repeated interrupted resume. Darwin actual ACL checks run in the macOS extended matrix; Linux adapter has only local cross-compilation evidence until the remote native job runs. Unsupported Windows local lifecycle fails closed, without claiming the full platform.

The weekly/manual extended matrix adds six exact local identity concurrency/interruption/cancellation cases to the existing11 critical races (17 total) and executes scripts/check-local-identity-terminal.py against a native locally built binary. That stdlib harness creates its own controlling pseudo-terminal and disposable synthetic private data, tests cancel/initialize/recover and cleanup, and accepts no real identity/input path. It does not access a user terminal, use an auto-confirm product flag or automate browser new credentials. Normal exec without a controlling terminal must fail before custody/secret reads. No GitHub workflow execution is claimed here.

Selective-session qualification adds process-local grant incarnation/lifetime/admission, exact single and self-other-set preview/commit, operation-family ingress, immutable scope receipts and pre/post-save uncertainty tests to the ordinary core/server glob. Extended10repeat coverage additionally includes grant-retirement IPDB buffer reclamation, same-session-text approval isolation, changed other-set post-reauth/execute, unknown-save/reopen/fresh-receipt semantics and multi-cookie single/others/ALL HTTP boundaries. Current-password refresh clearing is exercised against the actual synthetic browser component; it is not misrepresented as a GitHub browser run. No workflow has been pushed/run remotely.


## Offline read-only recovery inspection gates

Ordinary check.sh discovers the new core and CLI regression tests, including actual binary empty/equals-empty/conflicting lifecycle flags and no created directory/bootstrap/listener. Extended CI now separately repeats all TestRecoveryInspection cases10times (core plus cmd) with synthetic private files/test-owned occupied loopback ports; this detects read mutation, unsafe paths, malformed candidate/legacy identity smuggling, source changes and resource admission. The local exact repeat command is recorded in evidence/recovery-inspection.md. No browser or restoration result is implied; no GitHub workflow has run remotely.


## Recovery authorization correction and containment

The earlier local lifecycle success/replay fixtures assumed OS/TTY custody as recovery authority. That contract is superseded: actual CLI/core recover/resume now refuse without independent proof. The controlling-PTY harness still confirms first initialize/cancel, and now asserts recover/resume refusal with an actual available terminal and unchanged artifacts. Three weekly exact test names are replaced by forged-canonical-journal denial, interrupted-initialize fencing and repeated denied-resume evidence preservation; a separate ten-repeat CLI/core refusal and Execute fence group is added. Ordinary tests compile/render the actual Vue guide across6locales×3authmodes, without protected browser credential submission. Fresh full/matrix/actionlint results will be recorded in evidence/recovery-containment.md; no remote workflow run is claimed.

Closure: independent review found no actionable issue. Fresh full gate302native Test functions/4fuzz seed targets/61frontend, critical10repeat core47.391s/cmd1.148s, actual controlling-PTY refusal, six compile targets, actionlint and pinned source scanner passed locally. Details and exact scope in evidence/recovery-containment.md; no full recovery or remote CI claim.


## 独立恢复证明验证层

普通check.sh自动覆盖internal/recoveryauth的真实Ed25519合成证明、严格有界解码、未配置拒绝、原子保留/重放/回拨/撤销/重启与不确定持久结果。每周/manual扩展另跑4类关键竞态10次及私有证明codec的10秒双worker fuzz。没有真实恢复提供方、持久登记、实际账户恢复或用户凭据；无GitHub远端执行声明。

编译矩阵现同时为internal/recoveryauth生成六目标测试二进制，只有编译证据，不能称外平台运行通过。


## Docker deployment preview gate

Existing6-target compilation and runtime checks remain. PR/manualCI adds a dependent nativeUbuntuamd64 Docker build+no-network private-file regressions+actual Compose initialization/recreate/health fixture. Weekly/manualextended separately cross-builds bothamd64/arm64 without foreign-runtime claims. Docker frontend uses digest-pinnedNode24LTS build-only and runtime has noNode; host CI version remains independently pinned. No publish job/registry credential/socket mounting or untrusted-PR release path. Local arm64 native and amd64 emulated fixtures passed; GitHub nativeamd64/extendedjobs are not yet run remotely. See evidence/docker/README.md.


## Controlled business-network gates

Ordinary core tests now cover private literal/CIDR validation, enrolled unrestricted owner and immutable deployment capability, management port/chains/prefix reservation, management socket source+destination admission, no-contact preview, stop-first changes, single-use failure approval, and unknown-intent/restart refusal. Frontend tests cover detached hidden-policy payloads and exact error-field recovery across all six keyed locales; real browser evidence covers24 preferences, narrow/Tab and cancel focus. Native OS popup selection remains manual, not a hosted CI claim.

PR/manual Docker job compiles an isolated Linux peer and runs the actual internal network success/denial/management-forged-Host/stop/restart lifecycle. The opt-in example is separate; original Compose remains byte-identical to v0; the new Dockerfile runtime is digest-pinned Debian13. Weekly/manual AMD64 image scanning uses official Trivy0.74.0 pinned by multiarch digest, public DB download without product archive mounted, then an image-local network-none offline scan with no socket/host install/telemetry. Reports retain **all** severities; only scanner-reported fixable High/Critical cause this automated scan step to fail. Zero exit does not mean zero findings or release approval. The raw JSON is retained for14days with the existing pinned official upload-artifact action. No new release/deploy/push permission exists.

Historical checkpoint before recovery (superseded by the current closure below): local OS report had223 findings, including48High/1Critical and one fixableUnknown tzdata advisory; independent impact/upgrade triage remains required. New npm advisory GHSA-g3hv-75wg-m249 produces13moderate development-chain findings; production audit0. Existing --audit-level=high gate passes its configured threshold but must not be described as a clean full dependency audit. Do not apply npm audit fix --force (suggested ESLint4 downgrade) without compatible tool migration verification. Hosted workflows remain unrun. Exact commands/limits: evidence/business-network/README.md.


## 2026-11-01 Docker恢复与安全修补闭环

在独立Happy-business-network完成有界修补：ESLint10兼容迁移与minimatch11.0.1约束，完整npm审计0（仅本次npm范围），77前端测试及Docker Node24普通Vite构建通过。官方固定Debian13运行底座已替换12；完整git归档解压Dockerfile源码构建通过，不再是替换预编译二进制的派生验证。ARM64实际初始化/登录、健康检查、私有卷、重建持久化、旧会话拒绝、跨容器TCP/HTTP/UDP与管理网络隔离、私有文件/冷备份均通过。新版AMD64原生/模拟运行本轮未测；此前版本结果不移用。

新镜像341210fb…的官方离线rootfs OS包扫描164项：Critical0/High43/Medium60/Low60/Unknown1；不是旧镜像223项，也不是镜像配置或归档扫描。剩余43High均未列当前可安装修复，按8个公告分组和组件前提保留开放；未据可达性评估删除CVE。详细证据与原始报告见[evidence/business-network/risk-review.md](evidence/business-network/risk-review.md)。Go原门禁仍按原范围保留，无全依赖清零声明。

源码构建阻塞已通过将既有锁定官方摘要导入引擎缓存恢复，无重启。镜像tar导出仍超时，故只交本地build源码，不交预构建tar。旧扫描器已删除；3个旧隔离peer e12831cd0138/eb4bc54781ca/b82996164894仍Running/unhealthy，清理超时、结果已检查，未重复不确定删除。OrbStack维护若需重启会影响仍healthy的MySQL和Redis，尚未批准或执行。新成功验收资源已删除；无宿主网络变更、真实账号操作或远端发布。旧v0交付可追溯；27模块仍0完整/8部分/19计划，其他平台与CI保留。


## 2026-11-01 私网HTTPS/WebSocket与AMD64资格阶段

已补齐私网策略与现有HTTPS上游/WebSocket组合的真实容器回归：不受信任/错名/过期证书拒绝，预览不联系目标，失败作业同key回执和新key批准失效，无来源/Origin绕过，管理秘密过滤，实际帧、独立到期与停用、重启。独审发现2秒停用可能混入自然到期及分段HTTP探针不足，已强化到30秒停用与真实分段响应RED→GREEN，ARM64原生与AMD64模拟最终完整链路均通过、自有新资源均清理。Go race完整命令通过（部分包缓存），vet/actionlint与Python回归通过；前端和四主题六语结构未改，保持既有77测试/真实浏览器证据，不冒称新视觉验收。

AMD64采用经SHA256证明属于原锁定官方索引的平台子manifest，跨构建并模拟运行；原始多架构索引在本机classic库出现180秒元数据超时及cannot overwrite digest，默认Dockerfile不变。不是原生x86/NAS或AMD64 OS扫描。ARM64原164项OS包报告和43High继续开放，不重复扫描寻零。

显式127.0.0.1业务端口映射已真实创建，但未形成到批准私网监听的可用通路，不能算功能完成；没有放宽管理prefix/source策略。下一阶段需独立受限入口适配或明确入口profile的正向设计/实现。三旧D-statepeer和MySQL/Redis均未操作，无重启/公网/真实账号动作。详见[evidence/private-secure/README.md](evidence/private-secure/README.md)。27模块仍0完整/8部分/19计划，所有其他平台范围保留。


## 入口profile阶段的CI工具链对齐

.node-version现固定24.22.2，与已经锁定的官方Docker Node24构建镜像内实际node --version相同；保留已验证LTS，不更改宿主全局Node/PATH或安装工具。原25.6.1属于已EOL分支，依据[Node官方生命周期](https://nodejs.org/en/about/previous-releases)不再作为CI基线。前端最终门禁在相同固定Docker工具链执行。新增固定入口profile变异/运行时预检、活跃双帧fixture回归与真实宿主127链；定期矩阵分别构建主镜像与可选HAProxy组件，OS报告分开，不能将OS包扫描称为自编译C程序CVE覆盖。GitHub远端仍未运行。


## 2026-11-01 受限宿主回环入口已可用

新增可选官方HAProxy3.4.7 LTS固定TCP适配器，默认Compose和Happy管理/类型化审批保持原有配置。入口仅发布宿主127，采用单独传输网到Happy已批准监听；逐新桥关闭来源伪装，禁止把其他来源折叠为管理网网关。当前ARM64原生隔离实际通过宿主TCP、HTTP→验证HTTPS与WebSocket；未批准/取消/非法Host/Origin/CONNECT/绝对URL拒绝，三管理接口拒绝，管理秘密过滤、独立到期/停用、旧批准重启失效与Happy/适配器重启后同等拒绝。不是通用后端防火墙或用户身份认证，不推广到其他返回路由/多网后端。

独审两项修复已RED→GREEN并最终全链通过：固定profile预检拒绝扩权、替代镜像/构建上下文和Happy高风险覆盖；停用前多帧证明活跃，fixture60秒/Happy30秒/client15秒，总停用证明小于8秒，排除自然关闭假绿。完整fresh Go race331函数/5fuzz种子及独立fixture回归、配置变异30项与语法门禁通过；四主题六语UI无改动，保留既有真实浏览器证据。

新适配器ARM64官方离线rootfs OS包扫描识别24个Alpine包，当前命中0；不覆盖自编译HAProxy C程序、镜像配置、AMD64或未来数据库。Happy主镜像原164项/43High继续开放。CI对齐实际已验证Docker Node24.22.2 LTS，未改全局Node；加入入口预检/实测、fixture及分组件矩阵与OS报告，远端未执行。当前仍无公网/下游HTTPS/ACME/通用UDP发布或原生NAS资格。完整27模块仍0完整/8部分/19计划，其他平台未取消。证据见[evidence/loopback-ingress/README.md](evidence/loopback-ingress/README.md)，用户步骤见[loopback-ingress.md](loopback-ingress.md)。


## Shared HTTP rules gate

The existing native Go race gate now includes shared-listener matching/conflicts, per-rule socket-source ACL, independent stream cancellation, storage uncertainty, restart, management chains and concurrent listener failure/staging tests. The existing PR/manual Docker job executes the extended owned host127 ingress test: two separately approved business Hosts share a listener and mapping, sibling WebSocket stop preserves the other rule, stopped reservations survive restart. It compiles its synthetic Linux peer from source each run; stale local fixture binaries are not valid evidence.

`check-shared-http-browser.cjs` is a local real-browser regression against the synthetic enrolled `layout-browser-fixture.go`, requiring externally provided Playwright/Chromium paths as in existing browser checks. It covers copy/new/load, duplicate match rejection, cancel focus, unknown receipt single execution and saved-ID locking,24 theme/locale combinations and390px keyboard flow. It is not claimed to run remotely in GitHub; CI browser provisioning remains an explicit infrastructure follow-up. Actions pinning/minimum permissions and platform compile-vs-runtime boundaries are unchanged. No remote workflow run, package publication or credential setup was performed.


## Fixed redirect coverage

Native Go race gate now covers sealed fixed URL/status/query, URI encoding, five actual response statuses, management cookie-host/port/net/chain separation, credential/body/empty-header and automatic-client refusal, shared rule cancellation/publication/restoration/unknown writes. Existing Docker PR/manual job invokes business_network_redirect_check: actual private cancel/approve with no destination TCP preflight, one explicit client-follow connection, denied source, stop/re-enable and restart. Host127 ingress helper also verifies same-socket redirect Location/no server contact/credential refusal/stopped503 with proxy sibling preserved. This is no public deployment.

Local check-http-redirect-browser requires the existing external Playwright/Chromium paths and opt-in synthetic layout fixture localhost realm. This differs from target127 and demonstrates cookie-free actual browser automatic follow without changing OS hosts/DNS/accounts. It tests action URL/query errors, hidden proxy fields, pending/unknown/no replay, saved identifier, drop/preserve/status/stop/reset,24preferences, Tab/Shift+Tab URL→path mode→status→query traversal at390px; native popup/Arrow selection remains manual (bare HTML also fails to commit in current macOS headless runtime; opt-in HAPPY_NATIVE_SELECT_KEYBOARD=1 preserves that qualification assertion). Remote browser provisioning remains pending; no remote GitHub execution is claimed. Default production127 management intentionally rejects127 redirect destinations. Arbitrary domains/templates/URL-jump parity remain backlog.


## Controlled redirect paths

Native race includes terminal-token grammar, structured-origin invariants, escaped fixed prefix/Unicode/root/trailing/query behavior,8192/8193-byte output limits, summary redaction, sealed digest/live-stop/restart. Existing Docker helper now follows Unicode request paths into an image-local peer echo endpoint and compares exact escaped path/fixed query; valid-source malformed separators/percent/dot paths must yield400 and no target connection. Host127 ingress independently requires exact expanded Location and malformed-path400/noLocation. No new ports, services or runner grants.

Local check-redirect-path-browser reuses the canonical redirect browser with path variant: both tokens, malformed URL selector rollback, root/Unicode/encoded-path denial, exact fixed origin/query, original-job unknown handling, copy/reset,24preferences and narrow Tab traversal. Original fixed mode remains a separate regression. Native Arrow selection remains explicit manual/opt-in; this stage does not claim remote browser or GitHub runs.

## Internal synthetic signer pairing

Existing whole-core/server race jobs automatically include signer_pair_test.go and signer_pair_boundary_test.go: actual challenge verification, enrolled authority revocation, reference lifecycle, resource/cleanup failures and absence of HTTP secret/TLS activation routes. No provider fixture or private test key is compiled into the product image, and no new runner secret, service, port or approval grant is needed. This internal API has no GUI/MCP/HTTP entrypoint; existing browser/Docker jobs remain regression coverage, not production signer/TLS qualification. Remote workflow execution remains unverified locally.

## Synthetic signer-reference transactions

Existing whole-core/server jobs include signer_reference tests without new runner secrets, callbacks, services or permissions. They verify explicit approval, session/config/all-sibling/anchor binding, atomic synthetic CAS, cancellation/expiry, unknown/no replay, exact metadata-only reconciliation and absent public endpoints. In-memory fixture publication is not production durable custody or restart-safe recovery. Existing browser/Docker checks are unchanged product regressions; no new GUI entrypoint or remote CI run is implied.

## Synthetic journal qualification

Whole-core/server race includes independently authenticated canonical journal storage,9intent+9terminal filesystem fault boundaries, exact metadata-only reconciliation, aliasing/verifier/opaque diagnostics, expiry/revocation and recovery-only attach races. Seven owned child processes are deliberately SIGKILLed and reopened on private temporary state, never on real services. Authenticator/signer seeds use anonymous stdin only; no workflow credential/service/volume is added. Mac/Linux custody fixtures run only on supported platforms; Windows/other-platform journal fixture tests explicitly skip and do not constitute runtime qualification. Existing compile matrix remains, with local additional Windowsamd64/Linuxarm64 core-test compile evidence separate from actual execution. No new remote workflow run, production provider or Linux/NAS/hardware-powerloss certification is claimed. Existing public browser/Docker smoke is regression only.

## Shared TLS model (not TLS wire qualification)

Whole core/server tests include purpose separation/all-sibling DNS coverage, journal/approval/revision/authority gates, synthetic candidate+coordinator one-shot atomic swap, fake concurrent reader retention/drain, rejected update/rollback/revocation/close, late/double callbacks, unknown/fence and cleanup isolation.128borrow/64lifetime model caps are test-contract bounds, not final product limits. No socket or crypto/tls config is added by this model and public TLS routes remain absent. Existing public browser/Docker tests are regressions only, not frontend TLS encryption/trust/WSS qualification. Existing six-target compile/remoteCI/platform distinctions remain unchanged; no runner secret/network permission/action change.

## Actual in-memory TLS protocol

Whole-core tests now perform actual crypto/tls over internally constructed net.Pipe only:6leaf-algorithm/version combinations, binary0..65536byte exchanges, explicitNewCertPool/noOSroots/noInsecureSkipVerify, DER/SPKI/signerpin, negative trust/identity/time/provider/SNI/version, queueddeadline, actual signing cancel/deadline, rotation/revocation and join-before-release (including gatewayclose). New adapter never accepts externalnet.Conn or starts listener. Fixture credentials/roots/signers are generated in process only; unsupported custody-platform fixtures skip and do not constitute runtime qualification. No runner secret/network service/mount is added. Existing browser/Docker tests remain public app regression, not frontend/browser productionTLS qualification.

## M08 opt-in Web access metadata

Ordinary check.sh automatically includes real HTTP/streaming/WS capture, raw URL/query/host/IP/header/body omission, object-scoped filter/paging, policy approvals and idempotency, bounded queue/rotation/time retention, corruption/unsafe custody/uncertain persistence and restart receipts. Scheduled Linux/macOS race repeats cover TestAccessLog ten times. Windows access-log custody remains fail-closed until native ACL support is qualified; cross compilation is not runtime proof. The local script scripts/check-access-log-browser.cjs covers real synthetic requests, owner/viewer, approval/cancel/focus, pagination, empty/filter, retention, lost receipt/session renewal, disabled collection,24theme/locale combinations and restart; hosted browser execution is not claimed. No real browsing data or production settings are used.

## M06 typed built-in scheduler

PR/push ordinary gates include strict timing/DST gaps and folds, non-hour zones/long gaps/backwards clock, actual passive snapshot, expired/revoked grants, claims/overlap/quota/timeout/cancel/close, unknown writes/receipts/restart-no-replay, malformed private snapshots and running-intent retention, role/object API boundaries and six-locale frontend models/SSR. Weekly Linux/macOS executes TestSchedule10race repeats; includes bounded actual5second timeout checks, no arbitrary shell/production task creation. Windows snapshot custody stays fail-closed pending actual native ACL support; compilation is not runtime qualification. Local check-scheduler-browser.cjs uses owned synthetic identity/services only and observes an actual10second built-in, no network probe, interval/daily UI, approvals/unknown session renewal/disable/restart/scoped reader/24preferences/focus. Hosted browser/CI execution not claimed.


M04 isolated STUN coverage: ordinary Go race includes passive startup, loopback-only endpoints, real UDP IPv4/IPv6, bounded transaction/loss/timeout/cancellation, one-shot approvals, durable intent/fault/restart, object ACL and safe projection. Extended runs repeat those tests10times and fuzz the bounded packet decoder10seconds with2workers. Docker lifecycle uses a disposable peer sharing only the owned Happy container network namespace, UDP127.0.0.1 without extra published ports; it verifies actual Binding bytes and idempotent receipts and checks passive state after restart. This is not external STUN, real NAT qualification or native platform acceptance. No remote workflow run is claimed.

## M02 actual frontend HTTPS/WSS

Whole-core/server gates include actual shared TLS, trust/name rejection, encrypted WSS Origin, staged-material ACL/strict JSON, service/port encryption retention, canceled/duplicate/concurrent approval, all three persistence-save before/after faults, restart locked/no replay, late approval/candidate expiry and confirmed-policy preservation. TLS1.3 cache rotation now explicitly forbids ticket resumption bypass; short-term listener tickets are disabled. Superseded sealed entries retire after bounded handshake grace, not full certificate lifetime; no persistent custody is claimed.

The ordinary Docker lifecycle now invokes business_network_frontend_tls_check in its own internal network: native product HTTPS/WSS with synthetic one-hour keys in private child/API pipes, public inventory, explicit per-listener approval, source denial, mismatch/rotation/idempotence/cancel/stop/restart lock/fresh import. No additional host business port, secret, root trust, service or mount is introduced. Weekly TestFrontend repeats5times; previous platform/OS scan and remote-workflow qualification limits remain. Local check-frontend-tls-browser covers the real same workflow, actual browser WSS and original readback after a lost execute response,24preferences and narrow keyboard behavior; it pins only owned synthetic SPKIs, never installs roots. It is not yet a hosted browser job.

## M02 explicit SNI certificate groups

Existing ordinary native jobs now cover Schema5 atomic listener groups, exact complete host coverage, legacy-edit refusal, nested JSON aliases, real two-certificate selection including overlapping SANs, unknown/empty SNI and SNI/HTTP-Host fronting denial, all durable fault windows and known material expiry preserving the entire old group. Existing frontend jobs cover detached complete-set approvals and recovered-receipt listener ownership. Weekly TestFrontend repeats include these tests without another job or permission.

The existing owned Docker frontend-TLS helper now also verifies two actual HTTPS/WSS identities, no-contact source/SNI/fronting denial, atomic replacement, complete stop/restart lock and fresh pair import. No extra published host port, mount, credential, system trust or provider is added. Local browser harness uses HAPPY_FRONTEND_SNI=1 for the full multi-set lifecycle and default mode for legacy compatibility; actual browser execution remains local, not a hosted CI claim. Four themes/six keyed languages retain existing shared controls and approval owners. No NAS/router/native-x86/Windows runtime qualification is inferred from the unchanged six-target compile matrix.

## M02 explicit same-port HTTP/HTTPS

Existing ordinary and weekly TestFrontend gates include Schema6 complete plaintext-domain permission, legacy omission refusal, live keepalive revocation, both-protocol closure for all uncertain writes/restart, bounded parallel protocol classification/fragmentation/malformed TLS/5second no-byte timeout/joined cleanup, and prior SNI/HTTPS regressions. Existing frontend gates include detached complete transport reviews and receipt ownership, plus status refresh after another module unblocks. Existing Docker lifecycle now also exercises actual HTTP/WS and verifying HTTPS/WSS on the same internal listener, explicit domain changes/revoke/source/malformed denial, slow-peer timeout, real restart/fresh import/stop. No extra host port, privileged worker, mount, runner secret or job is added. Local HAPPY_FRONTEND_MIXED=1 browser coverage is not represented as hosted CI; native NAS/router/runtime qualification and image OS advisories remain separate.


M02 upgrade checkpoint: ordinary full-core/server tests include Schema7 exact-domain RedirectHosts and typed path policy, strict nested Spec decoding, aliases/legacy omission, unknown writes/reopen, credential/body/path denial and short-cert expiry. Frontend suite includes detached policy/review and actual mounted failed-receipt authoritative-read/retry. Local browser mode HAPPY_FRONTEND_UPGRADE=1 extends the same SNI/mixed helper with native controls,24preferences, actual HTTP308-to-HTTPS, query/port/path and path-deny/drop/stop. The existing clean-source Docker lifecycle helper adds same internal-network upgrade and Schema7 restart/expiry checks without a host publication, new credential, mount or runner permission. Remote workflow execution and OS image rescanning remain unqualified.


M02 IDNA checkpoint: exact new-input IDNA profile uses pinned x/net0.62.0/x/text0.43.0. Ordinary core tests now include canonical preview/digest, equivalent conflict, real cert/SNI/Host308-to-HTTPS, duplicate normalized lists, management/target denial, unchanged legacy ACE stop/no-clone and Schema7 restart without domain migration. Frontend includes advisory/canonical list tests and original-draft versus authoritative review. Local HAPPY_FRONTEND_DOMAIN=1 browser extends all previous SNI/mixed/upgrade flows with actual U-label UI/certificate coverage/wrong cert/equivalent conflict/wildcard refusal/SNI/HTTPS/WSS/stop/restart24preferences. Owned Docker helper adds an internal18110 listener only, no new host mapping/mount/secret; real IDNA deployment phase remains required before qualification. Native NAS/router runtime and remote CI not inferred from compile or container.

Final review extends only the existing weekly frontend5-repeat filter to TestDomain; ordinary full suite already includes it. All TLS host input is sent raw for server IDNA authority, browser estimate is only binding/UI. Plan canonical/legacy metadata is ephemeral; no new stored schema/mount/service/runner permission. Actual remote CI remains unrun.

Wildcard M02 extends the existing scheduled repeated frontend race group with `TestWildcard` (no new job/permissions/matrix). Native all-suite and clean-source Docker still run all frontend tests. Exact-vs-pattern identity, expression permission, route-generation cancellation and Schema8 unknown/restart tests supplement real synthetic GUI/internal-network lifecycle; they do not qualify production trust, arbitrary ingress, native NAS/router or remote CI execution.

M02 backend DNS adds `TestBackendDNS` to the existing scheduled repeated race group, no new permissions/matrix/job. Own real UDP DNS/parser, immutable pin/TTL/lifetime/unknown tests, actual GUI and separate fresh-state internal Docker DNS scenario supplement full regression. `--backend-dns-only` prevents unrelated lifecycle snapshot accumulation from being "fixed" by raising production limits; full old M02 Docker regression still runs separately on the same final image. All DNS responders/backends synthetic and explicit; no OS/external resolver or public probe. Native NAS/router qualification remains distinct from18+2compile.

CNAME/TCP shares TestBackendDNS repeated-race gate: real owned UDP/TCP, fragmented framing, alias-only rebinding, terminal negative TTL and cancellation. Updated existing GUI and fresh-DNS Docker helper cover actual alias review/original-name TLS/recovery; no extra CI privileges. Fixture UDP/TCP test command: `sh scripts/go.sh test -race scripts/business-network-fixture.go scripts/business-network-fixture_test.go`.

M02IPv6backend repeats TestBackendDNS and TestBackendIPv6 under the existing scheduled race job, no added permissions/matrix. Native owned::1resolverUDP/TCP and targetTLS/no-implicit-fallback/state11, shuffled cross-packet chain tests are real sockets. Existing browser helper `HAPPY_BROWSER_BACKEND_IPV6=1` and Docker checker `--backend-ipv6-only` add isolated internalIPv6 qualification, separate from oldIPv4 regression. No hostIPv6/sysctl/router changes; unavailable execution must fail or be explicitly unqualified, never compiled-as-runtime.

## M02 IPv6 本地验证补记（2026-11-02）

新增取消/撤权预检与IPv6边界回归沿用现有race任务，前端151测试；扩展DNS/IPv6重复测试不扩大每提交平台矩阵。离线使用项目隔离Go1.27.3既有SDK完成18+2编译和模块校验，actionlint1.7.12从已缓存官方源码构建后校验（go-run离线启动器拒绝模块元信息查询的原日志保留）。Go公告读取与npm依赖树上传区分：Go固定公开库GET实际扫描0可达/0导入包另1未导入模块公告，npm外部审计因自动审批拒绝尚未运行。不能将本地命令或历史扫描冒称GitHub已通过；远端CI仍未执行。

On the Linux verification host, select a candidate by its intended target without transcribing the expected filename:

```sh
python3 -B scripts/verify-release-artifact.py ./SHA256SUMS --version VERSION \
  --target linux/arm64 --flavor systemd --file ./happy-native-VERSION-linux-arm64.tar.gz
```

Choose `linux/amd64`, `linux/arm64`, `darwin/amd64` or `darwin/arm64` explicitly; `systemd` is only a Linux package flavor, and `portable` is available for all four. Use the trusted expected version and corresponding `SHA256SUMS`, not values guessed from the downloaded filename. The same unsigned checksum result also requires the selected basename and complete manifest to match the generator for that explicit version, target and flavor. It detects neither the target device nor compatibility, and does not start or install anything.

### Optional offline frontend startup proof

From `web/`, using the existing pinned and installed frontend toolchain, run
`HAPPY_STARTUP_PROOF_FILE=/absolute/existing-private-dir/proof.json HAPPY_STARTUP_PROOF_LOCALE=zh-Hans npm run build -- --config vite.startup-proof.config.ts --outDir /absolute/existing-scratch-parent/dist`.
Use a disposable build directory: normal Vite output cleanup still applies.
Place the non-existing report file outside the served output and web source. The
ordinary config neither runs this reporting plugin nor emits this report.

The report counts unique emitted local module scripts/modulepreloads and
transitive static JS dependencies; JS reachable only through dynamic edges is
separate. It uses an emitted gzip sidecar only if decoding matches the
corresponding identity body. HTML-linked CSS and one selected locale JSON are
separate from the startup JS total. The report does not measure browser
requests, session-dependent execution, wall-clock performance, or stability.
Module ownership uses rendered Rollup lengths, not compressed attribution.
Recognized installed npm packages must match the package name and version at
the exact lock path; repository source and unresolved/virtual entries are
separate. This is not a license inventory or a runtime SBOM.
