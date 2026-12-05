# Happy · 大喜

如手头是下载的原生候选压缩包，请先打开[离线操作手册](docs/native-operator-guide.md)；Compose 安装使用独立源码安装包。

> **2026-11-17更新：** 当前完整分类见[27项功能状态](docs/current-state-20261117.md)：0完整／13部分／13计划／1 STUN冻结。M12为只读管理数据文件系统容量首纵切，M20为本机有界首纵切，均非发布完成；下文旧测试数字和11／15分类只属于其原阶段。

## 重建组合检查点 · 2026-11-14

当前功能源码是重新组合的 HTTP 固定文本与私有文件重命名，**不是找回历史最终 b9a450f**。当前27模块的功能、技术、已实现／剩余与质量结果统一见[当前项目进度与质量](docs/current-status.md)；组合来源、主状态 schema20 与文件独立格式边界见[重建说明](docs/evidence/functional-recombination-20261114.md)。精确 d9422dbf 源码的管理前端1487／1487、访客16／16及类型／lint／格式／构建检查已通过，后端选定1002项已全部终态：1001通过／1失败／0跳过，另199项明确排除；后续 DNS 测试隔离修正已通过局部竞态检查和独立审查，初始为待整合候选；现已与审查通过的文档在本地串行合并。功能回归资格仍绑定d942，测试修正资格单列，原跑次结果不改写。d942的真实 Go 构建与自有进程烟测通过，但不宣称完整门禁通过或具备发布资格。下方旧证据只代表其原日期和源码。该重建阶段的历史分类为全27模块0完整／11部分／15计划／1 STUN冻结，尚未推送、部署或发布。



Docker优先开发预览：完整部署、首次管理员、持久化、健康、升级/回滚及远程访问说明见[docs/docker.md](docs/docker.md)。在本目录本地构建，无已发布镜像，无默认密码：

```sh
docker compose build
docker compose up -d --wait
```

默认仅发布Docker主机127.0.0.1:16666；远程用户需已有授权SSH/VPN或在自己的Docker主机运行。Linuxarm64容器已原生验收，amd64已构建并模拟验收；不是原生x86资格。其他平台和完整27模块计划保留；当前不是全功能正式版。


Independent network-management product in development. This foundation implements authenticated local TCP/UDP/HTTP/static configuration, scoped audit pages, offline XDB lookup, approved public-certificate inventory/inspection/restore/export and a real GUI; it is **not the full 27-module product**. Current full scope, implemented slices and gaps: [current status](docs/current-status.md). Historical acceptance evidence: [acceptance ledger](docs/acceptance.md). Approved design and implementation plan: [design summary](docs/design-summary.md), [foundation plan](docs/superpowers/plans/2026-10-29-happy-foundation.md).

## Current security checkpoint

The compiler is pinned to official Go 1.27.4, released 2026-11-10 with net/http and build-tooling security fixes. Its SDK hash and matching immutable bookworm Docker builder digest were independently verified; local qualification is recorded in [patch maintenance evidence](docs/evidence/go1274-maintenance.md). The earlier Go1.25.6 findings were cleared by a Go1.27.3/govulncheck v1.9.0 source scan (exit0), preserved as [historical compiler provenance](docs/evidence/toolchain.md). That scan was not rerun for Go1.27.4, and full product release gates remain open. Global Go/Homebrew/PATH are unchanged.

## Build and local development

Requires the pinned Go1.27.4 development SDK, the pinned Node24.22.2 LTS and its bundled npm for building only (verified in the immutable Docker builder). A release must use a patched, scanned Go compiler. No Node/Electron runtime is needed by the built service.

```sh
cd web
npm ci --ignore-scripts
npm run typecheck
npm run lint
npm test
npm run build
cd ..
sh scripts/go.sh build -trimpath -o bin/happy ./cmd/happy
./bin/happy -listen 127.0.0.1:16666 -data data
```

Before enrollment, the process creates a private data directory and stores a random local access credential in `data/access-token` with mode 0600. Read it locally and paste into the login form. Do not share it or place it in a URL. Login uses an expiring HttpOnly cookie; the credential is never kept in browser storage. Keep the management listener on literal 127.0.0.1. After enrollment, startup neither reads, creates nor advertises an unused bootstrap credential. The local-only initialization/recovery procedure is documented in docs/local-identity.md; shared/public management exposure remains unqualified.

Start your own local target first. In the GUI, configure distinct loopback endpoints on ports 1024–65535, validate and review before explicitly applying. Actual listener/job/config versions are returned by the server. Known job status is authoritative; unknown results must be queried, never blindly resubmitted. The self-contained core tests run their own TCP echo fixture.

```sh
sh scripts/check.sh
sh scripts/build-matrix.sh
```

All tests require permission to bind random loopback ports. Cross-compilation is separate from runtime validation; Windows runtime remains unverified and blocked by remaining OS adapters. No system network or firewall setting is changed.

Themes are 墨麟 / 霁泽 / 苍虬 / 瑶鹿 using source tokens. All currently implemented UI messages have keys in six locales; full language/linguistic review remains open. Both brand candidates remain selectable previews. Floating assistant can be hidden/restored and moved by pointer or keyboard/position control; it does not cancel approved work. AI is a visibly labelled **test-readonly** adapter, not a real model. Cloud transmission is off. Internal MCP read contract is tested; no external MCP endpoint is exposed. Separately, the [local MCP catalog preview](docs/mcp-local-catalog.md) can list bounded metadata from one explicitly chosen same-device catalog.

Configuration is an exclusively locked, atomically persisted JSON store (SQLite remains an evaluated future option). Schema migration, snapshots and recovery are explicit; [rollback limits](docs/rollback.md) apply. Credentials are not encrypted backups. No arbitrary shell or Docker socket path exists.

GitHub workflows are local files only; [CI plan and gates](docs/ci.md). No remote repository, push, Release or deployment was performed. Product licence/distribution, final symbol, outlined wordmark and qualified language review remain decisions before release. Third-party font/Vue/XDB notices are retained; the source design documents remain under docs/reference.

Browser-fixture Go commands also use the project pin and caller PATH, with optional absolute `HAPPY_GO_BIN`, `GOMODCACHE` and `GOCACHE` overrides. This does not make the existing platform-specific browser/Node/temp paths portable.

Project Go commands use `sh scripts/go.sh`; if the exact SDK is absent, Go downloads it only into the selected writable module cache with checksum-database validation. No global installation or persistent PATH change is required.

## Managed static sites (local development slice)

Place only intended public assets under your chosen private data directory's `sites/<site-id>/`, then select Static site in the management UI. For the default data directory this is `data/sites/demo/`; add `index.html` for the root page. Use a dedicated copy of public build output, never a project/source/home folder. Site IDs use1–48 letters/digits/underscore/hyphen and begin with a letter/digit. No upload, archive extraction or arbitrary filesystem root API is exposed.

The gateway imports an immutable snapshot and binds its SHA256 content identity into the preview/approval. Changed disk files do not go live automatically. Disable the listener through approval, edit public files, then preview and approve enabling again. Restart reimports and verifies the saved identity; changed/missing files fail closed and are reported failed instead of silently serving new bytes. Disabling remains possible if the source has disappeared.

Current limits:16 configured static sites,128 files/site,256 directory entries/site,8 directory levels,2MiB/file,8MiB/site. Only HTML/CSS/JS/JSON/text, listed common images/fonts and WASM are accepted. Hidden entries, unsupported types, symlinks and hard links are rejected. GET/HEAD only, explicit index.html, no listing or SPA fallback, content ETag with60-second revalidation and one byte range. Listener remains loopback HTTP; static mode is unavailable on Windows until its descriptor/link safety is qualified. These limits and missing workflows remain tracked expansion work, not full M02 completion.

## Loopback UDP forwarding

Select UDP and configure literal127.0.0.1 endpoints with high ports. Each client endpoint gets its own connected upstream socket. Idle default30 seconds (1–300), client association default32 (1–32), shared128 global connections/associations and8KiB maximum datagrams in both directions. Session policy defaults are made explicit in the approval. Unsupported/over-cap/oversized datagrams are dropped; no retry or application acknowledgement is fabricated. UDP can lose, duplicate or reorder packets. Preview validates policy without sending any probe; a listening job does not prove the target responded. Active target/policy edits require approved disable or a new listening port.

Stop closes listeners, upstream sockets and workers and releases admission. Restart restores the approved listener; associations are ephemeral and clients must retry their own application protocol. This Mac-only verified slice does not qualify full UDP payload sizes, IPv6, cross-stack, public listeners or Windows/Linux runtime. No system socket/network parameters are modified. `scripts/udp-fixture.py` is a disposable test helper, never part of the product runtime/package.

## Scoped audit query and current-page export

History now queries actual gateway audit records through /api/audit/query and /api/audit/export. Filters are service/action/status and device-local start/end, with an inclusive start and exclusive end. Pages default25, max100; previous/next/export retain one immutable snapshot, while explicit search refresh includes newly appended records. Cursors expire after10 minutes and become invalid on logout/session/scope changes or restart; refresh to recover. Current-page redacted Markdown and CSV are available, <=65,536 encoded bytes. Markdown remains the default. CSV is UTF-8 without BOM with CRLF records, fixed English column IDs and UTC timestamps; its one snapshot metadata row precedes the authorized entries, including on empty pages. Actor/job IDs are process-specific pseudonyms; service identifiers remain authorized display identifiers. No raw headers, payloads, keys or credentials are exported.

Unprovable legacy attribution is visible only to the full owner; explicit per-object scope is rechecked for reads and writes. Enrolled private accounts can use username/password login and change their own display name through current-password verification and explicit approval. The bootstrap access-token flow remains available only before enrollment; typed account administration and custody-checked local initialization/intact-owner recovery now exist in the account feature branch; full account/RBAC/platform qualification remains open. Sessions live in RAM for30 minutes and end on restart. Query resources cap20,000 records/four in-flight requests and two exports. Retention/rotation, indexed search, formats beyond Markdown/CSV, third-party raw logs and complete job filtering/search/archive remain pending. This is one partial M08 addition. Export generation does not assert a file was saved: preview it and use the selected format’s download link. Format/locale changes, audit query/page refresh, history-subview departure, navigation, session/identity changes and unmount discard pending exports and revoke prepared links. Theme-only changes retain the prepared artifact. Identity-context changes also clear audit pages and require an explicit new search. CSV rendering, real RAM gateway authorization, private handler contracts and mounted-App transport are covered by isolated synthetic tests, not persistent-server or native-download qualification. See [CSV export evidence](docs/evidence/audit-csv-export.md).

Job history in the same audit subview now pages every job in the currently loaded authorized retained state, newest append first, with 20 rows per page. The range/total describes only that received array. Same-session refresh preserves a valid page and retains a clamped page after shrink; refresh may change page membership, unlike frozen audit cursor snapshots. Session/owner/identity changes reset the page; ordinary navigation, history-subview, locale and theme changes preserve it. Job page buttons make no request and do not change audit cursors, committed filters or a prepared audit download. This is client presentation only: no smaller server payload, larger capacity, job filtering/search/archive or full M08 acceptance is claimed. See [job paging scope and evidence](docs/evidence/job-history-paging.md).

## Offline IP databases (partial M09)

The IP databases screen imports a user-selected file, displays checksum/family/source/license in the shared approval review, and queries literal IPv4/IPv6 locally after approval. Supported initial profile: ip2region vector XDB structures2/3,32-bit pointers,16MiB/database, four configurations. No geolocation data is bundled; only project-authored synthetic fixtures are used in tests. Source/license text is an operator declaration, not automatic validation of rights. Import only data you may use. Per-family priority/fallback and approved same-object historical restore are now available. Other formats, automatic source updates, retention and log/Web/rule integration remain pending. Details and limits: [M09 evidence](docs/evidence/ipdb.md).

Blobs stay under the chosen private data directory, verified on restart; missing/corrupt content fails closed. No path/URL/archive/DNS lookup or public IP service is exposed. Windows imports remain unavailable until safe filesystem/ACL behavior is qualified. An unresolved operation blocks new mutations across views, including after reauthentication, until the original job is read back.

IPDB priority0 preserves individual-only lookup;1–4 rank enabled databases independently for IPv4/IPv6, with duplicate active slots rejected. Automatic lookup uses the approved order, records empty/disabled/matched steps, and fails on unavailable enabled content instead of silently treating it as empty. Historical restore creates a new global configuration version for one current IPDB object, preserving other objects. It requires a valid retained blob, a fresh review/approval and a non-conflicting old priority; it is not an automatic global rollback.

Public-certificate inventory saves only public PEM through the versioned approval gateway, with real pre-import inspection, disable/history-restore and verified public-download UI. It does not accept private keys, establish trust, check revocation or deploy TLS. Controlled path/other-format handling and ACME/private-key operations remain pending; see [evidence](docs/evidence/certificate-export.md).

## Account foundation and local lifecycle

Enrolled accounts have actual login/menu/profile/session views. Own display-name updates and unrestricted-owner role/status/service-scope changes use current-password verification, exact version/session-bound review and atomic receipts; last active unrestricted owner and live authority checks are enforced. Safe RAM-session labels and explicitly account-wide revocation are implemented. Cookies retain their30minute absolute lifetime and disappear on restart. Single-session/only-other-session controls and persistent-login qualification remain open.

Unrestricted owners have typed account creation/password APIs and GUI forms gated by an explicit immutable local password policy. Native synthetic flows pass; the protected browser new-credential entry/confirmation/submission remains human acceptance. Secrets clear after requests/navigation and never enter plans/jobs/audit. Unknown outcomes reconcile original receipts and never replay writes automatically. See [policy](docs/password-policy.md), [scope](docs/evidence/account-scope.md) and [sessions](docs/evidence/account-sessions.md).

First administrator initialization, intact-owner credential recovery and interrupted-transaction completion use a custody-checked offline CLI, not a remote setup/reset endpoint. It requires the private data-directory OS owner, actual modes/ACLs/inodes, exclusive lock, private exact JSON/policy files and a controlling-terminal exact-plan confirmation with absolute3minute single-use authority. Enabled services retain configuration but are disabled; global epoch rotation invalidates old sessions/approvals. The private journal and permanent marker fence startup until an exact fresh resume completes. See [procedure and limits](docs/local-identity.md) and [evidence](docs/evidence/local-identity.md).

All current account evidence uses isolated synthetic identities. General corrupt/missing identity/qualified backup recovery, schema1 local enrollment migration, native Linux/Windows qualification, self password, deletion, full RBAC, third-party authentication, Passkey/vault/management HTTPS and full product acceptance remain unfinished. This feature branch has not changed user real credentials or published a release; stable and visual-pilot integration are separate.

### Check an installed binary

Run `happy version` (or `happy version --json` for scripts) without starting Happy or opening its state. This reports the binary's operating system, CPU architecture, Go toolchain, and embedded Git revision and source status. `modified` means the stamp records local changes beyond the reported revision; `unknown` means the corresponding build metadata was absent or unrecognized (for example, a build from a source archive). A `clean` stamp describes the build checkout, not signature verification or qualification on the target device.

An enrolled unrestricted owner can also open Settings → Running server build and choose Read running build. This reads the same five facts from the server currently answering management requests, not the browser's frontend version. It is not polled, does not change state, and remains a build stamp rather than proof of authenticity, package qualification or deployment suitability.
