# Full-scope acceptance ledger

## 最新串行检查点：M02 受控 IPv6 后端与 DNS · 2026-11-02

运行源码 aafa1f2；本轮仅 M02，其他模块暂停。旧乱序 CNAME Minor 已由真实乱序内联/跨报文唯一链专项闭合。原生 ::1 / 显式 fd00::/8 私网目标、IPv6解析器、纯AAAA与显式双栈、完整地址集绑定、确定性所选地址及原Host验证TLS贯通GUI预览/审批/启用/失败说明/停用恢复/重启锁定。连接失败不自动换族；集合或别名变化撤销，映射/作用域/链路本地/特殊及未批准地址拒绝。IPv6仅本轮后端，前端监听/来源管理面仍IPv4；更广IPv6配置仍在完整M02范围，未假称完成。

一轮独审发现 pending DNS/TCP/TLS 预检可在取消后继续网络活动，已用有界可取消上下文及关闭等待修复；退出/身份配置/TLS版本撤权均取消未提交预检，既有已提交业务不回滚。完整配置或历史含IPv6需Schema11，旧4..10兼容；旧73136f4读取器实测拒绝11，必须兼容备份回滚，不能删字段降级。

最终运行源码的真实浏览器IPv6+IPv4两流程、24主题语言组合/窄屏、干净源码ARM64镜像 `6f3c649957f8a690fe3ac0c42b378881b492090ff25970400b747abfb211e821` 的ULA IPv6专项、IPv4 DNS及旧M02容器全流程通过，自有资源已清理。离线18+2编译仅编译资格；Go公告0可达/0导入包、另1未导入模块公告。npm外部依赖元数据提交因自动审批拒绝，本轮未执行，不冒称新扫描通过；历史OS43High未重扫。151前端测试与构建通过，664.02kB单块警告保留。最终完整格式/静态检查/race通过：core375.220s、server22.207s；strictUI自动审计0问题。详见本轮证据。

M02/M05仍部分；全27模块仍0完整/9部分/18计划。NAS/软路由等原生设备、其他OS真实运行、远端CI、独立语言/视觉/辅助技术及生产私钥托管/真实证书/公网均未资格验证。M04 stash和3旧peer、MySQL/Redis未动；不上传交付、不推送发布。下一步仅M02多目标/健康检查/显式故障策略完整流程，不跳模块。[本轮证据](evidence/m02-dns-ipv6/README.md)。


Baseline: [official build variants](https://lucky666.cn/docs/build-variants/), checked 2026-10-29. All 27 rows remain required. `partial` means a working subset, never module completion. Every row still needs field-level UI/behavior inventory tied to an exact reference version/build/OS; public docs alone are not that complete inventory. No Lucky source is used.

| ID | Module | Current actual delivery | Remaining acceptance / next work |
|---|---|---|---|
| M01 | DDNS | Partial foundation: passive fixture config, approved single simulated A/AAAA update, exact receipt plus independent record readback, unknown/restart/no-rePOST protection and actual six-language GUI; independent-review corrections, native/API/browser regressions and local unsigned candidate gate passed | Real providers/vault/public DNS, source selection, other records/provider TTL/limits, scheduling, callbacks, retries and full interoperability remain |
| M02 | Web service | Partial: approved private IPv4 HTTP/source ACL and isolated management socket policy (arm64 internal-container subset); loopback HTTP listener, verified HTTPS upstream, bounded WebSocket, approval-bound managed static snapshots, safe file/path boundaries, cache/ranges, restart  HTTP80/HTTPS443 targets, segment-prefix/strip and scoped passive observations through actual Docker/API/GUI;  Exact business Host and socket-derived header policy, cross-service draft isolation, real GUI/clean Docker host127 flow; independent HTTP rules share a listener with longest segment match, stopped/failed no-fallback, object scopes and fresh/copy draft lifecycle; fixed-target redirects with strict query/method/body/credential/management-cookie-host policy and actual isolated client follow; controlled terminal path variables pin origin and bound encoded output, with real Unicode follow/400/restore evidence; approved bounded public response headers, reserved-name/single-value/streaming-trailer/101/gzip protection, shared-rule lifecycle, actual six-language editor and native/browser tests; exact-source ARM64 full build/lifecycle smoke passed; exact-origin credential-free CORS, locally validated preflight/Vary/cache/upstream-trailer takeover, actual browser and clean ARM64 HTTP/HTTPS/restart verified; explicit bounded public response-header exposure with sensitive-alias protection, actual browser read/unread/off restoration verified; consolidated real root/prefix/domain/redirect/CORS/editor/role/fault→HTTPS/restart journey accepted; actual protected process-only frontend HTTPS/WSS plus explicit complete SNI groups, Schema5, atomic replacement/failure preservation/stop/restart-lock through real GUI and final-source ARM64 Docker, see evidence/m02-sni; explicit same-port exact-domain HTTP/WS+HTTPS/WSS, Schema6/expiry and held-tunnel revocation complete GUI/native/clean ARM64 workflow verified in evidence/m02-mixed; production persistent custody remains unqualified | Persistent frontend custody/remaining transport-redirect combinations, large-site/import workflows, remaining redirect/request-response header/CORS/auth fields, full WebSocket interop, HTTP2/3, platform qualification |
| M03 | Port forwarding | Partial: approved private IPv4 TCP/UDP with source CIDRs/target network and stop-before-policy-change; loopback TCP and isolated UDP through GUI/approval, real bytes/datagrams, bounded admission, UDP idle cleanup/restart | IPv6/cross-stack, ranges, richer ACLs/idle policies/stats, larger UDP/platform qualification, all expert fields |
| M04 | STUN | Experimental loopback Binding code exists; frozen at4c717a7 plus independent stash, no full-module acceptance | External discovery/keepalive/mapping changes/real NAT and remaining qualification; new development paused by serial-M02 direction |
| M05 | SSL/ACME | Partial: approved public PEM/strict single-DER normalized inventory/import/read/disable/restart/historical restore, snapshot-bound public export/pre-import inspection and actual UI; trust/deployment unverified | Internal synthetic stages and actual short-term protected-source/frontend HTTPS/WSS GUI lifecycle now tested (evidence/m02-frontend-tls); persistent production custody, PKCS7/PFX/controlled path, validation methods, renewal, deployment, old valid cert protection |
| M06 | Scheduler | Partial: actual read-only service_status builtin, disabled default, interval/IANA daily+DST, approved expiring grant, claim-before-dispatch, missed/overlap/quota/timeout/cancel/close/restart+scoped API/GUI | cron/events, additional controlled task types, per-run sensitive approvals, retries/compensation, deletion/archive/scaling/native platform qualification; no shell or fake production task type |
| M07 | Third-party authentication | Not implemented | Provider-specific flow, sessions, logout, error recovery |
| M08 | Log center | Partial: scoped audit pages/export plus opt-in actual Web access metadata, approved retention/capacity compaction, nonblocking queue, scoped stable filtering/pages and fault/restart recovery through actual API/GUI; sensitive request material omitted at capture | Archive/indexed search/capacity expansion, additional export formats, raw third-party logs, full account/RBAC/job-list paging, native platform qualification remain pending; Windows access custody fail-closed |
| M09 | IP address database | Partial: defensive pinned XDB import, scoped version/hash lookup, approved per-family order/empty-only fallback/trace, same-object historical restore preserving unrelated config, actual API/UI/native restart and fault/race/fuzz evidence | All other formats/licenses, provenance verification/updates, retention/GC, log/Web/rule integration, large-data and native-platform qualification |
| M10 | Icon library | Partial: approved brand SVG mapping | Search/import/validation and full icon management |
| M11 | Embedded management UI | Partial: real auth/API/service config, six keyed locales, four themes, brand/orb | Full module fields, robust session/RBAC administration, all accessibility/locale states |
| M12 | Storage management | Not implemented | Mount/path/credential permissions, capacity, reconnect |
| M13 | FTP | Not implemented | FTP/FTPS actual baseline, active/passive, isolation/auth |
| M14 | WebDAV | Not implemented | Read/write/locks/auth, large files, client interop |
| M15 | WOL | Not implemented | MAC/NIC/broadcast, remote roles, verified status and event integrations |
| M16 | Web terminal | Not implemented; no shell exposed | Isolated fixed-role sessions, lifecycle, audit, sensitive data protection |
| M17 | Native Passkey | Not implemented | RP/safe context, enroll/auth/devices/recovery/domain migration |
| M18 | LuckyID corresponding capability | Not implemented; no proprietary account compatibility claim | Public behavior research, own identity/cross-device equivalence, explicit interop gaps |
| M19 | Coraza WAF | Not implemented | Rule versioning/detection/enforcement/exceptions, resource limits and rollback |
| M20 | gRPC reverse proxy | Not implemented | Streaming, HTTP2, deadlines, headers and payload tests |
| M21 | DLNA | Not implemented | Discovery/indexing/client interop/multicast; no unsolicited transcoding |
| M22 | Cloudflare Tunnel | Not implemented | Official connector lifecycle/auth/config/health and account limits |
| M23 | FRP | Not implemented | Client/server/visitor, types, auth/TLS/reconnect |
| M24 | SMB | Not implemented | Platform component/ACL/locking/user mapping and client interop |
| M25 | FileBrowser | Not implemented | Browse/search/upload/download/rename/move/share/permissions/recoverable deletion |
| M26 | Rclone | Not implemented | Backends/copy/sync/mount/progress/retry/encryption/filtering; credential protection |
| M27 | Docker | Not implemented; no socket exposed | Scoped operation proxy incl parameters/mounts, containers/images/networks/volumes/Compose/terminal/log/import/export |

## AI / MCP operation matrix

For **each M01–M27**, external MCP writes and AI writes are **unavailable** until typed schemas, object ACL, preflight, bound approvals, idempotency, compensation/unknown semantics, result verification and audit are implemented and tested. A scope never substitutes for action approval.

| Capability | Working now | Unavailable / release blocker |
|---|---|---|
| GUI typed writes | M02 HTTP, verified HTTPS upstream, bounded WebSocket/static snapshots; M03 loopback TCP/UDP through core gateway | All other modules, public exposure, privileged operations |
| Assistant reads | Explicitly labelled test adapter returns actual config/listener state with timestamp/version | No real inference, model streaming, provider credentials, budgets or cloud sending |
| MCP Server read adapter | Internal `happy.services.read`, independent Grant, scope/expiry/call-time ACL checked; real gateway state | No external transport enabled; `/mcp` is 404; protocol conformance not claimed |
| MCP Server resources/prompts | Planned | Wire implementation and authorization |
| MCP Host/Client | Planned, independent grants/credentials from server direction | Remote connections, user consent/data limits, circuit breakers and tests |
| Model/tool result handling | No arbitrary action path exists | General schema-constrained execution must be built; no roots/sampling reliance |

## Foundation safety status

Working: local token credential (0600), expiring HttpOnly SameSite cookie, strict host/origin/JSON/body limits, owner/viewer core checks, preview/approval version/session/expiry, actor-scoped idempotency with durable original-plan retry, exclusive state lock on macOS/Linux/FreeBSD, cross-compiled Windows no-sharing handle adapter (runtime unverified), fsynced atomic state, schema1→2 backup/migration, config snapshots, pending-before-apply persistence, unknown recovery + audit, failed runtime convergence visible.

Limits: already-enrolled identity username/password login and actual owner/viewer menu are tested only with isolated synthetic stores; typed profile/access/credential/scope/session management and custody-checked local first initialization/intact-owner recovery are implemented in the account feature branch; protected browser credential submission and full account/RBAC/platform qualification remain open; no hardened HTTPS/Passkey/vault; immutable audit against host administrators is not claimed. Prepared preview can be cancelled; synchronous configuration jobs cannot be cancelled midway. No automatic rollback. TCP connections have a 60-second absolute deadline; TCP/HTTP downstream connections and UDP associations share128 global admission slots; TCP/HTTP cap64 per service, UDP configurable1–32 per service. HTTP timeouts/header budgets and idle upstream pools are bounded; 128 services / 256 ephemeral approvals and bounded state/history prevent unlimited growth (capacity exhaustion is an explicit error). Current historical snapshots cap is 128, jobs cap 10,000, file cap 8 MiB; archival/rotation is pending.

Release blockers include all incomplete module rows, field-level baseline,  OS/runtime adapters, supported-device/performance/72-hour/security testing, completed localization review, final logo/font/licensing decisions. No product completion or measured performance claim is made.

## Historical HTTP-only checkpoint (superseded by current module rows and progress.md)

The compiler scan gate now passes on isolated Go1.27.3; previous findings remain preserved as historical evidence. Independent review reproduced ambiguous-save configuration loss and phantom running jobs. The store writer abstraction now fences new mutations after uncertain persistence, preserves unknown receipts and requires reload/reconciliation before writes. Fault-injection regression tests cover both before-write and post-rename ambiguity. Missing-schema/duplicate-name configuration, forwarding cycles and concurrent stale plans are rejected. Both downstream and upstream TCP connections close on disable.

At this historical checkpoint M02 was HTTP-only with literal loopback target/listener. Subsequent verified HTTPS-upstream, WebSocket and static-site slices are reflected in the current table above. HTTPS/ACME/domain policies, static sites, full header/URL rules, WebSocket/HTTP2/3 qualification and all expert fields are still required. Same-address protocol changes require an explicitly approved disable or a new port. No arbitrary forward proxy/CONNECT/absolute-URL target path is exposed. HTTP Upgrade/101 is explicitly unavailable in this slice until hijacked-connection lifecycle/timeout support is implemented and verified; TCP half-close is preserved through the connection cap. Management session cookies are stripped in both directions; ordinary application cookies remain supported.

Windows lock code is implemented and cross-compiled for amd64/arm64, with a native-only test added to the weekly/manual workflow. That test has not run on a Windows host; private credential ACL and directory durability remain blockers, so Windows is not described as usable.

## Full scope remains binding

UDP loopback and8KiB limits are current implementation/test boundaries, not the final product specification. Larger legal datagrams, IPv6/cross-stack, real native platform execution and remaining reference variants stay required. As of the40c27ad stable checkpoint,5 modules have partial working delivery (M02/M03/M08/M10/M11),22 have no implementation, and0 have full final acceptance. M08 scoped paging/filtering/current-page redacted export has now passed local acceptance for that subset; full M08 acceptance remains open. Historical RED tests are documented as fixed regressions, not current failures.

## Account profile subset (feature branch)

Enrolled owner and scoped viewer can change only their own display name after current-password verification, exact version/session-bound review and explicit approval. Identity/job/audit/idempotency commit atomically; expired, revoked, foreign and conflicting approvals fail closed. Actual browser wrong-password, cancel, success, lost-reply reconciliation, cross-tab identity change and24theme/locale short-screen combinations were checked. This is partial M07/M11, not final account-system acceptance. Full account lifecycle, roles/password writes, self-service session revocation and initialization/recovery remain required.

## Existing-account access subset

Enrolled unrestricted owners can list nondeleted accounts and approve role/disabled-state changes with their current password. Scope and verifier are preserved; stale target sessions fail immediately. Last active unrestricted owner is protected under the commit lock, including concurrent attempts. Actual owner/viewer UI, self-demotion logout/relogin, cancel/error and lost-reply readback were checked using isolated synthetic identities. Account creation/deletion, scope/password writes, session-revocation UI and initialization/recovery remain pending. This changes the cross-module identity foundation, not M07 third-party authentication acceptance.

## Credential-write subset (manual GUI acceptance pending)

Enrolled unrestricted owners have actual account-create/password-change APIs and rendered forms, gated by an explicit immutable local password policy. Native synthetic create/login/password-version/cancel/expiry/revocation/post-hash/unknown-save/restart tests pass. No plaintext/verifier/reference enters public plans or audit. Browser modes, inactive controls, missing-policy behavior, focus and24locale/theme short-screen renders were checked without entering a new credential. The final protected browser input/confirmation/submission requires human handoff and remains pending. Existing-account scope edits, viewer self-password, account deletion, session revocation and initial enrollment/recovery remain required.

## Existing-account service scope subset

Actual unrestricted-owner scope preview/execute/cancel and shared GUI are implemented. Known exact service grants, last owner, live sessions, before/after metadata, unknown durable save/reopen and foreign object/receipt ACL are verified with synthetic data. Browser narrowing and fresh scoped reader visibility passed;227native/55frontend final gate. The later fb6965d real keyboard retest closed the cancellation-focus defect; all manual credential acceptance limits remain. Account session list/revocation and initialization/recovery remain pending; no final module acceptance count changes.

## RAM session visibility and account-wide revocation subset

Enrolled self and unrestricted-owner target list/revoke-all now have real APIs and UI. Independent public labels, immediate authVersion/session/approval invalidation, self/admin receipt ACL, login/execute concurrency and unknown/reopen no-replay are tested. Owner/scoped-reader browser flows and236native/58frontend final gate pass; review's stale-target failure was reproduced and fixed. Single-session/other-only revocation and initialization/recovery remain required. See evidence/account-sessions.md. No whole-account-system or M07 third-party authentication completion claim.

## Local lifecycle current qualification (supersedes historical pending lists above)

Custody-checked offline initialize/intact-owner recover/fresh explicit resume now have a real local CLI, private input/policy boundary, exact one-use expiring authority, permanent marker and canonical private source/candidate journal. No remote setup/reset/write API exists. Every enabled service is explicitly reviewed and disabled without listener restoration; configs/history/other verifiers remain. Global epoch rotation invalidates all old authority. Atomic marker publication and rename/file-sync/directory-sync/cleanup fault cases preserve exact recovery without credential replay; cancel spends the whole local capability. Native controlling-terminal cancel/initialize/recover and actual auth-mode-backed non-sensitive bootstrap/enrolled/fenced guide are tested only with isolated synthetic data.

General corrupt/missing identity/backup restoration, schema1 local enrollment migration, actual Linux/Windows qualification, protected browser new-credential handoff, self password, deletion, full RBAC, Passkey and single-session/other-only session revocation remain required. This does not complete M07 third-party authentication or any whole module. See evidence/local-identity.md for final counts/results; prior checkpoint sections retain historical evidence. No user real identity or production network operation occurred.

## Selective session current qualification (supersedes historical pending lists above)

Core-owned process-local opaque grants reject forged/expired/revoked/restarted contexts and old approvals under newly authenticated identical session text. Reauthentication does not mint/renew. Single-session and self-other-only have separate strict typed routes and exact issued-session scope receipts; native and actual multi-cookie GUI prove selected401/unselected200. Other-set changes conflict, future logins remain allowed, aggregate identity version advances without changing account credentials/authVersion. ALL remains distinct. Unknown save globally fences and original receipt readback never replays retirement into fresh sessions.

Independent review's pending-IPDB-buffer leak and revealed-password refresh retention were reproduced RED and fixed GREEN; full gate passes285nativeTest functions/4fuzz seed targets/60frontend, with23critical cases10repeats. Actual GUI single/current/others/ALL, real3minute expiry, keyboardcancel/error focus, failed/empty targets, lost reply/relogin receipt and24theme/locale short screens verified only with synthetic identities. See evidence/selective-sessions.md. Protected browser new-credential input/confirm/submit, self password, deletion, general corrupted identity/backup/schema1 recovery, native foreign platforms, managementHTTPS/RBAC/Passkey remain open; whole module counts unchanged.


## Read-only recovery/schema inspection — partial foundation

The offline -recovery-inspect CLI is real and refuses explicitly empty/mixed lifecycle flags before ANY normal startup, even when incompatible flag values are empty. It returns only safe format/count/fence/blocker data from bounded private files; no grants, restore, migration, listeners or new artifacts. Actual built-binary and native synthetic corruption/path/change/concurrency regressions are tested. Candidate parsing/checksum does not prove provenance or authority. Latest requirement supersedes the older OS/TTY-only recovery trust model: that legacy mutation path remains unqualified and must gain independently provisioned authority before broader recovery. General corrupt/backup restore, reversible schema1 application, authenticated backup policy and native foreign-platform qualification remain required. No full module acceptance count changes. See evidence/recovery-inspection.md.


## Recovery authorization correction and containment

Correction:4521cb3 local recover required a valid active unrestricted administrator ACCOUNT, not verification of its existing password. Resume also used OS/TTY and unsigned journal checks only. The relevant source remained unchanged through772fca6; earlier “valid administrator credentials” wording was overbroad, not a new code regression. New synthetic tests reproduced actual credential-free reset/unsigned continuation RED. CLI plus public core Preview/PreviewFile/Execute now refuse these writes (local_recovery_authorization_required); old reachable planner recovery branches are removed. First initialization remains only for non-enrolled valid state without marker/pending/unresolved jobs. Interrupted evidence is preserved and ordinary startup remains fenced. Fully authorized forgotten-password/corrupt backup recovery remains required but unavailable until independent proof and authenticated provenance are provisioned; do not delete files or treat checksum/TTY as credentials. Existing authenticated account/password APIs are distinct. See evidence/recovery-containment.md for final tests/review; no real identity or new GUI credential action.


## 独立恢复证明契约阶段

安全默认已明确：预先登记的独立Happy恢复证明必需，OS管理员身份不能单独接管；这不是生成/登记真实因子的授权。新增隔离`internal/recoveryauth`使用Go标准库Ed25519、严格有界规范JSON和原子一次性账本契约，生产仅不可用构造器，不接CLI/HTTP/MCP或账户文件写入；所有安全结果均为validation-only且无应用授权。合成提供方只在测试文件中。实际恢复、受保护登记和持久账本、认证备份来源、schema1迁移应用仍未完成；不能以签名验证代替完整恢复。四主题/Logo独立等用户评审，不合并。最终验证与限制见[evidence/recovery-proof-contract.md](evidence/recovery-proof-contract.md)，27模块完整验收数保持0。

最终本阶段门禁：314原生Test函数/5fuzz种子目标/61前端，完整race及format/lint/typecheck/build/vet通过；新证明层10轮race与591517次有界fuzz、六目标编译通过。独审发现的Binding诊断泄漏已RED→GREEN修复。Go扫描0可达/0导入包，未导入模块级OpenPGP公告保留；真实生产恢复仍关闭。


## 当前交付点 · 2026-11-01 Docker优先预览

只恢复Happy；Docker独立工作树基于整合预览4b1580a。已实现本地构建Dockerfile/Compose、显式容器绑定、无授权副作用的就绪检查、非root私有卷、首次管理员终端确认和私有输入/冷备份脚本。已验证arm64原生容器、amd64构建及模拟运行、初始化/登录/重建持久化/旧会话失效/停止启动；319原生Test函数、5fuzz种子目标、73前端完整门禁通过。未完成：原生x86/NAS/长期断电资格、完整27模块、生产恢复及OS镜像CVE扫描。下一步先交可构建源码包，再按完整台账推进跨容器业务网络与其他实质模块。其他平台与既有六目标CI不取消。证据见[evidence/docker/README.md](evidence/docker/README.md)。


## 2026-11-01 受控业务网络阶段（独立分支，候选资格仍有缺口）

工程 `Happy-business-network` / `feat/business-network`；原生策略提交 d178ede、管理面隔离修复12cd617、六语配置与交互8d846a5。实现 private-v1：明确 RFC1918 IPv4 监听、来源 CIDR、目标网段、可选 HTTP Host、已初始化非受限管理员、无私网预览连接、批准单次消费、先停用再更策略、管理端口及转发链保护、复制隔离和持久化未知结果保护。容器通配管理绑定若未显式隔离管理网，则禁用私网能力；受保护模式按实际 socket 的本地目的和远端来源在 HTTP 前拒绝业务网，不能用 Host/Origin 伪造绕过。

实际通过：完整 Go vet/race、新管理/重启故障定向 race；当前331个原生 Test 函数、5个既有 fuzz 种子目标；76前端测试、格式/lint/typecheck及支持的Vite config runner构建；六目标交叉编译；本机真实浏览器24偏好组合、字段错误焦点、取消焦点、窄屏/Tab；arm64原生隔离 Docker 的 TCP/HTTP/UDP、源拒绝、停用、重启、管理 API 直接访问拒绝。Docker 本轮候选通过已验证本地运行层＋新交叉编译二进制构建，不冒称最新完整源码镜像已重建。原生下拉菜单 popup 选项键盘操作仍须人工验收。

安全扫描：Go0可达/0导入包，未导入OpenPGP模块公告保留；npm生产依赖0，开发链13项moderate（minimatch新公告，未强制破坏性降级）；OS镜像实扫223项（Critical1/High48/Medium89/Low83/Unknown2），不等于安全清零。Critical的MiniZip组件在Debian该版本不构建，其他项与tzdata修复仍待逐项处理。

准确阻碍：完整 Dockerfile 源码构建在官方镜像元数据解析停留超过十分钟，已只中断本项目该构建；早期 macOS bind-exec/mmap 测试遗留3个内部peer与1个扫描器容器，Docker未确认退出/清理，未重启守护进程或修改其他服务。最新 image-local 测试运行正常并已清理其自有资源。旧4份交付物/v0保持不变；本轮尚不替换用户下载包，待干净源码镜像资格和环境收尾后版本化更新。详见[evidence/business-network/README.md](evidence/business-network/README.md)、[业务网络说明](business-network.md)。27模块仍0完整/8部分/19未实现；其他平台与CI保留。


## 2026-11-02 M02 same-port HTTPS upgrade closure

Runtime e599474 (application3793903) is qualified for explicit exact-domain HTTP-to-HTTPS308 and per-path inherit/deny/redirect/query policy with Schema7. Final full gate136frontend/core331.147s/server23.528s race, actual legacy+SNI/mixed/upgrade browser24preferences/narrow and clean full-source ARM64 imagec62f618a lifecycle including8second expiry and own cleanup pass. One fresh review found2P2; nullable legacy Spec and misplaced helper probes fixed in one pass. Mounted failed-receipt authoritative reload/retry fixes prior draft-confusion Minor; not claimed as injected actual server-failure browser qualification. Full evidence/rulings/remaining: [m02-upgrade](evidence/m02-upgrade/README.md).

M02/M05 remain partial;27total0complete/9partial/18planned. Only M02 continues, next remaining domain/target/routing (canonicalization/IDNA/wildcard safety first), then business authentication; no other module resumed. Persistent custody/ACME/real credentials/trust/public access and native NAS/router/OS/libc/CPU/low-resource/device qualification remain open.18+2compile/scans/design checks do not replace those runtimes. Go0reachable/0imported+1unimported-module advisory/npm0, old OS43High not rescanned/cleared; Vite624kB warning remains. No deliverable upload/push/release/real account/network/device/old-service operation. M04 stash bb5792fc08dc5b0769ec9c822642439102c057a9 unchanged; own Docker cleanup confirmed, known old3peer/network untouched.


## 2026-11-02 M02 exact-IDNA bounded closure

Runtime cb35619, application flow151c7f2/review fixes10c9b3f + real legacy TLS compatibility. Exact U-label/case/one-dot input -> authoritative canonical ASCII preview/digest/save/conflict/certificate coverage/SNI/Host/own308; raw GUI request spelling preserved, browser estimate never authority. New numeric/hex IP-like/invalidACE/wildcard inputs rejected. Whole normalized TLS set preflights conflicts before material; server canonical/retained-legacy/unverified labels distinguish validation. Old state domains not silently migrated, same-object literal legacy compatibility and ASCII-case real TLS retained; Schema7 unchanged and rollback limits remain.

Final full gate140frontend/core330.334s/server20.742s race; real final GUI IDNA and legacy workflows24preferences/narrow/cancel/unknown/stop/restart plus synthetic old-record label,18+2compile/scans/design checks; exact clean full-source ARM64 image893811e3... actual IDNA/SNI/308/HTTPS/WSS/source rejection/expiry/restart/fresh approval/stop and own cleanup pass. One fresh review3P2+1P3 regradedImportant, all fixed in one pass with observed RED/GREEN; additional real legacy421 fixed in same pass. See [m02-domain evidence](evidence/m02-domain/README.md) and CHECKPOINT rulings/costs. No new deferred Minor.

M02/M05 remain partial,27total0complete/9partial/18planned. Next ONLY M02 single-label wildcard full flow (exact precedence, apex/deep-label/management boundaries, certificate/SNI/concrete redirect authority and approval/lifecycle/UI), then safe backend DNS/rebinding/multi-target/default/failure, remaining redirects and business authentication. Wildcards remain explicitly rejected today, not completed or deleted. Current restricted IDNA/Unicode compatibility, HTTP2/3, platform/AX/native-popup/language/production protected custody/ACME and full M02 fields remain open. Native NAS/router install/service/upgrade/uninstall/data/CPU/OS/libc/low-resource qualification not replaced by Docker or compilation. Go0reachable/0imported+1unimported module advisory/npm0; old OS43High not rescanned/cleared; Vite632kB warning. No real credentials/trust/public/network/device/old-service or delivery/upload/push/release operation; M04 stash/backup untouched. No current execution/approval blocker.


## 最新M02串行：单层通配完整受限闭环 · 2026-11-02

运行源码 **f0504cd**（主实现af0488b），单层 `*.例.test` 原始输入→规范ASCII审批/Schema8保存→精确优先SNI/Host路由/具体域名跳转→取消、未知原回执、停用、更新和重启锁定/新配对批准已闭合。只匹配一个子标签，根域/深层/公共私有后缀/管理域拒绝；精确域保留整域，停用或路径未中不回落，来源与明文权限不从通配继承。改匹配范围撤销同监听旧请求/WS/WSS，兄弟重连代价已在精确规则审批中提示；取消预览不影响连接。

最终143前端、完整race core343.092s/server22.066s、真实GUI四主题六语/窄屏及旧单证书回归、干净源码ARM64镜像22b75f5a…的实际HTTPS/WSS/308/精确来源零接触拒绝/Schema8重启/最终停用与自有清理全部通过；独审2Important已一轮RED→GREEN修复，严格设计审计0问题。证据[evidence/m02-wildcard](evidence/m02-wildcard/README.md)。18+2仅编译不算NAS/软路由/其他设备实机；Go0可达/0导入包另1未导入模块公告/npm0，历史OS43High未重扫不清零，Vite638.50kB警告保留。Schema4..7兼容，首次通配保存8后旧版不能读取/直接降级，须兼容备份。

M02/M05仍部分，全27仍0完整/9部分/18计划。下一唯一M02项依次为受控固定后端域名解析与重绑定/缓存失败边界→多目标/故障/默认路由→剩余跳转→业务认证与后续完整字段。深层/专家/多域兼容不因本子流程而删除。生产持续托管/ACME/真实凭据/信任/公网、物理设备/安装服务/升级卸载/数据/OS-libc低资源、远端CI/人工AX/语言/原生下拉仍未验。无当前阻塞，无物料上传/推送发布或真实账号网络设备旧服务变化，M04 stash/备份保留。


## 最新M02串行：受控后端域名与重绑定防护 · 2026-11-02

最终运行源码 **72f1fbe**（主实现529f9f0、GUI23864fd、独审安全修复6b5833c）已闭合受限 IPv4 A/AAAA 流程：指定私网/回环 DNS→服务端地址集合与 SOA/TTL 预览→绑定批准→原域名验证 TLS、实际仅拨批准 IP→变化/失败撤销请求及 WS/WSS→停用、未知原回执、重新批准与重启。DNS 预览不连后端 TCP，不用系统解析。客户端地址不作授权；IPv6/映射/混合/CNAME/截断/越界拒绝，无记录回答须有效 SOA 期限。服务级拒绝跨 TLS 重建保留，旧审批、换键重放及前端 TLS 解锁不能复活未决或失败规则；正常兄弟规则不受牵连。慢 DNS 下状态读取不再等待查询锁。

最终146前端、完整race **core351.507s/server20.448s**、真实GUI四主题六语/窄屏与 HTTPS/WSS/失败恢复、干净源码 ARM64 镜像76b6ede1…的 DNS 专项及旧 M02 全链路容器回归、自有资源清理全部通过。独审2P1+3P2和作者实测状态阻塞均有失败复现及一轮修复；严格设计审计0问题。证据[evidence/m02-backend-dns](evidence/m02-backend-dns/README.md)。18+2为编译，不是NAS/软路由/实体平台通过。Go0可达/0导入包另1未导入模块公告、npm0；历史OS43High未重扫不清零，Vite652.51kB警告保留。

Schema9含当前规则及历史快照，4..8兼容；旧版不能读取9或强制降级。确认已保存成功的服务可在重启后重新核对同址集再恢复；未决作业保持关闭，须停用再批准；TLS材料RAM锁独立。M02/M05仍部分，全27仍0完整/9部分/18计划，其他模块暂停。下一仅M02先补受控 CNAME/TCP回退及地址族等剩余DNS兼容，再多目标/健康/故障/默认路由、剩余跳转与业务认证；完整M02清单不缩水。生产持续托管/真实凭据/信任/公网、设备安装服务升级卸载/OS-libc低资源、远端CI/人工AX/语言资格仍待。无当前阻塞，无物料上传/推送发布、真实账号网络设备或旧服务操作；M04 stash/备份保留。

## 本轮M02串行：CNAME 链与同解析器 TCP 回退 · 2026-11-02

运行源码 **91bf248**（协议9ca5373、GUI1221fc7、一轮独审修复91bf248）。已贯通最多8跳内联/分步 CNAME、同一显式解析器的截断 TCP 回退、每跳/终值与负答SOA最短TTL、A/AAAA链一致性；地址集与别名链共同绑定审批，IP不变而链变也撤销请求及WS/WSS。原Host/TLS身份不改为别名终点。超深/循环/冲突/越界、畸形截断问句、TCP半前缀/不完整/超长帧/错事务/超时均拒绝；UDP消耗计入共享750ms期限，整体1600ms，无系统DNS/外部探测。

独审4Important已修复或补验：当前或历史别名链强制**Schema10**，直接DNS仍9；原0b454e3旧读取器实测拒绝10，不能删字段降级。审批意图先持久化，再释放全局锁进行DNS/目标预检；回来复核取消/到期/版本/身份/原作业/失败栅栏，并按ID更新回执，慢解析不再占管理锁，取消、其他配置/身份、关闭及并发原回执均有实测。TLS重批仍不能清DNS拒绝。4..9兼容，所有身份/日志/恢复编码保留10，需兼容备份回滚。

最终147前端、真实GUI24主题语言组合/窄屏/HTTPS/WSS/别名同IP撤销与停用恢复、干净源码ARM64镜像**6f102e4ecc557a904bbdae10b171ca6b49166faa19bfd8b0b48b4b59cc36ada1**、DNS专项及旧M02全生命周期容器回归通过。完整格式/静态检查/未缓存race通过：core373.209s、server22.098s；18+2仅编译非实机，strictUI审计0问题。Go0可达/0导入包另1未导入模块公告、npm0；历史OS43High未重扫不清零，新前端653.87kB构建警告保留。证据[evidence/m02-dns-cname-tcp](evidence/m02-dns-cname-tcp/README.md)。自有容器/卷/网络已清理，3旧peer/旧网络和M04stash未动。

M02/M05仍部分，全27仍**0完整/9部分/18计划**，其他模块暂停。DNS功能仍缺IPv6/混合族的受控端到端资格，以及超出当前严格解析器子集的兼容；DNSSEC、通用递归/DNAME/referral不因本轮而宣称支持。下一仅M02先收束IPv6目标与解析/CIDR/管理隔离/原身份验证的完整流程，再多目标/健康/故障/默认路由、剩余跳转与业务认证，依完整清单串行。生产托管/真实凭据/系统信任/公网、NAS软路由安装服务与OS/libc/资源实机、远端CI/人工AX语言验收继续待。无新物料交付/上传/推送/发布或真实账号网络设备操作。
