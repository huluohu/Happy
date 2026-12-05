# Cross-device installation and qualification matrix

## 2026-12-03 当前安装验收

| 目标 | 已实测范围 | 仍未验收 |
| --- | --- | --- |
| Linux x86-64 / Docker Compose | 隔离 Linux 上真实 Engine 28.5.2：离线首装、初始管理员登录、保留数据卷升级、独立新卷冷恢复和原账号读回。见 [Compose 安装记录](evidence/docker-engine28-compose-lifecycle.md)。 | 客户设备与网络、ARM 及 NAS 厂商运行环境。 |
| OpenWrt 25.12.6 x86-64 原生 APK | 实际运行的官方固件虚拟机：签名包离线首装、外置 ext4 校验、procd 开机启动、保留原账号与配置升级，错误或缺失数据盘不启动。见 [OpenWrt 安装记录](evidence/openwrt-25.12-x86-native-install.md)。 | x86-64 冷恢复、物理路由器。 |
| OpenWrt 25.12.6 ARM64 原生 APK（armsr/armv8） | 官方固件参考虚拟机：签名首装、升级、自动挂盘和启动、独立外置盘冷恢复，原账号读回规则；缺盘和错误 UUID 均不启动。见 [ARM64 安装记录](evidence/openwrt-25.12-arm64-native-install.md)。 | 物理 ARM 板型、其他 OpenWrt 目标及版本。 |
| OpenWrt 24.10.8 x86-64 原生 IPK | 官方固件虚拟机：签名离线首装、同固件应用升级保留原账户和配置、实际重启后 procd 自动启动。见 [旧版 IPK 记录](evidence/openwrt-24.10-x86-offline-ipk.md)。 | 实际路由器、其他架构和跨固件迁移。 |
| 威联通 QNAP x86-64 / Container Station 3 | 离线试装包已生成；同一归档及 YAML 在隔离 Linux 的真实 Docker 26.1.5 上离线导入、首登、重建保留原卷与账户。见 [QNAP 试装证据](evidence/qnap-x86-offline-trial.md)。 | 实机导入、QTS/QuTS hero、ARM64、实机升级和独立恢复。 |
| 群晖 Synology NAS | 通用 Linux Compose 证据不替代 DSM 实机。 | 厂商环境上的首装、升级、冷恢复。 |

以下按日期保留历史记录，不覆盖上表的现行结论。这些是平台安装流程验证，不是所有功能完成。


## 2026-11-28 OpenWrt procd 候选

OpenWrt 适配另支持显式选择持久 ext4 盘。选择后缺盘、只读或状态目录内另有挂载时不启动，
不会退回系统 overlay，也不会在无盘时创建空实例；procd 在该模式不自动重启。
默认原路径保留，服务仍默认关闭。此处为脚本和归档资格，不是实机验收。

新增[OpenWrt 原生 procd 适配](../packaging/native/openwrt-procd/README.md)，仅包含默认关闭的
服务脚本、持久目录约束和手动暂存打包器。主机测试覆盖专用账号、回环监听、拒绝无效配置及
确定性归档。仍不是 SDK 签发的 APK/IPK 或已验收的 OpenWrt 安装；真实固件、启动、升级、
恢复、卸载、资源与断电行为均未取得设备证据。NAS 平台结论不变。

## 2026-11-09 原生 Linux 集成 StageB：资格分层

实际验证源码78e4dc6／tree4a351716。原四archive路径／参数／产品flags保留，新增两个native bundle已实际产出并严格复验；各native happy等于对应既有Linux archive happy。公共全量门禁只运行一次且通过，compile-only不表示跨OS实际运行。文档证据提交不替换包内源身份。

| Target | Design | Adapter-source-tested | Cross-compiled | Native-lifecycle-qualified |
|---|---|---|---|---|
| Linux amd64, GOAMD64=v1, CGO0 | 已审固定systemd>=255设计 | Mac portable/FakeHost/自有临时树普通及race各658项／192顶层通过 | 78e4dc6真实产品／helper／资格tag测试二进制通过；真实native包已严格复验 | NOT RUN；需具体目标单独授权 |
| Linux arm64, GOARM64=v8.0, CGO0 | 同上 | 同上，不算Linux实跑 | 同上，arm64独立产物／摘要 | NOT RUN；需具体目标单独授权 |
| OpenWrt procd | 独立适配待设计实现 | 未实现 | 未提供该adapter | NOT RUN |
| Synology / QNAP | 厂商独立适配待设计实现 | 未实现 | 未提供厂商包 | NOT RUN |

真实systemd、账号／目录权限、非root TTY初始化、启停／boot、旧新Linux兼容、卸载／reuse、物理存储与资源观测均未执行。predecessors／compatibilityFiles／upgradeFrom为空；verificationSHA256仅绑定编译及ELF/Go元数据，不等于扫描、所有测试或Linux资格。27模块0完整／9部分／18计划或冻结不变。构建输入FIFO替换及库级非规范归档限制详见[StageB](../packaging/native/linux-systemd/evidence/task6-stage-b/REPORT.md)与[原生资格](../packaging/native/linux-systemd/docs/native-qualification.md)。以下历史记录不作为本次新验收。

## 最新串行检查点：M02 受控 IPv6 后端与 DNS · 2026-11-02

运行源码 aafa1f2；本轮仅 M02，其他模块暂停。旧乱序 CNAME Minor 已由真实乱序内联/跨报文唯一链专项闭合。原生 ::1 / 显式 fd00::/8 私网目标、IPv6解析器、纯AAAA与显式双栈、完整地址集绑定、确定性所选地址及原Host验证TLS贯通GUI预览/审批/启用/失败说明/停用恢复/重启锁定。连接失败不自动换族；集合或别名变化撤销，映射/作用域/链路本地/特殊及未批准地址拒绝。IPv6仅本轮后端，前端监听/来源管理面仍IPv4；更广IPv6配置仍在完整M02范围，未假称完成。

一轮独审发现 pending DNS/TCP/TLS 预检可在取消后继续网络活动，已用有界可取消上下文及关闭等待修复；退出/身份配置/TLS版本撤权均取消未提交预检，既有已提交业务不回滚。完整配置或历史含IPv6需Schema11，旧4..10兼容；旧73136f4读取器实测拒绝11，必须兼容备份回滚，不能删字段降级。

最终运行源码的真实浏览器IPv6+IPv4两流程、24主题语言组合/窄屏、干净源码ARM64镜像 `6f3c649957f8a690fe3ac0c42b378881b492090ff25970400b747abfb211e821` 的ULA IPv6专项、IPv4 DNS及旧M02容器全流程通过，自有资源已清理。离线18+2编译仅编译资格；Go公告0可达/0导入包、另1未导入模块公告。npm外部依赖元数据提交因自动审批拒绝，本轮未执行，不冒称新扫描通过；历史OS43High未重扫。151前端测试与构建通过，664.02kB单块警告保留。最终完整格式/静态检查/race通过：core375.220s、server22.207s；strictUI自动审计0问题。详见本轮证据。

M02/M05仍部分；全27模块仍0完整/9部分/18计划。NAS/软路由等原生设备、其他OS真实运行、远端CI、独立语言/视觉/辅助技术及生产私钥托管/真实证书/公网均未资格验证。M04 stash和3旧peer、MySQL/Redis未动；不上传交付、不推送发布。下一步仅M02多目标/健康检查/显式故障策略完整流程，不跳模块。[本轮证据](evidence/m02-dns-ipv6/README.md)。


User explicitly reiterated on2026-11-02: Happy must install on NAS/soft routers and other devices; Docker is only one delivery method. This is a constraint on current M02, not permission to start another parallel module or install on real devices. No target brand/model was provided. No Synology/QNAP/OpenWrt/vendor compatibility is claimed.

| Candidate target | Current compile evidence | Current real run evidence | Remaining install/runtime qualification |
|---|---|---|---|
| macOS arm64 | App/core/identity/proof compiled | Authorized Mac mini native isolated GUI/API/TLS/WSS tests | Signed/notarized native packaging, service lifecycle, real upgrade/uninstall/data retention, device/perf/AX |
| macOS amd64 | App/identity/proof cross compiled | None | Native x86, packaging/service lifecycle and OS floors |
| Linux arm64 | App/core/identity/proof compiled; CGO-disabled product build | Native ARM64 Docker VM only; no physical NAS/router | Native executable/install, init/service manager, storage/permissions, kernel/libc/FS/device limits, upgrade/rollback/uninstall/data retention |
| Linux amd64 | App/identity/proof cross compiled; earlier candidate image/emulation subset | Earlier ARM-host emulation only; no physical x86/NAS qualification | Native executable and NAS/soft-router install/service/update/rollback/data lifecycle, OS/kernel/libc/cgroup/capability differences |
| Linux armv7 / 32-bit NAS/router candidates | Not in qualified matrix | None | Toolchain/dependency availability, CPU ABI/GOARM and hardware/kernel/RAM/endianness, full build/run/install first |
| Linux mips/mipsle / other router candidates | Not in qualified matrix | None | Actual supported toolchain/ISA/float ABI/endianness, hardware/kernel/storage/RAM and full build/run/install |
| Windows amd64/arm64 | App/identity/proof compiled; amd64 core-test compile | No qualified native Windows run | Native ACL/storage/lock/TTY/service/installer/upgrade/uninstall; access log and schedule custody remain fail-closed until verified |
| Vendor NAS packages / router firmware integration | Not built | None | User-selected model/OS/CPU inventory, vendor packaging rules/licensing, service/account/port semantics, data backup/restore/upgrade/uninstall on authorized test hardware |

## Completion definition

For each claimed supported target record exact OS/kernel/CPU/ABI/libc (where relevant), memory/storage budget and filesystem/custody behavior, build provenance, native install/start/stop/restart/boot service integration, least privilege/listen default and port conflicts, upgrade/failure rollback/data-format compatibility, uninstall-with-data-retention and explicit destructive purge policy. Verify actual TLS/name/clock/entropy/source locking, persistence and power interruption, UTF8/path/symlink/permission boundaries, resource admission and long-running load. No numeric low-resource/performance claim until measured on specified hardware.

CGO-disabled builds reduce libc coupling but do not prove arbitrary kernel/firmware/ISA compatibility. Vendor-specific paths, root/service permissions, trust stores, network interfaces, multicast/NAT/hardware operations must be adapters or explicit user configuration; they are not assumptions in core M02. Product data path stays CLI/configurable and no new mount is introduced for SNI. Existing process-only source is portable code; production persistent custody must have explicit platform policy and safely refuse unavailable protection rather than silently plaintext-store secrets.

M02 currently uses explicit high-port IPv4 loopback or approved private literal addresses; Docker-specific management/ingress options are opt-in deployment adapters, not core requirements. IPv6/dual-stack/low-port and every device/network combination remain open in m02-completion.md. Timestamp/clock/entropy/permissions unavailable or missing key source must refuse safely on every target.

Only current M02 code/qualification proceeds. Native packaging/device adapters are retained roadmap commitments, not new work started now. No actual NAS/router login, install, persistent access, security/network change or public deployment is authorized by this reminder. Existing six-target CI is preserved; cross builds remain labeled compile-only until native evidence exists.


M02 mixed-listener checkpoint256cfb4 (business source4ec5acf): classifier/lifetime/revocation use only portable Go net/http/crypto/tls/time and configured state paths. One bounded process timer per protected listener,64admitted peers plus existing global cap,5second classification bound; these are design/test resource limits, not measurements on NAS/router hardware. Actual current evidence is Mac native synthetic loopback and LinuxARM64 isolated Docker, with six-target compile-only matrix. Native install/service/upgrade/uninstall/data retention/physical clock and storage behavior remain required unqualified rows above.


M02 upgrade e599474/application3793903: Schema7 and path/domain policies use portable Go net/http/url/crypto/tls and unchanged configurable data path. No additional timer/mount/OS permission or Docker-only core assumption. Actual qualification is native Mac synthetic loopback and LinuxARM64 isolated Docker;18+2 cross-compiles remain compile-only. Schema4/5/6 compatibility and7 non-downgrade are tested; old binaries cannot read7 and rollback requires a compatible backup. Redirect credential/body/method/WS limits are product scope boundaries, not platform support claims. Persistent protection, physical-device install/service/upgrade/uninstall/data retention and low-resource measurements remain unqualified above.


M02 exact-IDNA cb35619 uses pure Go x/net/idna0.62.0/x/text0.43.0 with no resolver/network/device/OS service assumptions, extra mount or persisted secret. Current qualification native Mac synthetic loopback + LinuxARM64 clean Docker;18+2 builds compile-only. Same4/5/6/7 domain persistence/Schema7 rollback limitations and restart key lock apply. ASCII wire identity and strict profile rejection/legacy retention are explicit; IPv6/mapped/low-port/external ingress IDNA/platform/physical storage and low-resource qualifications remain open, not inferred from current tests. Strict Origin/CORS unchanged: use canonical URL for WS aliases. Plan.httpDomainMode is ephemeral review evidence, not a stored permission or migration. Future Unicode/profile/library upgrade needs actual fixture/compatibility gates; no full homograph or all-IDNA-profile compatibility claim.

M02 wildcard f0504cd keeps pure-Go IDNA/offlinePSL/net/http/crypto/tls, no platform resolver, Docker path, extra mount, OS permission or system trust assumption. First wildcard save upgrades to Schema8, including retained snapshots/TLS/identity writes;4..7 retain compatibility, no direct downgrade. Actual Mac synthetic loopback and clean LinuxARM64 Docker cover the bounded flow; six-target18+2 builds remain compilation only. Physical NAS/router/Windows/native-x86, install/service/upgrade/uninstall/data and resource/capacity qualification are unchanged/open. No remote device operations performed.

M02 backend DNS final runtime72f1fbe uses portable Go UDP/netip/context/atomic +existing x/net DNS codec, explicit resolver and literal target dialing, no cgo/system-resolver/OS service or Docker path assumption. Schema9 current/snapshot/private codecs tested with4..8 compatibility/no forced downgrade. Mac synthetic loopback and clean LinuxARM64 container qualify bounded A/AAAA/SOA/IPv4/fence workflows;18+2 fail-fast builds are compilation only. IPv6/dual-stack/CNAME/TCP-resolver and device/resource/OS-libc/install/service/upgrade/uninstall qualifications remain open; no real NAS/router accessed or modified.

M02 CNAME/TCP91bf248扩展仍纯Go显式UDP/TCP/netip/context，无系统解析/cgo/容器专用核心路径；选择性Schema10包括历史快照和身份恢复编码。原生Mac合成GUI/回环和完整源码LinuxARM64容器通过；18+2仅编译。当前IPv4受控子集，IPv6/原生NAS软路由OS-libc/低资源/安装服务升级卸载实机仍待。原先CNAME/TCP待项由本轮限定资格替代，历史记录不删。
