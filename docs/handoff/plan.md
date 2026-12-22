# 开发计划

2026-12-21 依据[产品方案](product.md)、[技术方案](architecture.md)、[当前进度](progress.md) 重排。不预设交付日期。每个工作项写明完成标准、验证方式和执行环境；状态随执行更新，「完成」只认验证证据，不认仓库里有代码。

执行顺序：先打通普通用户的入口（第一波、第二波），再把已经写完但缺验收的部分闭环（第三至五波），最后做平台扩展与整体检查（第六波），收尾统一更新文档并处理发布。各波之间没有硬依赖，发布前再汇总版本与验收证据。

## 摸底结论

重排前对仓库做了一轮只读核查，以下几处与原进度表的印象不同，直接影响排序：

| 领域 | 原进度表的表述 | 核查结果（代码位置） |
| --- | --- | --- |
| Docker 首设 | 只有问题定位 | 容器模式强制 HTTPS（`cmd/happy/docker_startup.go`），证书只能外部提供；首个管理员只能在本机控制终端创建（`cmd/happy/local_identity.go`），没有任何 HTTP 路由；没有默认密码策略；容器模式启动要求管理员已存在（`docker_owner_required`）。 |
| OpenWrt 补发 | 发布编排未接通 | 新标签的管线已接通：签名（`.github/workflows/openwrt.yml`）、上传 Release（`release.yml`）、发布软件源（`openwrt-feed.yml`）。没接的只有「向已有的 v0.1.3 Release 追加」：`scripts/plan-openwrt-first-append.py` 没有任何调用方（本轮已接上，见 B2）。GitHub 的 `openwrt-signing` 环境里没有密钥和变量。 |
| FRP / SMB | 单项停止需闭环 | 普通 TCP 模式的单项停止、精确回执和兄弟服务不受影响都已实现（`cmd/happy/frp_ordinary_tcp_linux.go`）；SMB 独立传输的强制注销和 A/B 隔离也已实现（`third_party/smb/retire_local.go`）。用真实 frpc/frps 和真实 SMB 客户端的验收测试存在，但默认跳过。 |
| 网盘 | 115、阿里云盘排在后面 | 两家都已有授权、目录、下载、上传日志和对账代码（`internal/cloudstorage/official115_*.go`、`alipan_*.go`）。缺口是官方服务和真实凭据的验收。 |
| Linux 升级恢复 | 候选代码在，缺实走证据 | 候选实现和单测齐全（`packaging/native/linux-systemd/internal/native/upgrade.go`、`forward_recovery_*.go`），但全部基于 FakeHost 和临时目录。 |
| 前端 | — | 没有 vue-router 和 i18n 库；后端已有匿名的 `GET /api/auth/mode`，可作为浏览器首设的入口。 |

## 工作项总表

状态取值：未开始 / 进行中 / 待外部条件 / 完成。下表为 2026-12-22 的状态，逐项证据见「执行记录」。

| 编号 | 优先级 | 工作 | 状态 |
| --- | --- | --- | --- |
| W0 | — | 基线：构建、静态检查、测试全部跑通并记录 | 完成 |
| A1–A8 | P0 | Docker 单 Compose 首设 | 完成（本机 Engine 与真实浏览器验收；未发布，amd64 主机未实跑） |
| B1–B4 | P0 | OpenWrt v0.1.3 正式补发 | B1 完成；B2 完成（工作流已在 `main` 上实跑）；B3 部分完成：25.12 的两个 APK 已追加到 Release 并发布软件源，用官方 rootfs 自带的 apk 验签安装通过；24.10 的两个 IPK 已发布但包内缺目录条目（设备上会漏装 53 个文件），修复已写好并验证、未发布，替换还是撤回待所有者决定；B4 待实机 |
| C1–C3 | P1 | FRP 和 SMB 验收 | C1、C2、C3 完成（开发容器内固定版本的真实客户端） |
| D1–D3 | P1 | Linux 跨版本升级与异常恢复 | D1 在实验虚拟机演练完成（安装、首设、启动、登录）；正式安装仍卡在 Release 记录合同；D2、D3 进行中：候选版、试验前进包、7 例执行器和真实主机上的升级路径已打通，7 例证据未产出（卡在未决任务的铺垫） |
| E1–E4 | P1 | 百度网盘 → 115 → 阿里云盘 | E1 完成；E2 样例通道的独立定时上传已补，其余待外部条件；E3、E4 待外部条件 |
| F1–F5 | P2 | NAS、其他平台和整体功能 | F2、F3、F4、F5 完成；F1 环境受限 |
| G1–G3 | — | 收尾：文档、进度、发布 | G1、G3 完成；G2 发布待所有者确认 |

## 执行记录（2026-12-22）

环境：macOS（arm64）上的 OrbStack Docker Engine（linux/arm64）；权威 Go 验证在 `happy-dev` 容器（`golang:1.27.5-bookworm`，以 `1000:1000` 运行）；前端用 Node 24。所有结论只认下列实跑输出。

| 编号 | 状态 | 证据 | 边界 / 卡点 |
| --- | --- | --- | --- |
| W0 | 完成 | 前端 `npm test` 5549 项、`npm run test:product` 5538 项通过，`lint`、`typecheck`、`format`、`build` 通过（见 [evidence/2026-12-22/web-tests.txt](evidence/2026-12-22/web-tests.txt)）；Go `test ./...` 在 `happy-dev` 内 43 个包一次跑完零失败（`-u 1000:1000`，umask 022，私有 `TMPDIR`；最后一遍是包含本轮全部改动的 11:44–12:03 那次，见 [evidence/2026-12-22/go-test.txt](evidence/2026-12-22/go-test.txt)）；`go vet ./cmd/... ./internal/... ./web` 无诊断。 | macOS 上 `go vet ./cmd/happy/` 会报 Linux 专属符号未定义，属预期。`internal/core` 另有一个对负载敏感的既有偶发失败（见文末）。 |
| A1–A8 | 完成 | A1、A2：`cmd/happy/container_init_test.go`、`internal/firstrun`（首次、重复、保留、权限、空目录与错盘拒绝）。A3、A4：`cmd/happy/first_run_test.go` 进程级测试（待首设 → 错码 409 → 认领 200 → 进程退出 0；无设置码不进入首设；登记失败后可续做）、`internal/server/first_run_test.go` 7 项。A5：`web/tests/first-run-setup.test.ts` 6 项（含 4 主题 × 6 语言矩阵）、`web/tests/first-run-model.test.ts`；真实 Chromium 走查 `scripts/verify-first-run-browser.mjs`。A6：`compose.yaml` + `scripts/test-compose-first-run.py` 6 项（真实 Compose 解析）。A7：README、`docs/docker-hub-install.md`、`docs/docker-advanced.md`。A8：`scripts/verify-compose-first-run.py` 在本机 Engine 输出 `compose_first_run_verified 39s`；浏览器走查输出 `browser_first_run_verified 10 steps`（首设与登录之外，另见 F3）。原始输出在 [evidence/2026-12-22](evidence/2026-12-22/README.md)。 | 与原计划的两处差异：根 Compose 是新增的 `compose.yaml`，`docker-compose.yml` 未改（摘要固定安装器逐字段比对它）；证书补了 Subject / Authority Key Identifier。镜像尚未发布，amd64 主机未用发布镜像实跑。 |
| B1 | 完成 | 所有者选择生成新密钥（2026-12-22）。`scripts/setup-openwrt-signing.sh` 生成了三对密钥（APK、APK 索引、IPK）；`openwrt-signing` 环境里现在有 3 个 secret（`OPENWRT_{APK,INDEX,IPK}_PRIVATE_B64`）和 6 个 variable（`…_PUBLIC_B64`、`…_PUBLIC_SHA256`），脚本按名字逐一核对通过。私钥在本机 `~/.config/happy/openwrt-signing`（目录 0700、文件 0600）。 | 私钥需要所有者妥善备份，不要重新生成。 |
| B2 | 完成 | `release-feed.py` 新增显式追加模式（`APPEND_VERSION`）：事件门只认默认分支上的手动触发；在原始提交 `479caea8` 的独立 worktree 里重建，产物记录、清单和软件源都绑定该提交；`append-original` 要求重建出的程序与 Release 上便携版、systemd 版两个包内的程序逐字节相同。`scripts/append-openwrt-first-release.py` 调用 `plan_append` / `staged_downloads`，只上传缺失的文件，每次写入前后各读一次 Release。工作流 `.github/workflows/openwrt-first-append.yml`：`publish` 关闭时只核对；打开才签名、追加、发布。离线测试 `packaging/native/openwrt-procd/tests/test_first_append.py` 13 项（macOS 与 Linux 容器均通过，既有 30 项回归通过），`web/tests/workflows.test.ts` 把新工作流纳入权限与密钥策略检查。真实数据实走（arm64 虚拟机）：`native` 作业从空编译缓存重建，amd64、arm64 程序与已发布的四个包逐字节相同；`packages` 作业的 `prepare` 步骤通过。输出见 [evidence/2026-12-22/openwrt-first-append.txt](evidence/2026-12-22/openwrt-first-append.txt)。随后在 GitHub 上实跑：追加编排和三处修正（显式工具链版本；规划前先取原始提交的 worktree；规划同时下载 Release 工件）推到了 `main`（`da185c12`、`440b3ea3`、`e8afa3cd`、`e06a28f2`），`publish=false` 通过，`publish=true` 完成签名与追加；另加了续跑用的两个可选输入 `resume_from_run`、`resume_feed_sha256`。见 [evidence/2026-12-22/openwrt-first-append-publish.txt](evidence/2026-12-22/openwrt-first-append-publish.txt) 第 2 节。 | 后三处修正只在 `main` 上，分支 `handoff-execution` 没有。 |
| B3 | 部分完成 | 所有者决定「向 v0.1.3 追加」后执行（2026-12-22）。Release v0.1.3 现有 14 个资产：原有 6 个未动，新增 4 个安装包、3 个公钥、`openwrt.json`；匿名读回的摘要与清单、GitHub API 一致；软件源分支 `openwrt-feed` 指向 `4f365c5e…`，`stable/` 与 `v0.1.3/` 两处的包与 Release 逐字节相同。**25.12 通过**：用 25.12.6 官方 rootfs 自带的 apk 3.0.5（x86/64 在 amd64 仿真容器，armsr/armv8 在 arm64 容器）走 README 的步骤——不带公钥索引被拒、带公钥通过、固定提交的源、候选核对 `apk-index-candidate-matched`、取回的包验签 `OK` 且与 Release 字节相同、`apk add happy=0.1.3-r0` 真实安装成功且文件齐全，两个架构都通过。**24.10 有缺陷**：`usign`（固定源码版本）验两个架构的 `Packages.sig` 均通过（篡改、另一把密钥均被拒），索引的 `SHA256sum` 与 Release 上的 IPK 相同；但用 24.10.8 官方 rootfs 自带的 opkg 真实安装时暴露问题——`data.tar.gz` 只有 56 个文件条目、没有目录条目，opkg 不创建上级目录，`/usr/libexec/happy/openwrt-split-uci.uc` 与 `/usr/share/doc/happy/` 下 52 个文件（含 `manifest.json`）不会落盘，只装上 3 个文件。修复在 `build-signed-ipk-feed.py`：生成时写入每个文件的全部上级目录条目，校验器要求目录条目恰好出现、元数据规范、顺序正确；新测试覆盖 8 种畸形布局，IPK 相关 7 个模块 43 项通过；整个打包目录在 arm64 容器里的失败项与未改动的基线逐项相同，在 amd64 仿真容器里修复版没有基线没有的失败。用修复后的工具、同一份程序重建两个架构的 IPK，再让官方 opkg 从签名的本地实验源安装：`opkg install` 退出 0，56 个文件与包内清单逐项相同（x86_64 与 aarch64_generic）。输出见 [evidence/2026-12-22/openwrt-first-append-publish.txt](evidence/2026-12-22/openwrt-first-append-publish.txt)。 | **已发布的 24.10 IPK 仍是缺陷版本**，不能用于安装；修复只在 `handoff-execution` 上，未合入 `main`，未发布。追加工具按设计不替换已有资产，软件源也不重发同版，替换或撤回都要所有者决定（见文末第 8 项）。签名与发布在 GitHub 的环境里用正式密钥完成；本机只用了公钥和一次性实验密钥。以上都是官方 rootfs 的 chroot，不是路由器。 |
| B4 | 未执行 | — | 实机的安装、升级、卸载待路由器；24.10 要等缺陷处理后再做。 |
| C1 | 完成 | `TestOrdinaryTCPActualStockOwnedHostStopsOnlyA` 在 `happy-dev` 内通过（3 个子场景）：frp v0.72.0 linux_amd64（摘要固定），测试二进制以 amd64 仿真运行。断言覆盖：A 的原连接关闭、中继不再接受 A 的新连接、B 的原连接与中继进程不受影响。输出存 [evidence/2026-12-22/frp-acceptance.txt](evidence/2026-12-22/frp-acceptance.txt)。 | 仿真环境；amd64 物理机未实跑。 |
| C2 | 完成 | `TestSMBSavedTwoAccountsOwnerHardLogout`、`TestSMBSavedWorkspaceOwnerHardLogout` 在 `happy-dev` 内通过：smbprotocol 1.17.0 + pyspnego 0.12.1（摘要固定）。强制注销 A 后 A 的旧会话失效、重登被拒，B 的原连接读写不受影响，C 的读不受影响。输出存 [evidence/2026-12-22/smb-acceptance.txt](evidence/2026-12-22/smb-acceptance.txt)。 | 只覆盖这一种固定版本客户端；samba、Windows、macOS 原生客户端未测。 |
| C3 | 完成 | 「默认共用连接的模式只能暂停单个账号的数据访问，要单独断开须选专属连接」已写在 `docs/smb-local-serve.md`「只断开一个账号的连接」一节。新增 `cmd/happy/smb_saved_dialect_mix_wire_linux_test.go`，用同一固定版本客户端补测：3.0.0、3.0.2、3.1.1 三种方言下轮流注销 b、a、c；三个账号各用一种方言、被注销的账号占两条连接；客户端把 b、c 塞进 a 的连接（被拒，登录失败）；不要求加密的 2.1 客户端（服务端仍拒绝）、2.0.2（不协商）。每种组合都断言：被注销账号的连接全部关闭、它在任一方言上重新登录被拒；其余账号的原会话、原句柄照常读取，还能新开连接登录。新旧四个线缆测试各连跑 20 遍无失败。输出见 [evidence/2026-12-22/smb-acceptance.txt](evidence/2026-12-22/smb-acceptance.txt)。 | 仍只覆盖 smbprotocol 这一种客户端（NTLM 认证）；samba、Windows、macOS 原生客户端和 Kerberos 未测；物理机未实跑。 |
| D1 | 实验演练完成；正式安装仍卡在 Release 记录合同 | v0.1.3 的 systemd 包、`SHA256SUMS.release`、`release.json` 已匿名下载，摘要与 GitHub API 的资产摘要逐一相同。OrbStack Linux 虚拟机 `happy-d-wave`（systemd 255、btrfs、cgroup v2）经三处处理后 `preflight --operation install` 返回 `preflight_passed`：账号查找只用本地文件；服务账号不可登录；挪开 OrbStack 环境让 systemd 生成的两个 LXC 标记（`/run/systemd/container`、`/run/systemd/system/service.d`）。每一步的 A/B 输出见 [evidence/2026-12-22/linux-native-d1.txt](evidence/2026-12-22/linux-native-d1.txt)。 | 安装助手交接被拒，确切原因：`from-release` 在「是否为正式 Release」处 `KeyError: 'mode'`——v0.1.3 的 `release.json` 没有 `mode`、`products`、`linuxInstallerHelpers`，`releaseScope` 是 `linux-native`；直交通道只收 ABI 1 清单，而 v0.1.3 的包是 ABI 2（`expected matching native Linux ABI1 manifest`）。包本身没问题：它与接收脚本期望的「仅全新安装、同版重启」清单逐字段相同；本地用正式格式的模拟记录跑同一条命令，两个版本的脚本都交接成功（`helper_staged_not_executed`）。所以缺的只是 Release 记录里的字段和一份独立批准的助手摘要——需要所有者决定（见文末第 6 项）。另：默认的 Ubuntu 24.04（`passwd: files systemd`）过不了 `preflight` 的账号来源检查。所有者选定「先在实验虚拟机演练」后，用模拟记录交接出的助手完成了 v0.1.3 的安装（事务停在 `reload_intent` 后经 `reconcile` 读出、`finish-install` 收尾）、首个密码策略导入、真实控制终端上的首个管理员初始化、启动、登录和一处配置改动；输出见 [evidence/2026-12-22/linux-native-d1-rehearsal.txt](evidence/2026-12-22/linux-native-d1-rehearsal.txt)。演练里另记下两点环境特性：镜像自带的 LXC 生成器会让安装助手拒绝，以及 OrbStack 的 btrfs 通过同一个描述符列目录会读到过期内容，使策略导入脚本的最后一次核对误报「未确认」（文件本身正确）。 |
| D2、D3 | 进行中 | 候选版（`7eaf1374`，arm64）在实验虚拟机的干净检出里构建成功，试验前进包用仓库的打包脚本打出（`abi2-forward-bundle-built`）。7 例的执行器 `scripts/native-forward-evidence.py` 已写好（`run` / `evidence` / `trial`；试验包用标明「占位、非证据」的追踪，正式包用真实追踪，两者是同一份程序），尚无单元测试、没有整跑过。真实主机上验证了：旧版停止后重开；候选版用试验包做升级预检通过；服务停止时的升级是「装好不起」（升级沿用升级前的运行状态）；已完成的事务不能 `restore-old-selection`；用候选助手卸载并保留数据后，两个助手都拒绝拿旧包复用保留数据（升级只进不退，v0.1.3 的助手直接报 `manual_recovery_required`）；硬杀之后要先 `systemctl reset-failed` 才能收尾停止事务；文件盘登记用 v0.1.3 自己的 `folders-enroll` 在真实终端上完成。输出见 [evidence/2026-12-22/linux-native-d2-groundwork.txt](evidence/2026-12-22/linux-native-d2-groundwork.txt)。| 7 例证据没有产出。`unresolved-jobs-refuse` 要先有一个真实的未决任务：冷检查只统计状态里 `running` / `unknown` 的任务和平铺文件库里没进索引的数据块；助手管理的部署在本机 HTTP 上够不着能产生运行中任务的操作，两次真实的中断上传之后都是 0，剩下「发布窗口内崩溃」一条路还没打通。其余铺垫：让候选版启动失败要用升级窗口内抢端口的方式，脚本未写；执行器的用例顺序要调整（文件盘登记提前，故障注入前不停旧版）。正式跑之前要重置主机、重新登记文件盘、从最终提交重建候选版（程序里嵌着提交号）。顺带发现一个产品问题：助手管理的安装只提供本机 HTTP，而文件夹库接口要求管理端 HTTPS，登记之后的文件夹功能在这种部署里用不了（见文末第 9 项）。 |
| E1 | 完成 | `docs/cloud-storage/provider-scope.md`：百度、115、阿里云盘各一张六项 × 代码 / 自建验证 / 正式服务的矩阵，附代码位置与缺口清单。 | 三家「正式服务」列全部未验证。 |
| E2 | 样例通道部分完成；其余待外部条件 | 「115、阿里云盘各加一个独立定时上传任务」已做：任务类型 `115-upload`、`alipan-upload`（internal/server/storage_schedule.go），HTTP `upload-schedule/status、start、stop`（阿里云盘另有 `check`），轮次复用配对任务的规划、保存选择、回执和停轮核对，只是不规划下行（internal/cloudstorage/baidu_pair_plan.go `uploadOnlyCatalog`、reference115_pair.go `RunUpload`、alipan_pair.go `RunUpload`）；工作区两个通道各多一个「定时上传」面板，六种语言。验证：云盘层单元测试（阿里云盘样例轮次三种情形、规划辅助函数）、服务端单元测试（分类、循环状态、窗口、回执）、真实 Chromium 端到端 `TestRegionalOneWayUploadSchedules`（两个通道各：上传一次、远端独有文件不导入、下一轮空转、停止），既有阿里云盘配对的两个浏览器测试回归通过。输出见 [evidence/2026-12-22/cloud-one-way-upload.txt](evidence/2026-12-22/cloud-one-way-upload.txt)。 | 只能在自建样例通道上验证：两家的官方写入通道缺位，官方通道的定时上传仍是「否」。其余缺口都卡在外部证据：115 官方「不存在才创建」的原子性与回执丢失恢复、阿里云盘官方写入阶段的资格证据、百度真实下载 CDN 来源；阿里云盘配对不跨重启是现有设计有意为之，要改需产品决定。 |
| E3、E4 | 待外部条件 | — | 需各平台授权应用与账号；不用个人账号抵充。 |
| F1 | 环境受限 | 群晖：CI 跑的 3 项生命周期测试在带真实用户账号的干净 Debian 容器内通过（本机实跑，无网络）。威联通：自有启动的 Go 测试通过。 | 完整离线套件跑不绿：群晖 309 项里 69 失败、31 错误（同一干净容器）；`happy-dev` 内 uid 1000 没有 passwd 条目，脚本直接拒绝，且缺 QDK / fnpack / node。需要 CI 或各平台的构建环境。 |
| F2 | 完成 | 首设页 4 主题 × 6 语言矩阵（已存主题被绘制、页面语言等于已存语言）、首设页六语言文案完整性。新增登录页六语言遍历 `web/tests/sign-in-six-locales.test.ts`：六种语言各自显示本语言的标题、说明、标签、显示密码按钮和登录按钮，页面语言等于已存语言，非英语页面不回退英文，页面上没有未翻译的键名；密码错误的提示和随后的成功登录也按语言各走一遍。主题应用、切换与深色图标另有既有测试。 | 控制台内各模块的文案完整性由各模块既有测试负责，没有另做全控制台遍历。 |
| F3 | 完成 | 真实 Chromium、390 × 844，十个步骤（[evidence/2026-12-22/browser-first-run.txt](evidence/2026-12-22/browser-first-run.txt)）：24 种主题 × 语言组合下首设表单可填，44px 触控目标、无横向溢出；错码被拒后账号保留；完成设置后登录进控制台；点浮球打开助手面板（不出屏、44px 目标）再关上；文件库经自己的审阅完成初始化；在文件页选文件 → 发送 → 审阅 → 确认 → 列表出现（名称、大小 52 字节、活动状态、可下载）；把刚上传的文件下载回来，字节与上传的一致。每一步都断言页面没有横向溢出。 | 走查覆盖首设、登录、浮球、上传、下载这几个核心操作；其它模块的窄屏实走没做，视口跨过媒体查询断点的瞬间没测。 |
| F4 | 完成 | Go 测试：`/api/mcp/grants/execute` 与 `revoke` 在 `confirm: false` 时回 `400 confirmation_required`，字段缺失或类型错误回 `invalid_input`，都到不了授权存储。`preferences.set-name` 流程 `web/tests/assistant-set-name-flow.test.ts` 3 项：含控制字符或超过 32 个码点的名字先预览最终值（确认前不写存储），取消不改任何东西，确认后只保存预览过的那个值；名字里的标记只按纯文本显示；六种语言下命令、审阅、确认、读回各走一遍。 | — |
| F5 | 完成 | `docs/feature-coverage.md`：45 项，已实现 19、部分 25、未做 1。 | — |
| G1 | 完成 | `progress.md` 已按本轮证据更新。 | — |
| G2 | 待所有者确认 | 新版本 Release、Docker Hub 镜像、向 v0.1.3 追加 OpenWrt 文件、发布软件源。 | 均为对外动作，未执行。本轮改动已按所有者的决定提交到分支 `handoff-execution`（未推送）。 |
| G3 | 完成 | 本节、`progress.md`、[compose-first-run 实施计划](../superpowers/plans/2026-12-21-compose-first-run.md) 的执行记录。 | — |

执行中顺带修掉的问题（都不在原工作项里）：

- 证书缺 Authority Key Identifier（见 A1–A8 行），浏览器外的严格 TLS 客户端会直接拒绝。
- `internal/core/shared_tls_memory.go`：父上下文取消后，共享 TLS 内存会话由另一个协程异步关闭，`Exchange` 没有同步检查，取消后紧接的一次交换偶尔仍被接受（`TestSharedTLSMemoryActualSigningCancellationDeadlineAndClose` 空闲机器上约 1/6 概率失败）。现在 `Exchange` 同步拒绝，40 次连跑通过。
- `docs/docker-hub-install.md` 的升级步骤原来只给 `pull` 设了新标签，随后的 `up` 会回到默认版本；已改为两次命令用同一个 `HAPPY_IMAGE`。
- `go.mod` 里 coraza、creack/pty、gorilla/websocket、protobuf 四个直接依赖原标成 indirect，已改正，版本没变。
- `internal/core` 测试取空闲端口的方式会让一次取到的几个地址重复（端口紧张时），导致 `http_rule_conflict` 偶发失败；新增 `freeAddresses` 并改了三处测试（见文末）。

既有偶发失败的处置（输出见 [evidence/2026-12-22/go-free-addresses.txt](evidence/2026-12-22/go-free-addresses.txt)）：`TestHTTPTransferUnknownActualEvidenceBeforeClosure` 在全量测试与镜像构建同时运行时失败过一次（`preview actual-root1 http_rule_conflict`）。原因已查到：测试用 `freeAddress` 逐个「探测空闲端口、立刻关闭」取三个地址，端口紧张时内核会把刚释放的端口再发一次（容器里实测：不占端口 3000 次里 1 次，占住 2 万个端口后 30 次），两个监听同地址就被配置校验拒绝。已新增 `freeAddresses`（同时占住再一起释放），三处一次取多个地址的测试改用它。同包另一个测试 `TestHTTPTransferUnknownAllWritesPoolAuth` 在加固后的第一次组合重复里失败过一次（第 769 行 `invalid_spec`），之后 4060 个子测试（含带负载的 2080 个）没有复现，原因未定位，它的夹具没有改。

## W0 基线

| 编号 | 工作 | 完成标准 | 验证方式 |
| --- | --- | --- | --- |
| W0.1 | 前端基线 | lint、类型检查、单元测试、构建全部通过 | `web/` 下 `npm run lint`、`npm run typecheck`、`npm test`、`npm run build` |
| W0.2 | Go 基线 | 编译和 vet 通过；测试无失败 | Linux 容器内 `sh scripts/go.sh build/vet/test ./cmd/... ./internal/... ./web` |

说明：这个项目的权威验证环境是 Linux。大量测试（容器模式、FRP、SMB）只在 Linux 上编译，macOS 上 vet 会报两个平台专属的符号未定义。

## 第一波：Docker 单 Compose 首设（P0）

目标：干净 Linux 主机只用根目录 Compose 和官方镜像，`docker compose up -d` 后在浏览器完成管理员首设。任务级实施计划见 [compose-first-run](../superpowers/plans/2026-12-21-compose-first-run.md)。

| 编号 | 工作 | 完成标准 | 验证方式 |
| --- | --- | --- | --- |
| A1 | 容器首启初始化 | 应用卷为空时生成独立 CA、管理端证书、首设密码策略和认领票据；文件属主 `10001`、权限 `0600`；已有文件一律保留；重复执行结果不变 | Go 单元测试（Linux）：首次、重复、保留、文件权限 |
| A2 | 存储目录校验 | 首次要求目录为空，非空且无本产品标记时拒绝；拒绝把应用目录挂成文件目录或反过来；拒绝同一目录同时挂两处 | Go 单元测试 + 真实挂载场景 |
| A3 | 待首设状态的启动准入 | 管理员尚未创建、且认领票据未使用时，容器模式可以启动，只提供首设所需接口；票据已使用但无管理员时回到现有的 `recovery` 拒绝，不重新发票据 | 进程级测试（Linux） |
| A4 | 浏览器首设接口 | 凭认领票据创建首个管理员并把已挂载的文件目录登记为文件库；票据一次性、常量时间比较、失败限速；无票据的访问无法创建 | Go 测试：正确、错误、重放、限速、已消费 |
| A5 | 首设页面 | 登录页在待首设状态显示设置码、用户名、显示名、两次密码；六种语言齐全；移动端可完成 | 前端测试 + 真实浏览器走一遍 |
| A6 | 根 Compose | 只需设置文件目录一处；镜像默认指向官方版本；已登记的旧实例用新文件 `up` 不重建账号 | Compose 配置解析测试 + A8 |
| A7 | 文档 | README 和 `docs/` 的 Docker 安装说明改为新流程，旧的摘要固定安装方式保留为高级用法 | 文审 |
| A8 | 真实 Docker Engine 验收 | 干净环境 `docker compose up -d` → 首设 → 登录 → 写文件 → 重启后账号、配置、文件都在；错盘被拒；无票据不能接管 | 验收脚本在本机 Docker Engine（linux/arm64）实跑并留输出 |

设计决定（可在执行中纠正）：

- 证书在容器内自签，浏览器首次访问会提示不受信任。管理端仍只绑定宿主 `127.0.0.1`，远程访问沿用 SSH 隧道。
- 认领票据是打印在容器日志里的一次性设置码，只有能读宿主日志的人拿得到。
- 首设密码策略用内置的基线清单，不捆绑第三方数据集；之后可替换。
- 存储目录由一次性的初始化步骤以 root 校验并设置属主，只处理空目录或带本产品标记的目录，不做递归修改。

## 第二波：OpenWrt v0.1.3 正式补发（P0）

| 编号 | 工作 | 完成标准 | 验证方式 |
| --- | --- | --- | --- |
| B1 | 签名密钥就位 | 三对独立密钥（APK 包、APK 索引、IPK 软件源）进入 `openwrt-signing` 环境的 secret 和变量 | `gh secret/variable list --env openwrt-signing` 只看名字 |
| B2 | 追加编排 | 新增可手动触发的工作流：取原版同源两架构产物 → 签名 → 生成软件源 → 用 `plan-openwrt-first-append.py` 核对 → 只上传缺失的 OpenWrt 文件到 v0.1.3，不碰 Linux 文件 | 离线测试（无网络、无密钥） |
| B3 | 发布 | v0.1.3 Release 多出 4 个安装包、3 个公钥和清单；软件源分支对外可读，用公钥能通过软件包工具验签安装 | 发布后匿名读回核对；实机安装待路由器 |
| B4 | 实机验收 | 指定固件和设备上安装、升级、卸载 | 待实机 |

外部条件：密钥（B1 已完成）。追加已按所有者决定执行（B3，见执行记录）。

## 第三波：FRP 和 SMB 验收（P1）

| 编号 | 工作 | 完成标准 | 验证方式 |
| --- | --- | --- | --- |
| C1 | FRP 真实中继验收 | 普通 TCP 模式下只停止选定的 A：A 的原连接关闭、新连接被拒；B 的原连接继续、新连接可用；中继进程不重启 | 运行 `cmd/happy/frp_ordinary_tcp_actual_stock_amd64_linux_test.go`（默认跳过，需固定版本的 frpc/frps） |
| C2 | SMB 真实客户端验收 | 强制注销 A 后，A 的旧会话失效、重新登录被拒；B 的原连接和读写不受影响；C 的读不受影响 | 运行 `cmd/happy/smb_saved_two_accounts_wire_linux_test.go`（默认跳过，需两个固定版本的客户端 wheel） |
| C3 | 更广组合 | 旧共享 SMB 模式只支持数据冻结这一点在文档里写清；补测更多客户端与账号组合 | 测试 + 文档 |

## 第四波：Linux 跨版本升级与异常恢复（P1）

| 编号 | 工作 | 完成标准 | 验证方式 |
| --- | --- | --- | --- |
| D1 | 准备真实主机环境 | 一个带 systemd 的 Linux 环境，装入公开的 v0.1.3 原生包并完成首设 | 本机用 OrbStack 的 Linux 虚拟机；证据注明是虚拟机 |
| D2 | 实走升级 | 对候选版实走停止、备份、切换、启动；配置和独立文件目录保持 | 操作记录 + 前后文件摘要 |
| D3 | 故障恢复与拒绝回旧 | 在故障点验证 `restore-verified-application` 能恢复并保留配置与文件；候选运行过后选择旧版被 `old_selection_forbidden` 拒绝 | 操作记录 |
| D4 | 实机 | 物理机上的同一流程 | 待实机 |

## 第五波：百度网盘 → 115 → 阿里云盘（P1）

每个服务按六项依次验收：授权范围、目录浏览、精确下载/导入、定时上传、双向同步、超时丢回执的核对。自建测试与官方服务分开记录。

| 编号 | 工作 | 完成标准 | 验证方式 |
| --- | --- | --- | --- |
| E1 | 能力矩阵 | 三家各出一张「六项 × 已实现 / 自建验证 / 官方验证」的表，写进 `docs/cloud-storage/provider-scope.md` | 对照代码与现有测试逐项标注 |
| E2 | 补代码缺口 | 矩阵里标为未实现的项补上实现和自建测试 | Go 测试 |
| E3 | 百度官方验收 | 定时上传、双向同步、真实凭据授权边界在官方服务上通过 | 待授权应用与账号 |
| E4 | 115、阿里云盘官方验收 | 同上 | 待授权应用与账号；115 官方审核入口暂停、阿里云盘官方连接默认禁用 |

外部条件：官方验收需要各平台的授权应用和账号，不用个人账号抵充。

## 第六波：NAS、其他平台和整体功能（P2）

| 编号 | 工作 | 完成标准 | 验证方式 |
| --- | --- | --- | --- |
| F1 | NAS 三平台 | 群晖、威联通、飞牛的包能从源码构建并通过各自的离线测试；生命周期（首装、升级、恢复）写明待实机 | 运行 `packaging/native/{synology,qnap,fnos}/tests` |
| F2 | 显示与语言 | 四主题 × 六语言 × 核心状态有测试覆盖；新增界面六语言齐全 | 前端测试 |
| F3 | 移动端 | 核心操作在窄屏下可完成 | 前端测试 + 真实浏览器 |
| F4 | 瑞兽与 MCP | 授权规则不变：同等等授权、影响大的动作先预览再确认；检查覆盖的操作清单 | 现有测试 + 文档 |
| F5 | 功能覆盖清单 | 对照 Lucky 的工作流列出「已实现 / 部分 / 未做」，作为后续依据 | 文档 `docs/feature-coverage.md` |

## 第七波：收尾

| 编号 | 工作 | 完成标准 |
| --- | --- | --- |
| G1 | 进度 | `progress.md` 按实际证据更新，区分已发布、实验环境验证、待实机验收 |
| G2 | 发布 | 新版本 Release 和 Docker Hub 镜像（不替换 v0.1.3）；OpenWrt 补发。均为对外动作，需所有者确认后执行 |
| G3 | 交接 | 本计划和实施计划标注最终状态，未完成项写清卡在哪 |

## 需要所有者决定或提供的事项

1. ~~OpenWrt 签名密钥：用已有的（请给位置）还是生成新的。~~ 已决定：生成新的（2026-12-22，已完成，见 B1）。
2. 发布动作：新版本、Docker Hub 推送、向 v0.1.3 追加 OpenWrt 文件、发布软件源。
3. 网盘官方验收所需的授权应用和账号。
4. OpenWrt 路由器、群晖、威联通、飞牛实机。
5. ~~OpenWrt 是向 v0.1.3 追加，还是随下一个版本发布。~~ 已决定：向 v0.1.3 追加（2026-12-22，已执行，见 B3）。
6. Linux 原生安装助手的交接与 v0.1.3 的 Release 记录对不上（见 D1）。所有者已选定「先在实验虚拟机演练」，已完成（安装、首设、启动、登录）。Release 记录本身怎么处理仍待决定，三条路：让接收脚本接受首次发布的简式记录（由使用者另行批准助手摘要，不再与 Release 记录交叉核对）；重发 v0.1.3 的 `release.json`，补上 `mode`、`releaseScope`、`products`、`linuxInstallerHelpers`（改已发布的 Release；本地模拟已确认这样改后交接能走通）；或让直交通道接受 ABI 2 的「仅全新安装、同版重启」包。原先写的第三条路「v0.1.3 用直交命令」按现有代码走不通——直交通道只收 ABI 1。
7. ~~提交与推送：本轮改动都在工作区（分支 `handoff-execution`），未提交。~~ 已决定：提交到当前分支，不推送（已完成）。
8. **已发布的 24.10 IPK 有缺陷，怎么处理**（见 B3）。Release v0.1.3 上的 `happy_0.1.3-r0_{x86_64,aarch64_generic}.ipk` 和软件源 `openwrt-feed` 的 24.10 目录现在都是缺陷版本，按 README 在 24.10 设备上安装只能落盘 3 个文件。25.12 的 APK 不受影响。修复已写好并验证，在分支 `handoff-execution` 上。三条路：
   - **替换（建议）**：修复合入 `main` 后，用正式密钥重签两个 IPK，删掉 Release 上的两个 IPK 和 `openwrt.json`（它记录了 IPK 的摘要）再补传新的，软件源分支追加一个提交替换 `stable/24.10`、`v0.1.3/24.10` 和两处 `openwrt.json`；APK 与公钥不动。现有工具按设计拒绝这两件事（不替换已有资产、不重发同版），需要再写一段一次性的受控流程。软件源今天才发布、尚未公告，此刻替换影响最小。
   - **撤回**：从 Release 和软件源去掉 24.10 的文件（`openwrt.json` 同样要改），24.10 随下一个版本发布。
   - **保持现状并标注**：在 Release 说明里写明 24.10 暂不可用，修复随下一个版本发布。最省事，但公开的 `stable/24.10` 源会一直提供有缺陷的包，直到下一版覆盖。

   无论选哪条，修复都要先合入 `main`，下一版的签名管线才会产出正确的 24.10 包。处理完之后，去掉 `packaging/native/openwrt-procd/README.md`「从已验签的软件源首次安装」里关于 v0.1.3 首批 24.10 IPK 不能安装的提示。
9. **产品问题：助手管理的原生安装用不了文件夹库。** systemd 单元的启动命令固定为 `-listen 127.0.0.1:16666 -data … -password-policy …`，只提供本机 HTTP；而 `/api/files/folders*` 返回 `tls_required`。`docs/files/owned-folders.md` 让用户在 systemd 流程里登记独立文件盘，再「通过管理端 HTTPS 登录」使用，这一步在助手管理的安装里走不通。要不要在候选版里处理（例如让单元支持可选的管理 HTTPS 输入），或先改文档说明只有手动 HTTPS 启动的方式可用，需要所有者决定。
