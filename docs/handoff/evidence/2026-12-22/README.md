# 2026-12-22 执行证据

对应 [plan.md](../../plan.md)「执行记录（2026-12-22）」。环境：macOS（arm64）上的 OrbStack Docker Engine（linux/arm64）；Go 验证在容器 `happy-dev`（`golang:1.27.5-bookworm`，以 `1000:1000` 运行，`umask 022`，`TMPDIR=/work/.cache/tmp`）；前端用 Node 24.13.0。文件里不含设置码或密码。

| 文件 | 内容 | 产生命令 |
| --- | --- | --- |
| `compose-first-run.txt` | 真实 Docker Engine 首设验收：首设 → 登录 → 上传 → 宿主目录可见 → 重建后保留 → 三种错盘被拒 | `python3 -IBS scripts/verify-compose-first-run.py --image docker.io/fooololo/happy:first-run-local --pull-policy never --port 17666 --subnet 172.30.93.0/24 --engine-storage` |
| `browser-first-run.txt` | 真实 Chromium（无头 Microsoft Edge + `playwright-core`）走查，10 步：390 × 844 下 24 种已存主题 × 语言组合、错误设置码、完成设置、重启后登录、浮球开关、文件库初始化、上传、下载回读；桌面登录。末行是上传后宿主文件目录的核对 | `node scripts/verify-first-run-browser.mjs https://localhost:17667 <私有设置码文件>`，实例由验收脚本的 `Deployment` 起在首设模式 |
| `web-tests.txt` | 前端全量：`npm test`、`npm run test:product`、`npm run typecheck`、`npm run lint`、`npm run format`、`npm run build` | `web/` 下依次执行 |
| `frp-acceptance.txt` | C1：真实 frp v0.72.0 中继上的单项停止（3 个子场景） | 容器内 `GOARCH=amd64 CGO_ENABLED=0 HAPPY_OWNED_ORDINARY_TCP_LOOPBACK=1 HAPPY_OWNED_ORDINARY_TCP_FRPC=… HAPPY_OWNED_ORDINARY_TCP_FRPS=… sh scripts/go.sh test ./cmd/happy/ -run TestOrdinaryTCP -count=1 -v` |
| `smb-acceptance.txt` | C2：真实 SMB 客户端（smbprotocol 1.17.0 + pyspnego 0.12.1）上的强制注销；C3：不同方言（3.0.0、3.0.2、3.1.1、2.1、2.0.2）与账号组合（轮换被注销账号、两条连接、同连接加入他账号被拒）下的隔离，新旧测试各连跑 20 遍 | 容器内 `HAPPY_TEST_SMB_WHEEL_ROOT=… sh scripts/go.sh test ./cmd/happy/ -run "TestSMBSaved(TwoAccounts\|Workspace)OwnerHardLogout" -count=1 -v` |
| `go-race.txt` | 首设相关包的竞态检测 | 容器内 `sh scripts/go.sh test -race -count=1 ./internal/firstrun/ ./internal/server/ -run "FirstRun\|Ticket\|GeneratedBundle\|BaselinePolicy\|Init"` 与 `./cmd/happy/ -run "FirstRun\|ContainerInit\|Health"` |
| `go-test.txt` | Go 全量 `test ./...` 的逐包结果 | `docker exec -u 1000:1000 happy-dev sh /work-go.sh test ./... -timeout 60m -count=1` |
| `go-free-addresses.txt` | `internal/core` 偶发失败：取空闲端口的重复率测量（不占端口 1/3000，占住 2 万个端口 30/3000）、加固的改动、加固前后的重复运行 | 容器内 `sh /work-go.sh test ./internal/core/ -run … -count=…`；测量程序见文内 |
| `linux-native-d1.txt` | D1：原生 Linux 主机准备的 A/B（账号查找、不可登录的服务账号、OrbStack 环境的 LXC 标记）到 `preflight_passed`；v0.1.3 包的摘要核对；安装助手交接的确切拒绝原因；用正式格式模拟记录的交接结果 | 虚拟机 `happy-d-wave`：`happy-native preflight --operation install …`；`python3 -IBS scripts/receive-native-helper.py from-release …` |
| `linux-native-d1-rehearsal.txt` | D1 演练（经所有者同意，在实验虚拟机里）：用模拟记录交接出的助手安装 v0.1.3（安装事务结果不明 → `reconcile` → `finish-install`）、首个密码策略导入（含 OrbStack btrfs 列目录过期的对照实验）、真实控制终端上的首个管理员初始化、启动、登录和配置改动；文末列出 D2 所需 7 例真实二进制证据的现状 | 虚拟机 `happy-d-wave`：`happy-native preflight/install/reconcile/settle/review-first-owner/start/diagnose`；`scripts/import-linux-first-policy.py`；伪终端驱动 `initialize-interactive` |
| `cloud-one-way-upload.txt` | E2：115、阿里云盘各自的独立定时上传任务——云盘层与服务端单元测试、真实 Chromium 端到端（两个通道：上传一次、远端独有文件不导入、下一轮空转、停止）、三个既有浏览器测试回归 | 容器内 `sh /work-go.sh test ./internal/cloudstorage/ ./internal/server/ -run …`；`HAPPY_TEST_ONE_WAY_UPLOAD=1 HAPPY_REGIONAL_CHROMIUM=… sh /work-go.sh test ./internal/server/ -run TestRegionalOneWayUploadSchedules`（Chromium 156 + Xvfb，`LANG=C.UTF-8`） |
| `openwrt-first-append.txt` | B2：追加编排的离线测试（macOS 与 Linux 容器）、工作流语法检查；arm64 虚拟机 `happy-d-wave`（Go 1.27.5、Node 24.22.2、Python 3.12.3）里按工作流步骤实走 `native` 作业（从空编译缓存重建原始提交，与 Release 上四个包逐字节比对）和 `packages` 作业的 `prepare`；另在 amd64 仿真容器里用一次性实验密钥演练 `publish=true` 路径（`sign`、只读 `plan`、软件源提交规划，不含对外动作） | `packaging/native/openwrt-procd/tests` 下 `python3 -E -s -B -m unittest test_first_append`；虚拟机脚本按 `.github/workflows/openwrt-first-append.yml` 的步骤顺序执行 |

`--engine-storage` 只在 OrbStack / Docker Desktop 上需要：引擎虚拟机里 `/var/lib` 是合成叠加层，目录读回不一致，文件目录要放到 `/var/lib/docker/volumes`（btrfs）下才可靠。
