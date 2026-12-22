# OpenWrt procd 适配层（实验候选）

Set the example variables to your own reviewed inputs or output locations before running a command.

此目录提供手动暂存器、OpenWrt 25.12 x86-64 / ARM64 签名 APK 构建器，以及 OpenWrt 24.10 x86-64 / ARM64 签名 opkg 源构建器；打包时不会修改本机系统或路由器。
仅准备静态 Linux amd64（x86-64 v1）与 arm64（ARMv8.0）两个候选。支持情况仍需在
指定固件和设备上验证。旧 32 位设备不在本候选范围内。

## GitHub Actions

由仓库主发布流程调用 `openwrt.yml`。手动预演只按 `vX.Y.Z` 构建未签名的两份 APK 和两份 IPK，
`openwrt.json` 的 `signed` 为 `false`；不接触私钥，不更新源，也不能用预演产物安装。
正式发布使用指向已通过 CI 的默认分支提交的稳定版标签。通常推送发版提交即可触发，不用手动运行工作流。
包版本为 `X.Y.Z-r0`；不要移动已公开的标签。
无签名权限的任务先从标签提交独立编译 Linux amd64 和 arm64，摘要列在任务摘要中。
签名任务从同一运行的工件 ID 获取原始程序和记录，核对两份程序、两份记录及其来源、
前端和架构；主流程还要将四包与同一提交的 Linux 发布物逐项比对，才能调用 `openwrt-feed.yml`。

首个 Linux 版本 v0.1.3 发布早于本管线，`.github/workflows/openwrt-first-append.yml` 用来把它的 OpenWrt 文件补进同一个 Release。
它只在默认分支上手动触发，输入 `version`（目前只支持 `v0.1.3`）和 `publish`。`publish` 为 `false`（默认）时只核对、不写任何东西：
在原始提交的独立 worktree 里重建前端和两架构程序，从 Release 下载四个已发布的 Linux 包，逐个确认重建出的程序与包内程序逐字节相同。
`publish` 为 `true` 时才进入 `openwrt-signing` 签名并生成软件源，再由 `happy-release` 环境里的任务只上传 Release 还缺的文件
（每次写入前重新读取 Release，读回不一致即停止，不替换、不删除），Release 文件齐全后才规划并发布 `openwrt-feed`。
各任务都在调度提交上运行，但产物记录、清单和软件源绑定原始提交；已存在的文件不会被替换，字节不同时上传会拒绝。
唯一的例外是 24.10 的 IPK 打包器：原始提交的那一份写出的 `data.tar.gz` 没有目录条目，opkg 安装时会漏掉文件，所以签名的 24.10 软件源由调度提交里修正过的 `build-native-ipks.py` 生成并复核，它的源码根仍指向原始提交的 worktree（程序、记录和源码身份不变）。`publish=false` 的预览仍用原始提交的打包器暂存未签名的 IPK，只用于核对重建，不发布。
如果签名和上传已完成而软件源没有发布（例如规划任务失败），不要重新签名：用 `resume_from_run`（那次运行的 ID）和
`resume_feed_sha256`（它签名任务输出的 `FEED_SHA256`）再手动触发一次，只会规划和发布那次运行已签名的软件源。
本地演练 `publish=true` 的路径需要 x86-64 Linux、Python 3.14+（或预装的 `zstandard` 0.25.0）、Go 1.27.5 和原始提交的前端构建产物，
密钥用一次性生成的即可；步骤和输出见 `docs/handoff/evidence/2026-12-22/openwrt-first-append.txt` 第 5 节。

工作流使用以下 GitHub Environments。GitHub 标签保护不是启动发布的条件：

- `openwrt-preview`：不设置密钥。
- `openwrt-signing`：仅正式发布使用。若已启用环境审核，以独立可信的源码和编译结果
  核对本次提交及程序摘要，并核实本目录打包器中 OpenWrt 25.12.6 和 24.10.8 四份
  ImageBuilder 的固定摘要与已验签的官方清单一致。工作流按 HTTPS 下载并检查固定摘要，不代替清单验签。
- `openwrt-feed`：仅正式发布更新，不配置签名密钥。仅这个发布任务需要 `contents: write`。
  仓库须公开，允许 Actions 创建及快进更新专用的 `openwrt-feed` 分支；禁止强推、删除和人工混入文件。
  不使用 GitHub Pages。

仅在 `openwrt-signing` 中配置以下三组独立的运营方材料。Secret 是私钥文件原始字节的单行 Base64；
Variable 分别是公钥文件原始字节的单行 Base64 和独立批准的公钥文件 SHA-256（小写十六进制）。
保留文件末尾换行并使用无人值守工具可读取的密钥格式。

| 用途 | Secret | Variables |
| --- | --- | --- |
| APK 包签名（PEM） | `OPENWRT_APK_PRIVATE_B64` | `OPENWRT_APK_PUBLIC_B64`、`OPENWRT_APK_PUBLIC_SHA256` |
| APK 索引签名（PEM） | `OPENWRT_INDEX_PRIVATE_B64` | `OPENWRT_INDEX_PUBLIC_B64`、`OPENWRT_INDEX_PUBLIC_SHA256` |
| IPK 软件源（usign） | `OPENWRT_IPK_PRIVATE_B64` | `OPENWRT_IPK_PUBLIC_B64`、`OPENWRT_IPK_PUBLIC_SHA256` |

### 为一台设备准备软件源

**仅在正式发布后使用。** 先确认设备的固件系列与包架构：25.12 查看 `/etc/apk/arch`，
24.10 查看 `opkg print-architecture`。这里只支持 `x86_64` 或 `aarch64_generic`，
不能凭 CPU 名称替换包架构。原厂参考目标与软件源对应如下。安装前看清补丁版：
全新安装检查只接受下表参考目标的原厂 **25.12.6（APK）** 或 **24.10.8（IPK）**。
例如原厂 25.12.5 的设备记录可能与 25.12 软件源匹配，但不能通过全新安装检查。

| 固件参考目标 | 源架构目录 | 25.12 索引 | 24.10 索引 |
| --- | --- | --- | --- |
| `x86/64` | `x86_64` | `25.12/x86_64/packages.adb` | `24.10/x86_64/Packages.gz` |
| `armsr/armv8` | `aarch64_generic` | `25.12/aarch64_generic/packages.adb` | `24.10/aarch64_generic/Packages.gz` |

例如 ARM 目标上 `apk --print-arch` 可能显示 `aarch64`，不能用它代替 `/etc/apk/arch`。
从同版 GitHub Release 附件取得**公钥文件**：25.12 下载 `happy-openwrt-apk.pem`（包）
及 `happy-openwrt-index.pem`（索引）；24.10 下载 `happy-openwrt-ipk.pub`。
发布只接受原厂 usign 默认公钥注释（仅公钥 ID），不会随附件公开自定义注释。
通过独立可信渠道核准每个文件的 SHA-256；刚下载的文件、同一 Release 的校验清单或软件源回执
提供的摘要都不能代替这份批准。导入公钥会影响设备包管理器对其他源的
信任，不是只为 Happy 授权；不能确认时不要导入。

Linux 原生发行包中的同版 OpenWrt 离线帮助目录包含[软件源准备工具](prepare-feed-client.py)、
[APK 候选核对工具](check-apk-feed-candidate.py)及其共用模块，不需要另行取得源码。
在 Linux 工作站以普通用户进入本目录，使用 Python 3.11+、支持 renameat2 的 libc，25.12 还需要
OpenSSL。把下面变量换为已核准的本地文件路径与对应摘要，按设备**只选一条**准备命令。
`stable` 随正式版本更新；只跟随某一版时改为已发布的完整标签（如 `v1.2.3`）。
要使用正式发布后 GitHub Actions 软件源任务摘要里的固定地址，从该地址复制 `raw.githubusercontent.com/huluohu/Happy/` 后的
40 位小写提交号，并在选中的命令加上 `--feed-commit "$FEED_COMMIT"`。它只可与明确的版本标签同用，
不是 Happy 源码的提交号，也不代替下面的公钥和索引签名核对。

准备或更换软件源前，建议先保存同一台设备的两项原始输出到工作站：
`DEVICE_RELEASE` 是 `/etc/openwrt_release` 的内容，`DEVICE_ARCH` 在 25.12
取 `/etc/apk/arch` 的内容，在 24.10 取 `opkg print-architecture` 的标准输出。
可用以下命令只读核对所选源（`SERIES` 为 `25.12` 或 `24.10`，其他变量与下例相同）：

```sh
python3 -IBS prepare-feed-client.py --series "$SERIES" --arch "$arch" --channel "$channel" \
  --device-facts "$DEVICE_RELEASE" "$DEVICE_ARCH"
```

如使用固定提交 URL，这条核对命令也要使用同一个 `--feed-commit`。
看到 `device-feed-inputs-match no-install-authority` 只代表提供的固件系列、参考目标和包架构
与所选源相符，工具不会验证这两份本地记录的出处、下载或验签索引，也不判断能否安装或升级。
在下列暂存命令中加同一对 `--device-facts "$DEVICE_RELEASE" "$DEVICE_ARCH"`，
可在读取公钥前拒绝不匹配的选择，不生成目录。未提供这对记录则不会核对设备信息。

```sh
work=$(mktemp -d) || exit 1
arch=x86_64   # 或 aarch64_generic
channel=stable

# 25.12：包和索引分别使用两把独立公钥
python3 -IBS prepare-feed-client.py --output "$work/client" --arch "$arch" --channel "$channel" \
  --series 25.12 --apk "$APK_PEM" "$APK_SHA256" --index "$INDEX_PEM" "$INDEX_SHA256"

# 24.10：使用 usign 公钥；不要与上面一条同时执行
python3 -IBS prepare-feed-client.py --output "$work/client" --arch "$arch" --channel "$channel" \
  --series 24.10 --ipk "$IPK_PUB" "$IPK_SHA256"
```

只在新的 `$work/client` 目录生成下列文件，不联网、不修改系统、不安装软件。
审核内容后，逐个将所需文件复制到路由器对应的绝对路径（先公钥、后源配置，由 root 管理，
普通文件权限 0644）。保留原有固件源与配置；如已有同名文件或其他 Happy 源，先停下核对，
不要合并整棵目录或覆盖现有文件。

- **25.12**：`/etc/apk/keys/happy-apk.pem`、`/etc/apk/keys/happy-index.pem` 和
  `/etc/apk/repositories.d/happy.list`。源文件只含一条以 `/packages.adb` 结尾的 URL。
  运行 `apk update`，确认该索引没有下载或签名错误；再按下文核对实际候选的来源、版本和架构。
- **24.10**：`/etc/opkg/keys/<16位指纹>`（应与 `usign -F -p "$IPK_PUB"` 一致）和
  `/etc/opkg/happy.conf`。确认原有 `/etc/opkg.conf` 已启用 `option check_signature`。
  运行 `opkg update`，逐项确认 Happy 源出现 `Signature check passed.`，再用 `opkg list happy`
  核对版本。不能只看命令退出码。opkg 自行补斜杠，源地址末尾不要加 `/`。

例如，x86_64 的两个系列分别使用下列内容（不要混写或重复添加）：

```text
https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/stable/25.12/x86_64/packages.adb
src/gz happy https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/stable/24.10/x86_64
```

### 从已验签的软件源首次安装

先完成[安装前置条件](#专用目标的安装前置条件)及所选存储布局的核对。以下只用于全新安装，
不用于覆盖、更新或修复已登记的实例。建议用发布摘要给出的**软件源提交号和固定版本**，
避免从确认索引到安装之间切换到新发布。先将索引中的唯一 Happy 候选与正式发布的
包版本 `X.Y.Z-r0` 核对；索引验证失败、版本不一致、候选不唯一或来源不明时停止。

25.12 使用提交固定的软件源时，可用 apk-tools 3.0.5 的缓存查询核对候选。管理员先完成上面的
`apk update` 验签，再在设备上保留完整查询输出（**不要丢掉 stderr 或忽略非零退出码**）：

```sh
apk --no-logfile query --from repositories --available --all-matches --match name \
  --format json --fields name,version,arch,repositories,download-url happy > apk-query.json 2>&1
```

`query` 只读已加载的缓存索引，不安装包。此命令不要加 `--no-network` 或 `--no-cache`：
前者会从候选结果省略远端下载地址，后者不使用原缓存。不要使用 `--allow-untrusted` 或强制选项。
把完整输出带到工作站，用独立批准的正式版本标签、软件源提交号和设备包架构核对：

```sh
python3 -IBS check-apk-feed-candidate.py --query "$APK_QUERY" \
  --release "$RELEASE_TAG" --feed-commit "$FEED_COMMIT" --arch "$arch"
```

`apk-index-candidate-matched no-install-authority` 表示记录只有一条、只有指定固定提交的来源，
包版本、架构和完整下载地址均一致。它不重新验签、不下载包，也不确认依赖、安装或升级许可。
有多个候选、缺少下载地址、缓存告警或来源不明时停止核对；不要用 `apk search -x happy` 替代。

- **25.12**：按上文完成 `apk update` 和候选核对后，将 `PACKAGE_VERSION` 设为已核准的包版本，
  执行 `apk add "happy=${PACKAGE_VERSION:?}"`；用 `apk list --installed --manifest happy` 核对已安装版本。
  APK 会保留 `happy=旧版本` 约束；以后按[绑定旧包的离线升级计划](#绑定旧包的离线升级计划)核对目标版本，不默认跟随 `stable`。
- **24.10**：按上文逐项确认 Happy 源验签通过，确保没有同名包的其他源，再执行
  `opkg install happy`，并用 `opkg status happy` 核对已安装版本。不要改用本地 IPK 绕过签名索引。

安装后保持 `happy.main.enabled=0`，按[首装步骤](#首装应用数据和用户文件使用两块独立挂载)继续核对，
不要仅凭包名或安装成功就启动服务。

每次新版本以同一个 Git 提交更新 `stable` 的包和签名索引，并保留原版本目录。固定版本可将
`openwrt-feed/stable` 换为发布摘要中的 `<软件源提交号>/vX.Y.Z`，不是 Happy 源码提交号。重发同版、旧版或
非正式版不会覆盖现有源。若推送回执丢失，任务先只读核对分支是否已指向本次计划的精确提交，不重复推送。
若结果仍不明确，重跑失败的发布任务会按工件 ID 读取同一次运行中原签名任务的输出。
只有版本仍为当前稳定版，且源码、四个包、所有签名索引及清单与两处目录逐字节一致时，
才按已发布确认，不再次推送。工件已过期、标签改变、同版内容不同或稳定版已更新时，停止并核查。
仓库改名或使用分叉时替换组织和仓库名。源更新不会自动安装或停止服务；
升级前仍须按下文核对设备。若缓存导致索引与包不一致，请重试刷新或切换固定版本，切勿跳过验签。

## OpenWrt 25.12 的离线签名 APK

已在真正运行固件的 OpenWrt 25.12.6 x86-64 和 ARM64 参考虚拟机 验证；不代表实体路由器或其他固件版本。

安装器工具只生成和核验归档，不运行 OpenWrt、不接入路由器、不自动启用服务。先从对应
OpenWrt 25.12 固件的官方目录取得 ImageBuilder，使用官方钥匙环验证签名清单并核对归档
SHA-256。工具路径应指向已经独立验证的 `staging_dir/host`。下列签名是运营方自己的签名，
不是 OpenWrt 厂商签名。签名私钥为 0600 普通单链接文件，不能放进分发包：

```sh
python3 packaging/native/openwrt-procd/build-signed-apk.py \
  --target linux-amd64 --binary "$OPENWRT_AMD64_BINARY" --sha256 "$APPROVED_SHA256" \
  --version 1.0.0-r0 --imagebuilder-host "$OPENWRT_IMAGEBUILDER_HOST" \
  --signing-key "$OPERATOR_APK_KEY" --public-key "$OPERATOR_APK_PUBLIC_KEY" \
  --output "$OPENWRT_APK_OUTPUT"
```

ARM64 参考平台（OpenWrt `armsr/armv8`）使用 `--target linux-arm64`、ARM64 静态二进制及对应固件的 ImageBuilder。
包被标记为 `aarch64_generic`，这不含其他固件目标、不同 APK 架构或板型兼容性的承诺。省略 `--target` 仍构建 x86-64。

输出目录须归构建者、权限 0700；工具拒绝覆盖。用同一已核验的 ImageBuilder APK 工具先验签，
再读取同一归档的元数据，核对版本、架构、依赖、程序、procd 脚本、默认关闭配置及其保留记录、
只读 UCI 核验器后才交付归档和摘要。不改动系统包、状态或用户。软件包声明 `procd`、`uci`、`coreutils-stat`、`ucode`、`ucode-mod-uci` 和 `coreutils-timeout`
依赖。HTTPS 启动与健康检查使用 `timeout`；原厂 25.12.6 不自带该程序。软件包用 OpenWrt 的配置保护清单保留 `/etc/config/happy`。使用已授权设备时，先从可信
来源确认并单独导入运营方的公钥和 SHA-256，再使用 `apk verify`、`apk add /absolute/file.apk`。
不要使用 `--allow-untrusted`。离线端需提前准备同固件、同架构的可信依赖；外置盘模式另外需要 `block-mount`。
建议构建时去掉调试符号，例如用 Go 的 `-ldflags "-s -w"`。新安装默认关闭，安装前置条件见下文。24.10/IPK 与其他 CPU 不是这一包的范围。

### 直接使用首装暂存归档生成单架构 APK 或 IPK

若手上是下文 `build-from-source.py` 或 `stage-openwrt.py` 的首装 `tar.gz`，
使用同一提交的打包工具，不必手动解包。将上方 APK 命令或下方 24.10 的
`build-signed-ipk-feed.py` 单架构构建命令中的 `--binary "$OPENWRT_AMD64_BINARY"`
**替换**为：

```sh
  --archive "$AMD64_STAGING_ARCHIVE" --archive-sha256 "$APPROVED_AMD64_ARCHIVE_SHA256" \
```

归档须为规范绝对路径。保留原命令的 `--sha256`（独立核准的 ELF 摘要），
`--archive-sha256` 则来自独立核准的完整归档。两者不能互相替代。ARM64 须同时指定
`--target linux-arm64`、对应归档、两项摘要和对应固件的 ImageBuilder。
工具只接受本版首装文件清单和默认关闭配置，不接受程序升级归档；不改变签名及公钥要求。
如果还要单独留存 ELF 供后续核对，可使用 `prepare-package-input.py` 的同名归档和摘要参数、
`--target` 以及私有 0700 目录下尚不存在的 `--output` 绝对路径。

### 复用 Linux 原生产物构建两种架构的 APK

若已用 `sh scripts/package.sh --linux-only "$NATIVE_VERSION"` 构建同一干净提交的两个 Linux 程序，
无需另编 Happy。为两种架构分别指定已验证的 ImageBuilder；私钥不要放在公钥目录。
公钥目录只能有这一个 `.pem` 或 `.pub` 信任文件。除提交号和公钥摘要外，还须提供
两份独立批准的 Linux `happy` 程序 SHA-256（小写十六进制）。旧命令请补上
`--amd64-sha256` 和 `--arm64-sha256`；任何一项缺失或不符均不签名。
不要从本次待签的构建记录自动填入，也不要使用 tar.gz 或安装包的摘要：

```sh
python3 -B packaging/native/openwrt-procd/build-native-apks.py \
  --native-version "$NATIVE_VERSION" --revision "$APPROVED_COMMIT" --version 1.0.0-r0 \
  --amd64-sha256 "$APPROVED_AMD64_ELF_SHA256" --arm64-sha256 "$APPROVED_ARM64_ELF_SHA256" \
  --amd64-host "$AMD64_IMAGEBUILDER_HOST" --arm64-host "$ARM64_IMAGEBUILDER_HOST" \
  --signing-key "$OPERATOR_APK_KEY" --public-key "$OPERATOR_APK_PUBLIC_KEY" \
  --public-key-sha256 "$APPROVED_PUBLIC_SHA256" --output "$OPENWRT_PAIR_OUTPUT"
```

**在另一台受信工作站上出包**：若检出目录不同，在接收端使用同一份干净提交，
将两架构的下列四个普通文件按原相对路径复制到空的暂存位置（不要改写构建记录）：

- `bin/packages/happy-$NATIVE_VERSION-linux-{amd64,arm64}/happy`
- `bin/packages/native-evidence/happy-$NATIVE_VERSION/{amd64,arm64}-product.json`

在上述命令或独立的 `build-native-ipks.py` 构建命令中追加
`--relocated-product-pins "$AMD64_RECORD_SHA,$ARM64_RECORD_SHA"`。这两个值是原产地
独立审过的两份 `-product.json` 的 SHA-256，不代替两份程序摘要。接收端仍需同版本
Go 工具读取程序元数据，核对原命令、提交、树、架构及本地文件；不会访问原机路径。
不传此项仍要求原构建目录。该选项不改变签名、公钥或设备审批要求。

**直接使用已核准的两份首装归档**：若收到的是下文 `--stage-native-pair` 的
原始输出而非两份裸程序，不必手工解包。按上文复制两份原始 v2 构建记录，但
两个 `bin/packages/happy-$NATIVE_VERSION-linux-*/happy` 文件均不得存在。
在双 APK、双 IPK 或四件组构建命令中保留原版本、提交、两项 ELF 摘要、
工具及签名参数，并同时提供：

```sh
  --relocated-product-pins "$AMD64_RECORD_SHA,$ARM64_RECORD_SHA" \
  --fresh-root "$REVIEWED_STAGE_PAIR" \
  --fresh-pins "$AMD64_STAGE_SHA256,$ARM64_STAGE_SHA256"
```

根目录与两个子目录须归当前用户且为 0700，只放 `linux-amd64/happy.tar.gz`
和 `linux-arm64/happy.tar.gz`（0600）。两项新增摘要是**完整首装归档**的
独立核准值，顺序固定为 AMD64、ARM64。工具按当前首装文件清单核对归档，在
私有临时目录读取程序元数据，核对同一提交、源码树和网页输入，发布前再次检查
原材料。不接受升级归档；任何输入不符时不会回退到裸程序，也不豁免签名或设备核准。

ImageBuilder 解压优先使用 Python 3.14+ 的标准库 `compression.zstd`。仅在没有 `compression`
模块时，可使用已预装的 `zstandard==0.25.0`（C 扩展，128 MiB 窗口上限）。不自动安装；
校验或解压失败不会改用其他解码器。各归档展开后仍不得超过 512 MiB。

如需固定 **25.12.6** 的构建工具，在 Linux x86-64 上使用上述 Python 环境，
将上例的 `--amd64-host`、`--arm64-host` 一行替换为以下三项（不是追加到原来的 host 参数后）：

```sh
  --imagebuilder-release 25.12.6 \
  --amd64-imagebuilder "$X86_DIR/openwrt-imagebuilder-25.12.6-x86-64.Linux-x86_64.tar.zst" \
  --arm64-imagebuilder "$ARM_DIR/openwrt-imagebuilder-25.12.6-armsr-armv8.Linux-x86_64.tar.zst" \
```

分别从 [x86/64](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/) 和
[armsr/armv8](https://downloads.openwrt.org/releases/25.12.6/targets/armsr/armv8/) 取得并独立验签，
使用保留原名的绝对路径。命令不会下载；两份原包必须都匹配固定摘要。只从核过的字节还原
打包工具和库到新建的私有临时目录，要求 `/tmp` 可执行、空间充足和可信的系统 shell 与基础工具。
缺少解码支持或核对失败时不会改用外部 host。原有签名、公钥、ELF 和提交核准仍不可省略；
此选择也适用于双 APK 和四件组核对、生成两套本地软件源及核对两套软件源。只替换两项 APK 工具路径，
不设置目标设备固件、不代替设备验收、不改变可选 24.10 工具路径。

输出目录须不存在，父目录权限为 0700。工具先核对两份 Linux 构建记录，再逐个签名、验签、
回读，最后生成 `openwrt-pair.json`。两份 APK、回执和可选的 opkg 源在同一私有目录内备齐后，
通过 Linux 的 `renameat2(RENAME_NOREPLACE)` 一次发布。构建或暂存失败不会留下半套成品，
目标目录已存在（即使为空）也不会覆盖。发布后的目录同步若失败，先核对现有整套产物再决定是否重试。
这是多平台核对所需的两条 APK 记录，不含 24.10 IPK；
其中的产物和公钥路径为本机绝对路径，不要将回执当作可公开分发的安装包或实机验收证明。

如还要为 24.10 x86-64 生成同版本签名源，在上面同一条命令末尾追加以下四个参数（上一行末尾加续行符）：

```sh
  --ipk-host "$IPK_IMAGEBUILDER_HOST" \
  --ipk-signing-key "$OPERATOR_IPK_KEY" \
  --ipk-public-key "$OPERATOR_IPK_PUBLIC_KEY" \
  --ipk-public-key-sha256 "$APPROVED_OPKG_PUBLIC_SHA256"
```

使用独立核验的 24.10 ImageBuilder 和 usign 密钥，不能拿 APK 密钥代替。
`opkg-24.10/` 子目录内的签名源复用 x86-64 APK 的同一份原生程序及其已批准的 `--amd64-sha256`。
改为生成 ARM64 的源时，再加 `--ipk-target linux-arm64` 并指定对应的 24.10 ImageBuilder；
这会改用 ARM64 APK 的原生程序和 `--arm64-sha256`。每次只输出一个架构的源，两套源请分目录构建。
工具先回读签名索引和包内程序，再输出原有双 APK 回执。IPK 的独立清单是
`opkg-24.10/manifest.json`，不增加第三条 APK 记录。若命令失败或缺少最终回执，
不要使用残留文件。设备安装仍按下文 24.10 离线签名源步骤执行。

若要**一次交付两种架构的 APK 和两套 IPK 源**，在上面的双 APK 命令后追加以下五项，
**不要**同时传 `--ipk-host` 或 `--ipk-target`：

```sh
  --ipk-amd64-host "$IPK_AMD64_IMAGEBUILDER_HOST" \
  --ipk-arm64-host "$IPK_ARM64_IMAGEBUILDER_HOST" \
  --ipk-signing-key "$OPERATOR_IPK_KEY" \
  --ipk-public-key "$OPERATOR_IPK_PUBLIC_KEY" \
  --ipk-public-key-sha256 "$APPROVED_OPKG_PUBLIC_SHA256"
```

四个目标各用独立核验的对应固件工具目录。APK 和 IPK 使用独立密钥。
在同一私有目录中完成构建和核验后整组发布。顶层 APK 和 `openwrt-pair.json` 的格式不变；
`opkg-24.10/` 下含 `x86_64/`、`aarch64_generic/` 和独立的 `openwrt-ipk-pair.json`。
保存两份回执摘要，后续可用下文 `build-native-ipks.py --verify` 独立核对该子目录。
不得将任一回执当作安装授权。旧单架构源命令保留原有目录结构。

在另一台受信工作站上，用同一修订的源码、两个独立核准的 Linux 原生程序和四个对应的 ImageBuilder 核对整组。
两份回执的 SHA-256、源码提交与树、版本、两个程序及公钥的 SHA-256 必须从独立可信渠道取得，不能从待验目录自填。
复制完整输出（含 `opkg-24.10/`）；程序、公钥和工具分别由核验机提供，使用绝对路径，无需保留构建机路径。

```sh
python3 -B packaging/native/openwrt-procd/build-native-apks.py --verify \
  --pair "$RECEIVED_PAIR" --receipt-sha256 "$APPROVED_APK_PAIR_SHA256" \
  --ipk-receipt-sha256 "$APPROVED_IPK_PAIR_SHA256" \
  --revision "$APPROVED_COMMIT" --tree "$APPROVED_TREE" --version "$PACKAGE_VERSION" \
  --amd64-binary "$LINUX_AMD64" --amd64-sha256 "$APPROVED_AMD64_SHA256" \
  --arm64-binary "$LINUX_ARM64" --arm64-sha256 "$APPROVED_ARM64_SHA256" \
  --amd64-host "$APK_AMD64_IMAGEBUILDER_HOST" --arm64-host "$APK_ARM64_IMAGEBUILDER_HOST" \
  --ipk-amd64-host "$IPK_AMD64_IMAGEBUILDER_HOST" --ipk-arm64-host "$IPK_ARM64_IMAGEBUILDER_HOST" \
  --public-key "$OPERATOR_APK_PUBLIC_KEY" --public-key-sha256 "$APPROVED_APK_PUBLIC_SHA256" \
  --ipk-public-key "$OPERATOR_IPK_PUBLIC_KEY" --ipk-public-key-sha256 "$APPROVED_OPKG_PUBLIC_SHA256"
```

成功后同时输出两份已核摘要。此命令只接受完整的四件组，只读核对收件与指定公钥，不签名、不安装，
也不能证明设备已适配。原生程序与源码的对应关系依赖上游独立批准的摘要，不会重新编译。

### 只核对 OpenWrt 25.12 双 APK

如果交付只面向 25.12，请用原 `openwrt-pair.json` 和两个 APK 的独立目录，使用同版核验工具。
两份程序、两套 ImageBuilder、APK 公钥及所有审核值仍须独立提供：

```sh
python3 -B packaging/native/openwrt-procd/build-native-apks.py --verify-apks \
  --pair "$RECEIVED_PAIR" --receipt-sha256 "$APPROVED_APK_PAIR_SHA256" \
  --revision "$APPROVED_COMMIT" --tree "$APPROVED_TREE" --version "$PACKAGE_VERSION" \
  --amd64-binary "$LINUX_AMD64" --amd64-sha256 "$APPROVED_AMD64_SHA256" \
  --arm64-binary "$LINUX_ARM64" --arm64-sha256 "$APPROVED_ARM64_SHA256" \
  --amd64-host "$APK_AMD64_IMAGEBUILDER_HOST" --arm64-host "$APK_ARM64_IMAGEBUILDER_HOST" \
  --public-key "$OPERATOR_APK_PUBLIC_KEY" --public-key-sha256 "$APPROVED_APK_PUBLIC_SHA256"
```

此命令拒绝夹带 `opkg-24.10/`，不核对任何 IPK。四件组仍用 `--verify`，不能缺件降级。

### 生成 OpenWrt 25.12 的两个本地签名软件源

仅在获准为这组包签发索引时，将双 APK 命令的 `--verify-apks` 改为 `--build-apk-indexes`，
或将四件核对命令的 `--verify` 改为 `--build-indexes`。保留对应命令其余全部参数，并在末尾追加：

```sh
  --index-signing-key "$LOCAL_INDEX_SIGNING_KEY" \
  --index-public-key "$INDEX_PUBLIC_KEY" --index-public-key-sha256 "$APPROVED_INDEX_KEY_SHA256" \
  --output "$NEW_PRIVATE_REPOSITORIES"
```

若核对时选择两份 25.12.6 官方归档，生成索引时保留同样的版本和归档参数，不再另填 APK host。
四件组仍必须提供两套独立的 24.10 host。使用独立于 APK 和 IPK 的索引公钥及事先核准的摘要。仅将本机自有 0600 签名文件的
规范绝对路径交给受信的 ImageBuilder apk；该路径对可查看命令行的本机用户可见。
在私有 0700 父目录下选择不存在的目录。先核对所选整组，再分别用各自架构的工具
为原包生成单条目签名索引，逐件验签并重算索引记录，全部通过才一起输出。
`x86_64/` 和 `aarch64_generic/` 各有一个原名 APK 及对应的 `packages.adb`。
保留终端输出的两个索引摘要。该操作不上传、不安装，不会把索引公钥导入设备，也不包含依赖包。

### 异机离线核对两套 25.12 软件源

在另一台受信工作站保留生成索引时的原目录结构，再单独复制整个软件源输出目录。

- 双 APK 三文件目录：将 `--verify-apks` 换为 `--verify-apk-indexes`。
- 若原来用 `--build-indexes` 从四件组生成索引，保留整个 `opkg-24.10/` 子目录。
  将四件核对命令的 `--verify` 换为 `--verify-indexes`，仍需原两套兼容源工具、独立 IPK 公钥和批准摘要。
  索引公钥不得与 APK 或 IPK 公钥相同。整组通过才输出两份回执和两个索引的摘要。

两种方式均保留各自核对命令的全部原参数，末尾追加：

```sh
  --repositories "$RECEIVED_REPOSITORIES" \
  --amd64-index-sha256 "$APPROVED_X86_64_ADB_SHA256" \
  --arm64-index-sha256 "$APPROVED_AARCH64_GENERIC_ADB_SHA256" \
  --index-public-key "$INDEX_PUBLIC_KEY" --index-public-key-sha256 "$APPROVED_INDEX_KEY_SHA256"
```

两个索引摘要和独立的索引公钥摘要须来自可信渠道，不得从收到的目录自填。工具会核对包与
签名索引、单条目和文件名格式，两套都符合原交付才输出结果。无需私钥，不上传或安装。

### 在另一台发布机将双 APK 加入六平台候选

仅复制原 `openwrt-pair.json` 和两个对应版本的 APK 到专用目录（0700，三个文件均为 0600，
由核验账号拥有）。保持原文件名和回执字节，勿重写构建机路径。若同时构建了 24.10 源，
保留原整组另行核验，不能把 `opkg-24.10/` 放进这份三件副本。

在另一专用目录准备独立核准的 APK 公钥。核对来源并从可信渠道单独取得回执和公钥的 SHA-256，
不要从收到的文件自行生成期望值。用 `scripts/join-platform-cohort.py` 的
`--openwrt "$RECEIVED_DIR/openwrt-pair.json"` 指向本机副本。在该命令和后续
`scripts/verify-platform-cohort.py` 两次核验中都追加：

```sh
  --openwrt-pair-sha256 "$APPROVED_APK_PAIR_SHA256" \
  --openwrt-key "$LOCAL_APK_PUBLIC_KEY" \
  --openwrt-key-sha256 "$APPROVED_APK_PUBLIC_SHA256"
```

均使用绝对路径，保留原有 `--apk-root` 和其他平台要求，草稿另存于独立目录。
两次核验均按本机 APK、公钥和固定工具核对身份，不访问回执中的旧路径。
草稿本身仍需另行独立审阅；通过不表示批准发布或设备安装。

**可选：整组一起核对**。若原交付还包含同版、同源、双架构的 `opkg-24.10/`，
也可保留完整目录，不必另复制三件。整个交付中目录 0700、文件 0600。
在上述 APK 参数以外，对组装和复核命令均追加以下七项；并行构建与续建也用同一组参数：

```sh
  --openwrt-ipk-pair-sha256 "$APPROVED_IPK_PAIR_SHA256" \
  --openwrt-ipk-key "$OPERATOR_IPK_PUBLIC_KEY" \
  --openwrt-ipk-key-sha256 "$APPROVED_OPKG_PUBLIC_SHA256" \
  --openwrt-ipk-amd64-host "$IPK_AMD64_IMAGEBUILDER_HOST" \
  --openwrt-ipk-amd64-usign-sha256 "$APPROVED_AMD64_HOST_USIGN_SHA256" \
  --openwrt-ipk-arm64-host "$IPK_ARM64_IMAGEBUILDER_HOST" \
  --openwrt-ipk-arm64-usign-sha256 "$APPROVED_ARM64_HOST_USIGN_SHA256"
```

回执摘要指 `opkg-24.10/openwrt-ipk-pair.json`。核验机须自行提供并独立核准
两套官方 24.10 ImageBuilder 的 `staging_dir/host` 和运行环境，以及各自 `bin/usign`
的 SHA-256，不得使用交付目录里的程序或自报摘要。IPK 公钥与 APK 公钥分开。
整组联验限 Linux x86_64 核验机。两套工具都必须是已受审的本机 x86_64 ELF，
不是目标机程序。工具文件须只读、事先已由管理员启用 fs-verity；
`host` 和 `host/bin` 须对核验账号不可写，动态加载器、依赖库和上级路径
由管理员独立保护。命令不启用 fs-verity，不接收归档中的程序。它从同一已打开的文件
核对内核保护状态及独立批准的整文件摘要，并仅经 `/proc/self/fd` 执行该核验程序。
没有这些条件时请保留三件副本方式和原整组独立核验，不能把三件副本结果当作 IPK 联验。
只核对两套签名源，不签发、不安装，也不接受单架构源作为这份附带证明。

升级已有 APK 安装前，把新版包存为系统管理员拥有且其他用户不可修改的常规文件。包及其各级目录不可经由符号链接，所有上级目录须由 root 控制且组用户及其他用户均不可写。
从可信源取得 [空间检查脚本](check-upgrade-space.sh)，复制到目标。先用独立批准的包 SHA-256 做只读空间检查，**通过后再停止服务**：

```sh
sh "$TRUSTED_SPACE_CHECK" "$APPROVED_APK_PATH" "$APPROVED_APK_SHA256"
```

检查仅使用设备已信任的签名和核对过的新版 APK，按新包的解包大小加预留空间与固件分区的实际可用空间比较；
旧程序仍会占用空间，不能按压缩 APK 的大小估算。空间不足时先扩容，不要尝试升级。
检查也要求前述六项运行依赖均已安装。若旧版缺少其中任何一项，保留原服务运行，
先从同固件、同架构的可信源补齐依赖，再重新检查；不要在升级 Happy 时一并更改依赖。
已装包和新包都须使用 Happy 构建器的 `X.Y.Z-rN` 格式，每段为 0 或不带前导零的 1 至 6 位正整数。
必须确认新包版本严格高于已装版本；同版、降级或无法确认版本时，保持旧服务运行。
空间检查只接纳上述 OpenWrt 25.12.6 的 x86-64 和 ARM64 固件标识与一致的内核、软件包架构。
固件标识本身不是固件签名证明，仍应由管理员核对固件来源。
若提示 `/etc/config/happy.apk-new` 或 `/etc/init.d/happy.apk-new`，保持原服务运行，先保全并对照上次批准的软件包核对遗留冲突；不要直接覆盖或删除。
在计算空间前、给出结果前，脚本都要求现有配置非空且能读取类型为 `happy` 的命名节 `happy.main`。
若 `uci changes happy` 仍有改动、存在非空暂存文件或 `/var/run/uci/happy` 覆盖配置，保留原服务运行，
先核对并妥善处理差异，不要直接删除文件或自动提交。旧版没有双盘读取器时也做上述检查；
这不证明存储布局、挂载、端口或 TLS 满足新版启动要求。
检查通过不会停止服务、安装或修改配置，也不是升级保证。

### 绑定旧包的离线升级计划

使用 apk-tools 3.0.5 的持久化 OpenWrt 安装，且已准备好受信的本地 APK 索引时，
可以加上以下选项，在停服前核对离线升级计划：

```sh
sh "$TRUSTED_SPACE_CHECK" --resolve-offline-bound "$APPROVED_PRIOR_APK_Q1" "$APPROVED_APK_PATH" "$APPROVED_APK_SHA256"
```

先确定旧包原来的安装来源，再从独立留存、已核验的原始材料取得 `APPROVED_PRIOR_APK_Q1`：
- **通过本地 APK 文件安装**：核对原始旧 APK 的签名和完整文件 SHA-256；取原厂 `apk adbdump` 输出的
  `info.hashes`（40 位十六进制），将其表示的 20 字节编码成 Base64，再加前缀 `Q1`。
- **通过签名软件源安装**：核对原始软件源索引签名及其与旧 APK 的绑定；取实际选中旧包的索引记录
  （原厂 `apk adbdump` 输出的 `packages` 中匹配包名、版本、架构的记录）。将该记录 `hashes` 字段（64 位十六进制）表示的 32 字节摘要取前 20 字节编码成 Base64，再加前缀 `Q1`。
  不使用旧 APK 自身的 `info.hashes`，也不使用整个索引或 APK 文件的 SHA-256。

**仅当已独立确认旧版是通过本地 APK 文件安装时**，可在 Linux 工作站从留存材料直接核对并取得上述值。
使用与旧包安装文件、许可清单完全一致的可信源码和已核验的对应 ImageBuilder；提供的是**旧版**原生程序、
旧包和发布公钥各自独立批准的摘要。旧 APK 复制件必须是当前用户所有、无链接的常规文件。

```sh
python3 -B packaging/native/openwrt-procd/build-signed-apk.py --verify-local-apk \
  --apk "$ORIGINAL_LOCAL_APK" --apk-sha256 "$APPROVED_OLD_APK_SHA256" \
  --binary "$OLD_NATIVE_BINARY" --sha256 "$APPROVED_OLD_BINARY_SHA256" \
  --version "$OLD_PACKAGE_VERSION" --target linux-amd64 \
  --imagebuilder-host "$VERIFIED_IMAGEBUILDER_HOST" \
  --public-key "$OPERATOR_PUBLIC_KEY" --public-key-sha256 "$APPROVED_KEY_SHA256"
```

ARM64 请用 `--target linux-arm64`。工具仅在临时目录重建预期文件清单，用隔离公钥离线验签并核对版本、架构、
依赖和包内文件，不需签名私钥。核对成功后，JSON 的 `localFileQ1` 对应前文的 `APPROVED_PRIOR_APK_Q1`；
`initSha256` 对应下文的 `APPROVED_INSTALLED_INIT_SHA256`。这不证明设备实际装的是该包。
软件源安装**不能使用** `localFileQ1`。若旧包与当前校验器的文件布局不同，保留旧服务，按对应版的核验流程处理。

**仅当已独立确认是软件源安装时**，使用当时的原始签名索引和旧 APK。将上面命令的
`--verify-local-apk` 换为 `--verify-repository-apk`，保留包、程序和包公钥的全部批准参数，
再追加以下独立核准的索引和索引公钥。全部使用规范绝对路径。原始索引须为本人所有、无链接的常规文件。

```sh
  --index "$RETAINED_PACKAGES_ADB" --index-sha256 "$APPROVED_INDEX_SHA256" \
  --index-public-key "$INDEX_PUBLIC_KEY" --index-public-key-sha256 "$APPROVED_INDEX_KEY_SHA256"
```

工具分别离线验签，使用原厂 `apk mkndx --hash sha256` 在私有临时目录从旧包重算单条记录，
要求原索引里对应包名、架构和版本只有一条，所有字段及完整 32 字节标识均相同。
只接受原索引及解析后 JSON 各不超过 8 MiB 的 ADB 索引。成功后使用 `repositoryQ1`
作为 `APPROVED_PRIOR_APK_Q1`。不重签、不改软件源或设备，不证明实际选包；不能取得
原始可信材料或核验失败时保留原服务，不要改用本地安装值。

**维护前留存本地安装材料**：单独备份 APK 不足以重做上述核验，需同时保留完全匹配的原生程序。
在原件仍可用时，把前文的 `--verify-local-apk` 改成 `--retain-local-apk`，其余参数保持不变，
并追加 `--output "$NEW_PRIVATE_PAIR"`。使用 Linux 上的绝对路径，目标须为当前用户所有、权限 0700
的父目录中的新目录，位于源码和 ImageBuilder 之外，文件系统支持 `renameat2(RENAME_NOREPLACE)`。

工具先核验原件，再从私有暂存目录重新核验副本，仅当两次结果完全一致时才一起发布
`happy.apk` 和 `happy`（均为 0600，不可直接执行）。失败时不要把残留内容视为已确认的备份。
日后用 `--verify-local-apk`，将上面的 `--apk` 和 `--binary` 改指这两个文件。
另行保管原源码版本、受信任工具、公钥、独立审批的摘要、版本和架构；留存目录不包含这些信任依据，
也不包含应用状态或用户文件。此操作不安装、不启动、不回滚，不能用于判定软件源安装的 Q1。

**维护前留存软件源安装材料**：若原来从签名源安装，把前文的 `--verify-repository-apk` 换成
`--retain-repository-apk`，保留已批准 APK、原生程序、原始签名索引和两把公钥的输入与摘要，
追加 `--output "$NEW_PRIVATE_PAIR"`。沿用同一私有目录要求，成功会一起留存
`happy.apk`、`happy`、`packages.adb`；保留相应源码版本、工具、公钥和独立批准摘要。
日后按 `--verify-repository-apk` 用这三件原件复核，取 `repositoryQ1`，不能改用 `localFileQ1`。
这些三件材料不是应用盘和文件盘的冷备份。

**留存回执丢失**：不要再次留存或修改残留目录。沿用原先独立批准的摘要、公钥、版本、架构和
ImageBuilder，把留存命令改成 `--verify-retained-local-apk`；删除 `--apk`、`--binary`
的路径参数，把 `--output` 换成 `--retained-directory "$ORIGINAL_PRIVATE_PAIR"`。
软件源安装则用 `--verify-retained-repository-apk`，再删除 `--index` 的路径参数，**保留**
原索引摘要和公钥参数。该命令只核对原路径中固定的 `happy.apk`、`happy`（及软件源安装的
`packages.adb`）；多余文件、换件或不匹配时拒绝。成功表示当前目录里的原件一致，
不证明当时的命令成功、写入已持久化或设备已经升级。不会重做留存、安装、回滚或启动。

从签名源按固定版本首装的，允许原有 `happy=旧版本` 与已装版本完全一致，但仍须上面的
`repositoryQ1`；旧版未绑定检查不接受该约束。版本范围、来源标签、重复约束或版本不一致时拒绝。
不要从设备当前记录反填这个值，也不要轮试不同摘要；同名同版本也可能是不同的包。
无法独立确认原安装来源或缺少原始凭据时，保留旧服务运行，不用未绑定的检查代替。
该选项不联网、不执行安装脚本，要求已装包身份与批准的旧包一致，只接受升级 Happy 一个包的计划。若旧环境缺少 `coreutils-timeout`，应先从匹配固件与架构的官方签名源准备该依赖，再重新核对计划。
旧版 `--resolve-offline` 不核对独立提供的旧包身份，不应当作该检查的替代。
如果检查拒绝，保持旧服务运行，先核对已装包和本地索引，不要使用强制参数。
模拟通过仍不代表安装成功。
预检不会改 `/etc/apk/world`。如决定按此**本地签名 APK**路径升级，先按下文停服、取消自启并冷备份，
核对原配置和两块盘。在独占的维护窗口，紧接安装前用同一组输入重跑绑定旧包的预检；两次命令之间
不要更换 APK、公钥、索引、挂载或配置，也不要运行其他包管理操作。如果不能确认它们没有变化，
停止并重新核对。预检本身不持有跨命令的锁。再次通过后，管理员可显式对同一个已核准的文件执行
与预检同样的离线命令，仅移除 `--simulate`：

```sh
apk --no-network --no-cache --no-logfile add --scripts=no --commit-hooks=no --progress=no "$APPROVED_APK_PATH"
```

仅用于已独立验明新旧两包都没有安装脚本或触发器的标准 Happy APK；此命令不执行系统的提交钩子。
已登记账号、应用盘和文件盘不靠包脚本建立。如果现场依赖额外钩子，不要用此路径。

这一步有意用新版文件的签名包身份替换原 Happy 约束：完成后预期 `/etc/apk/world` 有且仅有一条
`happy><新版 localFileQ1`，且已装版本为批准的新版。从该**新版文件**的独立 `--verify-local-apk`
结果取得 `localFileQ1`；这不是旧版的 `repositoryQ1`。下次升级按本地文件安装保留新版原件。
不要手工删、放宽或改写 world 约束。

**已安装结果核对（含回执丢失）**：在升级前，从最终已核对并留存的**原**持久 UCI
副本记录 SHA-256（若有计划中的停用配置变更，先完成并核对，再记录实际要保留的文件）。
在现场保持停服、不要重放安装或修改 world；以已批准的新版 APK 和原 UCI 摘要运行：

```sh
sh "$TRUSTED_SPACE_CHECK" --verify-applied-bound "$APPROVED_NEW_LOCAL_Q1" \
  "$APPROVED_PRESERVED_UCI_SHA256" "$APPROVED_APK_PATH" "$APPROVED_APK_SHA256"
```

`APPROVED_NEW_LOCAL_Q1` 是**新版**签名 APK 的 `localFileQ1`。检查只支持上文的 25.12.6
本地签名 APK 升级路径；不是 24.10 IPK 命令。它核对候选签名、完整摘要、版本、架构和本地 Q1，
要求当前已装数据库和唯一 world 约束同属该候选，且原 UCI 字节一致、无未合并或待提交设置。
同时从已验证 APK 的清单核对现场的 Happy 程序、init 脚本及双盘 UCI 读取器，要求文件身份、权限和内容一致。
不求解或执行升级，也不需要再次预留安装空间。成功只证明观察到的包记录、上述三份文件和配置匹配，
不证明这一次操作何时发生、其他包文件未修改、两块盘已挂载或服务已正常。核对失败就保留现场，勿重放；成功后还须按维护流程核对
原双盘、启动、用原账号登录并读取既有文件，不重新初始化。

**已登记双盘的升级回执不确定**：若原来使用标准双盘 HTTPS，且维护前已独立保存
同一对冷备份中 `state.json`、`file-folders-enrolled-v1.json` 和
`private-files-v1/index.json` 的原始 SHA-256，可在独占维护窗口用以下命令
把三项内容和上面的已安装签名 APK 合在同一次核对。另需保留原两盘 UUID、
端口，以及原始、已停用的 UCI 副本摘要。不能从待核设备反填这些值。
从同一可信源码目录运行，两个校验脚本必须是同一版本。

```sh
cd "$TRUSTED_OPENWRT_CHECK_DIRECTORY" &&
  sh ./check-upgrade-space.sh --verify-applied-split-bound "$APPROVED_NEW_LOCAL_Q1" \
    "$APPROVED_PRESERVED_UCI_SHA256" "$APPROVED_APP_UUID" "$APPROVED_FILES_UUID" "$PORT" \
    "$APPROVED_STATE_SHA256" "$APPROVED_REGISTRATION_SHA256" "$APPROVED_FILE_INDEX_SHA256" \
    "$APPROVED_APK_PATH" "$APPROVED_APK_SHA256"
```

仅用 25.12.6 的本地签名 APK 路径。已装包版本、原停用配置、原两块盘、登记和
三项冷备份内容须都一致，并连续观察到相同结果。不会遍历用户库或逐个核对文件；
不能凭此证明原升级事务成功、原进程已退出或可以启动。回执不确定或核对失败时
保留现场，不重放安装、不重置账号。另行确认维护条件后才决定是否启动，并用原账号
读取一份事先已知校验值的文件。

### 离线制作未签名 APK 供内部核对

若只需查看拟打包的文件，使用独立的 `stage-unsigned-apks.py`，不要向正式命令传空密钥。
在非 root Linux x86-64 上使用干净的批准提交、项目指定版本的本地 Go、
上述 Python 环境 和上文两份独立验签的原名 25.12.6 ImageBuilder。
按上文异机转移两份原始 v2 记录及首装归档，不混入裸程序。两组摘要均为 amd64 在前。

```sh
python3 -IB packaging/native/openwrt-procd/stage-unsigned-apks.py \
  --native-version "$NATIVE_VERSION" --version "$APK_VERSION" \
  --revision "$APPROVED_COMMIT" --tree "$APPROVED_TREE" \
  --amd64-sha256 "$APPROVED_AMD64_ELF_SHA256" --arm64-sha256 "$APPROVED_ARM64_ELF_SHA256" \
  --fresh-root "$FRESH_ROOT" --fresh-pins "$AMD64_ARCHIVE_SHA,$ARM64_ARCHIVE_SHA" \
  --relocated-product-pins "$AMD64_RECORD_SHA,$ARM64_RECORD_SHA" \
  --imagebuilder-release 25.12.6 --amd64-imagebuilder "$X86_IMAGEBUILDER" \
  --arm64-imagebuilder "$ARM_IMAGEBUILDER" --output "$NEW_PRIVATE_PREVIEW"
```

两个 ImageBuilder 都通过固定摘要后，逐份流式计量到末尾（每份解压不超过 512 MiB），
回到开头按正式规则筛选打包工具和依赖库。不落完整 tar，但仍需可执行的私有临时空间存放
两份程序、工具库和当前架构打包材料。输出须为工作树外本人独占的 0700 目录下的新绝对路径。
仅生成两架构目录各一份未签名 APK 及 `review/UNSIGNED.json`，输出后者摘要。
`adbdump` 用于比对包元数据，不是验签或实机验收。失败时不要使用残留目录；
即使成功也不能据此安装或交给正式软件源流程。

**一次生成两份 APK 和两份 IPK**：在上述双架构命令中追加 `--include-ipks 24.10`，
改用全新的输出路径。两类包共用 `--version`（如 `1.0.0-r0`）、提交、前端和两份
原生程序。25.12.6 的 ImageBuilder 只制作 APK；24.10 的 IPK 由下文未签名 IPK
工具的打包逻辑直接生成，不调用 usign。四件都核对后才一起输出：

- `apk-x86_64/`、`apk-aarch64_generic/`：OpenWrt 25.12 的 APK。
- `ipk-x86_64/`、`ipk-aarch64_generic/`：OpenWrt 24.10 的 IPK。
- `review/UNSIGNED.json`：两种格式和架构分别列明程序、归档、构建记录及最终包摘要。
  请保存终端的 `unsigned_openwrt_apks_ipks_sha256` 与该文件比对。

不提供密钥，不生成可信软件源，不能安装或用于升级。此选项不适用于单目标命令。

仅核对一个目标时，把 `--single linux-amd64` 或 `--single linux-arm64` 放在最前面。
只需对应的首装归档、原始 v2 记录、独立批准的三个摘要和同一目标的官方 25.12.6 ImageBuilder。
示例使用 ARM64；`$FRESH_ROOT/linux-arm64/` 下只能有原件 `happy.tar.gz`，两个目录均须本人持有且为
0700，归档为 0600。该目标不要留裸程序副本。

```sh
python3 -IB packaging/native/openwrt-procd/stage-unsigned-apks.py --single linux-arm64 \
  --native-version "$NATIVE_VERSION" --version "$APK_VERSION" \
  --revision "$APPROVED_COMMIT" --tree "$APPROVED_TREE" \
  --sha256 "$APPROVED_ARM64_ELF_SHA256" --record-sha256 "$ARM64_RECORD_SHA" \
  --fresh-root "$FRESH_ROOT" --archive-sha256 "$ARM64_ARCHIVE_SHA" \
  --imagebuilder-release 25.12.6 --imagebuilder "$ARM_IMAGEBUILDER" --output "$NEW_PRIVATE_PREVIEW"
```

单目标模式先校验原生程序，再释放临时程序副本并准备工具和打包目录；仍需为本架构打包材料预留空间。
只输出一份 APK 和独立的单架构 `review/UNSIGNED.json`。它不核对另一架构，不能拼成双架构交付或作为可信软件源。


## 升级或回滚前核对停服登记

24.10 IPK 和 25.12 APK 不会替管理员停服。进入维护窗口后，先记录原开机设置，
由管理员分别执行 `/etc/init.d/happy disable` 和 `/etc/init.d/happy stop`。
前者仅取消开机登记，后者请求停止当前服务。此版普通 `stop` 每隔一秒查询一次 procd，连续两次查无 Happy 登记才返回成功。
手动执行 `restart` 会在停服前核对当前启用配置和挂载身份。启用 HTTPS 时还会以服务账号只读检查证书、私钥和信任 CA，再核对端口和挂载。任一检查失败，不请求停服。停服后仍须通过两次空登记检查，启动前重新检查 HTTPS 材料。
若端口、协议、启用状态、存储布局、UUID 或挂载身份在此期间变化，不登记替代实例，也不自动回滚。此时原服务可能已经停止，先核对 `status`、挂载和配置。原本禁用且保持禁用的配置不会启动。
这里比较的是本次重启前后的启动计划，不证明原进程使用相同配置，也不代替独立的磁盘和 HTTPS 检查。
查询失败、仍在退出或重新登记时，保留现场并复核；不要自动重复停服。成功仅说明两次查询结果，不证明进程退出或端口释放。
替换程序或冷备份前，用可信脚本和
**当前已安装旧包**中的 init 摘要复核：

```sh
sh ./check-boot-registration.sh --maintenance "$APPROVED_INSTALLED_INIT_SHA256"
```

脚本只读检查标准 Happy 开机链接已撤下，并间隔一秒两次查询 procd 的 Happy 登记。
启动、维护和卸载核对均检查 `/etc/rc.d/S*` 与 `K*`：除标准名称外，还拒绝其他数字优先级的 Happy
入口和直接写作 `../init.d/happy` 或 `/etc/init.d/happy` 的异名链接（包括断链）。
检查不执行或删除链接，也不追踪多级转接或分析自定义脚本；自行配置的其他入口须另行核对。
查询失败、仍有登记（即使显示已停）或检查期间重新注册时，不要更换软件包。
没有登记不等于进程已经退出；仍须核实原进程结束、数据不再写入，再做冷备份。
升级或恢复后先手动核对，再按原记录决定是否恢复开机启动。

## 停用服务与卸载后核对

只需停用时，不必卸载。先记录原 UCI 配置、开机登记和已安装包的版本及摘要。由管理员
在维护窗口按上节取消自启、停止服务，核实进程确已退出；要防止以后手动启动，再将
`happy.main.enabled` 明确设为 `0` 并提交，注意不要一并提交他人的 UCI 改动。
磁盘仍在线时，可按后文的 `check_storage` 核对已停用的原布局。

如决定卸载，先独立保存 `/etc/config/happy`、专用账号与权限记录，分别做好应用状态和用户文件冷备份。
在设备上核对包管理器的删除清单与依赖，只移除 `happy`，不要清理数据目录、独立挂载或共用依赖。
保留包管理器的处理结果并独立确认安装清单中已无该包。随后从包外运行留存的可信检查脚本：

```sh
sh ./check-boot-registration.sh --after-removal
```

此模式适用于上述 24.10 IPK 和 25.12 APK 路径。脚本只读核对 `/etc/init.d/happy`、
`/usr/sbin/happy`、`/usr/libexec/happy/openwrt-split-uci.uc` 及标准开机链接已不存在，
并两次查询 procd。缺少 `timeout`、`ubus`、`stat` 或结果不明确时不要记为已通过。
保留本次检查的退出码和输出；它不查询包数据库，不证明进程退出，也不验证或修改备份和用户数据。
不能用这一步替代卸载前基于原启动脚本摘要的 `--maintenance` 检查。

**25.12.6 原厂 APK 卸载回执不明时**，不要重放卸载。若仍在同次开机、相同 PID 命名空间，
且停服前已独立确认唯一 Happy 实例的 PID，管理员可在设备上改用以下只读命令，传入原 PID 数字：

```sh
sh ./check-boot-registration.sh --after-removal-apk "$PRIOR_HAPPY_PID"
```

除了上述路径、自启和 procd 检查，脚本还在观察前后只核对原 PID 是否缺席，以及
`apk list --installed --manifest` 和 `apk info --installed` 是否均未发现 Happy。
要求 [x86/64](https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/openwrt-25.12.6-x86-64.manifest)
和 [armsr/armv8](https://downloads.openwrt.org/releases/25.12.6/targets/armsr/armv8/openwrt-25.12.6-armsr-armv8.manifest)
原厂清单中的 base-files、procd 版本，查询离线且无告警。进程目录受限、PID 被复用、
缺少原记录或系统包已变更时不据此确认。它不查其他 PID，不检查安装库完整性或两盘内容，
也不能证明卸载事务已完成。保留原有两卷和冷备份，另行核对包管理器记录和数据。

## 固件维护前，单独保留 Happy 和两块盘

不要把 OpenWrt 的“保留配置”当成 Happy 的完整备份。原厂 25.12.6 的默认
`sysupgrade -l` 只是列出将选择的文件，不生成备份：如果文件存在，Happy 的
`/etc/config/happy`、`/etc/config/fstab` 和系统的 `/etc/passwd`、`/etc/group`、
`/etc/shadow` 在默认范围内。加 `-k` 只多列 `/etc/backup/installed_packages.txt`
这个软件包清单，不保存 APK、程序、init 脚本或发布方公钥。

- 停止 Happy 后，在设备外分别保存一对相互对应的冷备份：应用数据
  `/mnt/happy-data/state`（旧 overlay 方案是 `/etc/happy/state`）和独立用户文件
  `/mnt/happy-user-files`。管理员身份、状态以及 Happy 管理端的证书、私钥和 CA
  属于应用数据；用户文件则在另一块盘。默认保留配置不包含这些目录。
  不把这些私有备份上传，也不要只靠设备上的同一块盘留备份。
- 另在离线保管位置保存已核准、与目标固件和 APK 架构相容的 **签名 Happy APK**、
  APK 的 SHA-256、发布公钥与独立核对过的指纹，以及所需的官方签名依赖源。
  不用软件包清单或复制来的裸程序代替重新安装所需的可信包。
- 维护前记录两块盘的文件系统 UUID、对应挂载点，以及 `happy` 专用账号的数值
  UID/GID 和原有权限。恢复时，在重装与启用前分别核对原设备、原 UUID、原账号及文件
  属主；任何一项不符就先停下核对。不要把新空盘登记为旧盘，不要重建账号或重新
  初始化来绕过检查。默认列表不是恢复成功的凭证。

### 固件重启后，判断是不是只剩两份配置

仅适用于已经独立核实的原厂 **25.12.6** x86/64 或 armsr/armv8。先确认设备具备可信的
`coreutils-stat`、`coreutils-timeout` 和 `sha256sum`，处在独占维护窗口。在重装 Happy **之前**，
用维护前分别核准的 `/etc/config/happy`、`/etc/config/fstab` 原文件 SHA-256 运行：

```sh
sh ./check-boot-registration.sh --after-sysupgrade-apk "$SAVED_HAPPY_SHA256" "$SAVED_FSTAB_SHA256"
```

不要用重启后的文件补算批准值，也不要把上次开机的 PID 用于这次检查。它在两次 procd
空登记查询前后，分别离线查询 APK 已装清单和 Happy 状态，检查标准程序、启动入口、
只读 UCI 核验器均未见，且两份配置原字节仍匹配。不会输出配置正文、读取用户文件或执行重装。
缺文件、残留包或启动入口、待合并的 `.apk-new`、查询报错或结果变化时，停下核对；
不能据此重置配置或初始化账号。

通过仅说明未观察到 Happy 已安装且两份配置副本一致。它不核实 UCI 生效值、进程退出、
存储挂载、应用身份或 TLS，也不是重装许可。先独立核对两盘、账号、备份和禁用状态；
另行获准后从可信来源重新安装兼容的软件包及依赖。不要用首装的默认配置覆盖原设置，
不要重新登记。重装后按下文验证两盘及停用配置，核实 TLS 后再决定是否启动。

原来明确绑定两块盘的安装，用维护前从设备独立保存的两个 UUID 校验恢复结果：

```sh
sh "$TRUSTED_FIRST_INSTALL_CHECK" --verify-split-recovery "$APPROVED_APP_UUID" "$APPROVED_FILES_UUID"
```

该检查只读，不启用或启动服务。它检查原有身份登记、应用盘的文件库登记与用户文件盘的索引所需的权限及元数据；缺少文件或存在未完成的身份恢复时拒绝通过。不会读取文件库登记、索引、密码策略或恢复日志正文，也不凭元数据证明磁盘身份或文件内容。先安装同版本的可信 Happy 软件包，其中包含程序、procd 和只读 UCI 核验器。它拒绝只恢复应用盘字段的配置，即使旧版单盘模式
能通过自检；原本就在用单盘模式的安装无需运行此检查。通过后仍需用原账号从
Happy 的文件界面读回一份事先记录校验值的文件，不能仅凭启动成功确认恢复。


### 升级或回滚后，核对原双盘 HTTPS 配置的禁用副本

仅适用于 25.12.6、原来已登记双盘且采用六项标准 HTTPS 配置的安装。先在离线工作站核准
原始 `/etc/config/happy` 字节备份的 SHA-256、两个 UUID 和原端口。在私有空目录执行：

```sh
umask 077
set -C
python3 "$TRUSTED_DIR/prepare-disabled-restore.py" --backup-sha256 "$APPROVED_BACKUP_SHA256" \
  --approved-app-uuid "$APPROVED_APP_UUID" --approved-files-uuid "$APPROVED_FILES_UUID" \
  --approved-port "$PORT" < saved-happy > disabled-happy && sha256sum disabled-happy
```

若要把禁用副本和摘要一起交付，Linux 非 root 工作站可改用以下命令。
选用本人独占的 0700 父目录和其中一个**尚不存在的绝对路径**，不要用链接。
文件系统须支持目录同步和 `renameat2(RENAME_NOREPLACE)`。不需要先重定向创建文件：

```sh
python3 -IBS "$TRUSTED_DIR/prepare-disabled-restore.py" \
  --backup-sha256 "$APPROVED_BACKUP_SHA256" --approved-app-uuid "$APPROVED_APP_UUID" \
  --approved-files-uuid "$APPROVED_FILES_UUID" --approved-port "$PORT" \
  --output-dir "$NEW_PRIVATE_DIR" < saved-happy
```

此时标准输出只有禁用副本的 SHA-256，**不要**再把它重定向到配置文件。
新目录同时包含 `disabled-happy` 和 `disabled-happy.sha256`（单行小写十六进制摘要），
两个文件权限均为 0600。只有退出码为 0、输出摘要与两文件核对一致后，才可独立
留存摘要；同目录摘要不是独立批准。失败时保留现场，包括可能存在的
`.happy-disabled-*` 暂存目录或已发布的目录；不要因为文件存在就当作成功。
下文旧布局也可用同一选项代替输出重定向，保持原布局、传输协议和核准参数不变。
本步骤不操作路由器，不覆盖 UCI，不授予恢复或启动许可。

只接受命令成功且核对过的输出。把末行的摘要独立保存为 `DISABLED_SHA256`，它核对的是
**禁用副本**，不是原启用文件，也不能在恢复后从设备反填。核对目标版本与原状态格式兼容，
从独立核验的目标签名 APK 取得对应架构程序的 `ELF_SHA256`。保持服务与自启停止，
由管理员另行还原该副本和原有两卷后，使用受信脚本：

```sh
sh ./check-first-install.sh --verify-disabled-restore "$APPROVED_APP_UUID" "$APPROVED_FILES_UUID" \
  "$PORT" "$DISABLED_SHA256" "$ELF_SHA256"
```

在原双卷检查之外，核对程序和配置摘要，以及已提交和生效的 UCI 都处于禁用状态、
端口和 HTTPS 模式与批准值一致。如果 `/etc/config/happy.apk-new` 或 `/etc/init.d/happy.apk-new` 仍在，
或无法确认两者都没有，检查拒绝通过。保留冲突文件，先对照批准的软件包与已保存配置；不要删除、
启动或重新初始化。检查不还原、不写盘，
不代表 TLS 可用或用户文件内容完整；仍需按前述步骤检查存储并在获准启动后核对文件。

### 旧版内置或单应用盘：制作停用副本

仅用于原来就没有用户文件盘绑定的实例。核准原版 `/etc/config/happy` 已提交文件的完整
SHA-256、端口和原布局，单应用盘还要核准原 UUID。在离线工作站的私有空目录按原布局选一条：

```sh
umask 077
set -C
# 内置存储，无 UUID
python3 "$TRUSTED_DIR/prepare-disabled-restore.py" --legacy-layout overlay \
  --backup-sha256 "$APPROVED_BACKUP_SHA256" --approved-port "$PORT" < saved-happy > disabled-overlay
# 单应用盘，必须保留原应用盘 UUID
python3 "$TRUSTED_DIR/prepare-disabled-restore.py" --legacy-layout mounted \
  --backup-sha256 "$APPROVED_BACKUP_SHA256" --approved-port "$PORT" \
  --approved-app-uuid "$APPROVED_APP_UUID" < saved-happy > disabled-mounted
```

上述命令默认要求原配置为 HTTPS。仅当原已提交配置明确写有 `management_transport 'http'`，
且已核对原生启动脚本固定监听 IPv4 回环地址时，在相应命令的输入重定向前追加
`--legacy-http-origin "http://127.0.0.1:$PORT"`。端口必须和独立批准值、原配置一致。
此选项不改协议，不能用于 HTTPS 或双盘，也不适用于省略协议的旧文件。

只接受成功输出。仅将明确启用的 `enabled` 从 1 改为 0，不改变文件中的其他字节。
任何 `user_files_uuid` 字段（即使为空）均拒绝；不要删字段或改用其他布局重试。
此命令不操作路由器。核准副本后由管理员另行恢复；仍须核对软件包、账号、数据和原挂载，
保持停服和禁止自启，再按原布局执行后文的 `check_storage`；HTTPS 还须执行 `check_https`。
双盘专用的 `--verify-disabled-restore` 不适用于旧布局。

在工作站核对上面成功输出的停用副本，独立记录它的 SHA-256 为 `DISABLED_SHA256`（不是原备份或设备现读值）。
还原后，使用与已安装版本对应的受信脚本、已批准的 init 摘要及原端口，按原布局只选一条：

```sh
sh ./check-boot-registration.sh --maintenance-legacy "$APPROVED_INSTALLED_INIT_SHA256" "$DISABLED_SHA256" "$PORT" https overlay
sh ./check-boot-registration.sh --maintenance-legacy "$APPROVED_INSTALLED_INIT_SHA256" "$DISABLED_SHA256" "$PORT" https mounted "$APPROVED_APP_UUID"
```

只有在上一条准备命令明确指定原 HTTP 回环地址时，才把这里的 `https` 换成同一个 `"http://127.0.0.1:$PORT"`。
该检查在两次 procd 空登记核对前后比对停用副本、已提交及生效的停用状态、端口、协议、布局和单盘 UUID，
同时要求原开机登记已撤下。失败时保持停用。通过不代表实际挂载、TLS、进程退出或恢复的业务数据已验证。

## OpenWrt 24.10 x86-64 / ARM64：离线 IPK 源

OpenWrt 24.10.8 x86-64 已在官方固件虚拟机验证签名离线安装；未验证实体路由器。

下列命令默认 `--target linux-amd64`（`x86/64`、`GOAMD64=v1`、`x86_64`）。
[24.10.8 armsr/armv8](https://downloads.openwrt.org/releases/24.10.8/targets/armsr/armv8/packages/)
的包架构是 `aarch64_generic`。该目标仅提供构建与离线核对，未验证设备安装。
使用对应的 ARM64 静态程序（`GOARM64=v8.0`）、摘要和 ImageBuilder，在构建、`--verify`、
`--verify-retained-ipk`、`--restore-retained-feed` 命令中均追加 `--target linux-arm64`。
每次核对目标机 `opkg print-architecture` 确实包含该包架构，不可用其他 ARM 架构或强行安装。
单包工具只核对静态 ELF 和批准摘要；Go 指令集基线由原生构建记录核验，不从 ELF 机器号推断。

在运行 opkg 的 24.10 上，不要安装 25.12 的 APK。用经过 OpenWrt 官方签名清单和
SHA-256 验证的对应 24.10 ImageBuilder，取其 `staging_dir/host`，准备运营方独立保管
的 `usign` 签名密钥及公钥。私钥必须是 0600 的普通单链接文件。构建示例：

```sh
python3 packaging/native/openwrt-procd/build-signed-ipk-feed.py \
  --binary "$OPENWRT_AMD64_BINARY" --sha256 "$APPROVED_SHA256" --version 1.0.0-r0 \
  --imagebuilder-host "$OPENWRT_IMAGEBUILDER_HOST" \
  --signing-key "$OPERATOR_IPK_KEY" --public-key "$OPERATOR_IPK_PUBLIC_KEY" \
  --output "$OPENWRT_IPK_FEED"
```

只比较两种架构的 **未签名 IPK**，不建软件源时，可在非 root Linux 工作站上使用以下独立入口。
使用批准提交的干净工作树，按上文转移两份原始 v2 构建记录，不放裸程序。另备两份
`--stage-native-pair` 首装归档，摘要顺序均为 amd64、arm64。在 PATH 中预装
`.go-version` 指定的 Go，只用它离线读取编译信息。临时目录须容纳两份解出的程序。
`--native-version` 与原构建记录路径一致，`--version` 是两包共用的 opkg 版本。

```sh
python3 -IB packaging/native/openwrt-procd/build-native-ipks.py --stage-unsigned \
  --native-version "$NATIVE_VERSION" --version "$OPKG_VERSION" \
  --revision "$APPROVED_COMMIT" --tree "$APPROVED_TREE" \
  --amd64-sha256 "$APPROVED_AMD64_ELF_SHA256" --arm64-sha256 "$APPROVED_ARM64_ELF_SHA256" \
  --fresh-root "$FRESH_ROOT" --fresh-pins "$AMD64_ARCHIVE_SHA,$ARM64_ARCHIVE_SHA" \
  --relocated-product-pins "$AMD64_RECORD_SHA,$ARM64_RECORD_SHA" --output "$NEW_PREVIEW"
```

输出须是工作树外、本人独占的 0700 目录下的新绝对路径。成功时得到
`x86_64/`、`aarch64_generic/` 各一份 IPK 和 `review/UNSIGNED.json`，终端输出后者摘要。
未生成 Packages、签名或受信回执，不能据此安装或替代正式发包；失败时不要使用残留目录。

若只发布 24.10 的两种架构，不需要 APK 工具或 APK 密钥。先用同一个干净提交构建 Linux
双架构原生程序，分别批准程序摘要、提交和运营方公钥，再使用两个已核验的 24.10
ImageBuilder 的 `staging_dir/host`。使用规范绝对路径和全新的输出目录：

```sh
python3 packaging/native/openwrt-procd/build-native-ipks.py \
  --native-version "$NATIVE_VERSION" --revision "$APPROVED_COMMIT" --version 1.0.0-r0 \
  --amd64-host "$IPK_AMD64_HOST" --arm64-host "$IPK_ARM64_HOST" \
  --amd64-sha256 "$APPROVED_AMD64_ELF_SHA256" --arm64-sha256 "$APPROVED_ARM64_ELF_SHA256" \
  --signing-key "$OPERATOR_IPK_KEY" --public-key "$OPERATOR_IPK_PUBLIC_KEY" \
  --public-key-sha256 "$APPROVED_KEY_SHA256" --output "$OPENWRT_IPK_PAIR"
```

工具在签名前核对两份原生构建记录和静态程序，分别回读签名源，再整体发布
`x86_64/`、`aarch64_generic/` 和 `openwrt-ipk-pair.json`。保存成功输出的
`openwrt_ipk_pair_sha256`，它是构建回执摘要，不是签名。下方单源核验时将
`OPENWRT_IPK_FEED` 指向对应架构的子目录，并按目标选择工具和参数。不要把父目录作为源。
直接传入 host 时由操作者核实 ImageBuilder 来源；以上命令不授予设备安装或升级权限。

在 Linux x86-64 和上述 ImageBuilder 解压环境中，上述双架构构建和下方
`--verify` 均可将两个 `--*-host` 参数**替换**为下列参数。先从 OpenWrt 24.10.8
[x86/64](https://downloads.openwrt.org/releases/24.10.8/targets/x86/64/) 和
[armsr/armv8](https://downloads.openwrt.org/releases/24.10.8/targets/armsr/armv8/)
取得原包并独立核验官方签名清单。`IB` 是存放原包的规范绝对目录。工具先核对两份原始文件名和
内置 SHA-256，再在临时目录中取出各自的 usign、启动依赖和主机库；摘要匹配不替代官方签名验证。

```sh
--imagebuilder-release 24.10.8 \
--amd64-imagebuilder "$IB/openwrt-imagebuilder-24.10.8-x86-64.Linux-x86_64.tar.zst" \
--arm64-imagebuilder "$IB/openwrt-imagebuilder-24.10.8-armsr-armv8.Linux-x86_64.tar.zst"
```

需要在另一台 Linux 工作站复核留存的双架构源时，保留整个目录结构，使用同版本核验工具，
另行取得经批准的回执摘要、Git 提交和树、版本、两个 ELF 摘要及公钥摘要。不要从待核副本
自行计算替代批准值。使用独立可信的 ImageBuilder 和公钥，不需要签名私钥或原生构建目录：

```sh
python3 packaging/native/openwrt-procd/build-native-ipks.py --verify \
  --pair "$OPENWRT_IPK_PAIR" --receipt-sha256 "$APPROVED_IPK_PAIR_SHA256" \
  --revision "$APPROVED_COMMIT" --tree "$APPROVED_TREE" --version 1.0.0-r0 \
  --amd64-host "$IPK_AMD64_HOST" --arm64-host "$IPK_ARM64_HOST" \
  --amd64-sha256 "$APPROVED_AMD64_ELF_SHA256" --arm64-sha256 "$APPROVED_ARM64_ELF_SHA256" \
  --public-key "$OPERATOR_IPK_PUBLIC_KEY" --public-key-sha256 "$APPROVED_KEY_SHA256"
```

两边都验签、核对包内容和清单，且留存文件未变化，才输出 `verified_openwrt_ipk_pair_sha256`
及回执摘要。工具使用独立临时目录核验，不写留存目录，不重建、签名或安装。源码提交和树
由独立批准的构建回执绑定，并非从 IPK 反推出的源码证明。

在 Linux 上使用当前用户所有、权限为 0700 的父目录。构建器先在私有暂存目录回读文件、复验签名，
再用 `renameat2(RENAME_NOREPLACE)` 整体发布；不支持该操作时不覆盖或逐个写入目标目录。
在一个新的目录中输出 IPK、`Packages.gz`、`Packages.sig` 和校验清单，不输出私钥。
签名保护源索引，索引绑定 IPK 的长度和 SHA-256；**不能用 `opkg install ./happy.ipk`
代替从签名源安装**。
`data.tar.gz` 在每个文件之前列出它的全部上级目录（`etc/`、`usr/libexec/happy/`、`usr/share/doc/happy/licenses/runtime/` 等，
0755，属主 0），与 OpenWrt 自带软件包的布局一致：opkg 只解归档里列出的条目，不会创建缺失的上级目录，
没有目录条目时 `/usr/libexec/happy/openwrt-split-uci.uc` 和 `/usr/share/doc/happy/` 下的文件不会落盘。
`--verify` 要求这些目录条目恰好是文件需要的那些、各出现一次、顺序正确。在工具所在的本机先独立核对发布方公钥摘要和包：

```sh
python3 packaging/native/openwrt-procd/build-signed-ipk-feed.py --verify \
  --feed "$OPENWRT_IPK_FEED" \
  --imagebuilder-host "$OPENWRT_IMAGEBUILDER_HOST" \
  --public-key "$OPERATOR_IPK_PUBLIC_KEY" --public-key-sha256 "$APPROVED_KEY_SHA256"
```

请用构建该包的同一版本源码执行核验。工具会比对默认关闭的 UCI 配置、启动脚本、
双盘读取器、原生程序、包内清单、许可文件和安装总字节数。将输出的 `binarySha256`
与独立批准的原生程序摘要核对，不能用 IPK 整包摘要代替。
此核验不会联网、写入目标或加载陌生密钥，只验证复制件。管理员独立核对公钥后才在设备上
导入。用设备已有的 `check_signature` 从授权的离线本地源执行 `opkg update`，核对
Happy 源显示 `Signature check passed.`；部分 opkg 即使某个源签名验证失败也返回 0，
**不能只判断退出码**。不使用已有的未知缓存清单。成功后指定从该签名源的包名
`opkg install happy`，不要跳过签名或强制忽略依赖。离线时暂停原 WAN 源（先备份，
操作后再恢复，不删除原有官方信任钥匙）；一个自定义 `opkg -f` 文件并不保证系统目录中
已有的源不会被一并读取。使用同固件、同架构、可由官方钥匙验证的本地依赖源；
需要 procd、uci、coreutils-stat、ucode、ucode-mod-uci、coreutils-timeout 及其依赖。不以 Happy 的签名重新签官方依赖。

首装默认关闭；必须由专用非 root 账号完成本机登记并通过下述目录校验后再启动。
更新已安装版本前停止服务和冷备份，再确认 opkg 选中准确的新版和正确来源。
`/etc/config/happy` 作为配置文件由 opkg 保护，并保留独立状态目录；升级不可直接覆盖
现场配置、删除卷或重新登记。不涵盖其他 ARM 目标、旧 32 位或第三方固件。

### 在工作站预检 24.10.8 双盘 HTTPS 的 IPK 更新

**停服前**，从已有双盘 HTTPS 安装取得同一时点的 `/usr/lib/opkg/status` 和已提交的
`/etc/config/happy` 原始字节副本（非 `uci export`）。在设备上另行确认没有未提交更改、
覆盖层或包管理操作。独立核准两份副本的摘要、原版本、端口和两个 UUID。准备本次目标的
签名源副本（`Packages.gz`、`Packages.sig` 和确切的 IPK），另行核准公钥、新版号、
IPK 和其中原生程序各自的 SHA-256。不要从待查目录的自报数值反填。

在获准的新版源码目录下，用 Linux x86-64 普通账号运行。沿用上述独立核验的对应架构
24.10.8 ImageBuilder 原始 `staging_dir/host`（须包含 opkg、usign 包装器、程序和库），
以及经核准的 [24.10.8 opkg-key](https://github.com/openwrt/openwrt/blob/v24.10.8/package/system/opkg/files/opkg-key)
可执行文件。工具和父目录须由可信管理员保护，不从软件源或设备副本加载工具。文件都用规范绝对路径；
工具和临时目录路径不用空格。临时空间须能容纳目标包的多个副本。

```sh
python3 -IBS packaging/native/openwrt-procd/check-ipk-upgrade.py \
  --target "$TARGET" --imagebuilder-host "$VERIFIED_24_10_IMAGEBUILDER_HOST" --opkg-key "$OPKG_KEY" \
  --old-version "$OLD_PACKAGE_VERSION" --status "$SAVED_STATUS" --status-sha256 "$STATUS_SHA256" \
  --config "$SAVED_CONFIG" --config-sha256 "$APPROVED_BACKUP_SHA256" --approved-port "$PORT" \
  --approved-app-uuid "$APPROVED_APP_UUID" --approved-files-uuid "$APPROVED_FILES_UUID" \
  --feed "$NEW_FEED" --version "$NEW_PACKAGE_VERSION" --ipk-sha256 "$NEW_IPK_SHA256" \
  --binary-sha256 "$NEW_BINARY_SHA256" --public-key "$OPERATOR_PUBLIC_KEY" \
  --public-key-sha256 "$APPROVED_KEY_SHA256"
```

`TARGET` 为 `linux-amd64` 或 `linux-arm64`，版号如 `1.2.3-r0`。仅支持有 Happy 单一
`Conffiles` 记录（`/etc/config/happy` 和 64 位小写十六进制摘要）、上述六项直接依赖
已按原名安装、六项标准双盘 HTTPS 配置的副本。程序只在临时根投影这些记录，使用唯一的
本地签名源，要求 opkg 识别本机配置为已修改、且模拟仅升级 Happy。缺依赖、签名不符、
同版或降级、输出异常、输入变化均拒绝。若失败，保留原服务并人工核对。

成功 JSON 中 `disabledSha256` 是按下文规则推导的停用副本摘要，不修改现场配置。
`authorized: false` 表示这不是安装许可。它不证明实际已装包或现场选包、完整依赖冲突、
空间、挂载、备份或升级后配置一定保留。仍须单独核实现场与副本一致，获准后按维护流程停服、
核对旧包及冷备份，升级后比对原配置和两块盘，再决定是否启用；不要重新初始化。

### 升级或恢复前，核对单独留存的旧 IPK

若原始 IPK 已另存或改名，无需把它放回源目录。在 Linux 工作站准备本工具生成的原始单包源
`Packages.gz` 和 `Packages.sig`，以及与旧包安装文件、许可清单相符的源码。指定独立确认的旧版本、
旧 IPK 整包、旧原生程序和发布公钥摘要：

```sh
python3 -B packaging/native/openwrt-procd/build-signed-ipk-feed.py --verify-retained-ipk \
  --feed "$ORIGINAL_INDEX_DIRECTORY" --ipk "$RETAINED_OLD_IPK" \
  --version "$OLD_PACKAGE_VERSION" --ipk-sha256 "$APPROVED_OLD_IPK_SHA256" \
  --binary-sha256 "$APPROVED_OLD_BINARY_SHA256" \
  --imagebuilder-host "$VERIFIED_24_10_IMAGEBUILDER_HOST" \
  --public-key "$OPERATOR_PUBLIC_KEY" --public-key-sha256 "$APPROVED_KEY_SHA256"
```

工具先用 `usign` 验证解压后的索引，再核对指定的旧包，不会回退到源目录中的其他副本。
输出的 `signedIndexSha256` 是已验签的**未压缩索引**摘要；`initSha256` 是该 IPK 中启动脚本的摘要。
独立核实设备确实安装了这一包后，才能将后者用作前文的 `APPROVED_INSTALLED_INIT_SHA256`。
此命令不查询设备、不推断 opkg 实际选包、不安装或回滚，也不生成 APK 专用的 Q1。
缺少原签名索引、原件或审批依据时，不能只凭包名或版本号替代。

### 24.10.8 固件重启后，核对 IPK 缺席与保留配置

仅用于已独立确认的官方 24.10.8（`r29233-443ec4032a`）、默认 opkg 根目的地，
无另设的安装位置。固件维护前，除两盘冷备份外，另存已核验的 IPK、对应签名索引、
独立信任的公钥，以及 `/etc/config/happy` 和 `/etc/config/fstab` 各自批准过的文件和
SHA-256。不能从重启后的文件反算批准值，也不能使用 25.12 的 APK 核验结果。

固件重启后，重装前在独占维护窗口运行。x86/64 用 `linux-amd64`，armsr/armv8 用
`linux-arm64`，需有可信的 stat、timeout 和 sha256sum：

```sh
sh ./check-installed-ipk.sh --after-sysupgrade-ipk "$TARGET" "$SAVED_HAPPY_SHA256" "$SAVED_FSTAB_SHA256" &&
  sh ./check-boot-registration.sh --after-removal
```

第一步不运行 opkg。它在两次查询 procd 空登记前后，读取根库 status，核对原厂
base-files、opkg 和 procd 记录，确认未见 Happy 记录、包元数据及四个标准程序文件，
并逐次比对保存的两份配置摘要。第二步单独查启动别名。不支持改过底包的镜像。
有包记录（包括卸载后残留记录）、冲突文件、缺项或结果变化时停止核对，不能当成
全新安装。若包仍在，改走下节已安装核验。

两步通过也不代表 UCI 已生效、进程已退出、两盘已正确挂载、原管理员身份或 TLS 可用，
更不是重装许可。不要重新初始化。先核对两盘 UUID、原用户及权限、备份和停用状态；
另行获准重装时核验留存 IPK 和原签名索引，保留原配置，随后按下节复核安装及停用副本。

### 在设备上核对已安装的 IPK

适用于官方 OpenWrt 24.10.8（`r29233-443ec4032a`）默认根目的地。先在独占维护窗口
取消自启、停服并核实原进程已经退出。再用上述留存包核验结果中独立确认的 `target`、
`version`、`binarySha256`、`initSha256`、`readerSha256`、`installedManifestSha256`
依次填入参数。最后一项是包内安装清单，不是源目录下的发布清单；不要从待查机器反算批准值。

```sh
sh ./check-installed-ipk.sh "$TARGET" "$OLD_PACKAGE_VERSION" \
  "$APPROVED_OLD_BINARY_SHA256" "$APPROVED_INSTALLED_INIT_SHA256" \
  "$APPROVED_READER_SHA256" "$APPROVED_INSTALLED_MANIFEST_SHA256"
```

脚本只读比对固件、内核架构、根 opkg 库中 opkg 与 Happy 的已安装记录，以及程序、启动脚本、
双盘读取器和包内清单。两次观察之间相隔一秒，遇到包管理器锁、procd 登记或无法核实时拒绝。
默认不读取现场 UCI 设置或两块数据盘，不执行包管理器，不判断安装来源和可变配置是否仍然相同。
不持有维护锁，不证明进程退出；仍需单独执行 `check-boot-registration.sh --maintenance`
并确认冷备份。通过也不能作为恢复、降级或启动授权。

**24.10.8 恢复停用的 HTTPS 配置后**，若已装包包含与本版完全相同的 UCI 读取器，
可在同一条六参数命令后追加下列三种参数之一。按原布局使用前文 `prepare-disabled-restore.py`
生成并独立核准的**停用副本**摘要和原端口，不能用设备上的文件反算。这里不调用
25.12 专用的 APK 检查器。

```sh
# 内置存储
--disabled-https "$DISABLED_SHA256" "$PORT" overlay
# 单应用盘
--disabled-https "$DISABLED_SHA256" "$PORT" "$APPROVED_APP_UUID"
# 双盘
--disabled-https "$DISABLED_SHA256" "$PORT" "$APPROVED_APP_UUID" "$APPROVED_FILES_UUID"
```

此模式额外比对已提交的配置文件字节，并用已核准的只读读取器检查已提交和生效的 UCI
均停用、端口与 HTTPS 一致且存储布局匹配。如果存在 opkg 留下的
`/etc/config/happy-opkg` 或 `/etc/init.d/happy-opkg`（含坏链接），保持停用，由管理员审阅，
不要直接覆盖旧配置或自动删除冲突副本。旧读取器不兼容或核对失败时保留现场；
不要改用其他布局或将默认六参数检查当作配置核验。此处不检查实际挂载、TLS 材料或
应用状态格式。启动前仍须核准目标版本的状态兼容性，并使用对应的存储与 HTTPS 检查。

**双盘（24.10.8）**：如果还需同时核对原应用盘、用户文件盘及恢复的登记，在停服、取消自启后使用
同版可信目录中的两个检查器。以下六项包参数来自独立验过的目标 IPK（包括从受信源取得并验证的原发布 ELF），
其余为批准的原 UUID、端口和停用副本摘要：

```sh
sh ./check-first-install.sh --verify-disabled-restore-ipk "$TARGET" "$PACKAGE_VERSION" \
  "$APPROVED_ELF_SHA256" "$APPROVED_INSTALLED_INIT_SHA256" "$APPROVED_READER_SHA256" \
  "$APPROVED_INSTALLED_MANIFEST_SHA256" "$APPROVED_APP_UUID" "$APPROVED_FILES_UUID" \
  "$PORT" "$DISABLED_SHA256"
```

此模式核对已装 IPK、停用 UCI、独立的原 ext4 挂载和既有文件库登记的元数据。遇到
`happy-opkg` 冲突、包版本或程序不一致、两盘缺失、挂载变化等情况时保持停用。不会写盘、执行包管理器、
启动或回滚；不判断旧程序能否读取新状态数据，也不确认文件内容完整。

## 生成候选

从同一干净的 Git 检出构建。安装项目 `.node-version` 指定的 Node、`scripts/web_build_sbom.py` 固定的 npm 和
`.go-version` 指定的 Go，准备锁定依赖与可信缓存。源码模式即使在 `NODE_ENV=production`
下也安装前端构建依赖，并在构建前后核对锁文件、直接依赖和本地 Vite 入口。在已存在的私有输出目录中
生成指定架构的**未签名候选归档**：

```sh
python3 packaging/native/openwrt-procd/build-from-source.py \
  --target linux-amd64 --output "$AMD64_STAGING_ARCHIVE"
python3 packaging/native/openwrt-procd/build-from-source.py \
  --target linux-arm64 --output "$ARM64_STAGING_ARCHIVE"
```

两条命令在同一检出中顺序执行；如果并行，请各用一个独立的 Git worktree，
避免同时更新该检出的前端依赖和构建目录。构建不会覆盖已有输出。

如果已在同一干净检出中运行过 `sh scripts/package.sh --linux-only "$NATIVE_VERSION"`，
可直接复用该架构的 Linux 原生程序和构建记录。以下三项要同时提供：原生版本标签、
独立核准的完整提交号、该架构 **Happy 可执行文件**的 SHA-256（不是压缩包摘要）。

```sh
python3 packaging/native/openwrt-procd/build-from-source.py \
  --target linux-arm64 --output "$ARM64_STAGING_ARCHIVE" \
  --native-version "$NATIVE_VERSION" --revision "$APPROVED_COMMIT" --sha256 "$APPROVED_ARM64_ELF_SHA256"
```

改用 `linux-amd64` 时也要换用对应的摘要和新输出路径。此模式仍需项目指定的 Go
读取编译信息，不执行目标程序、不重编、不调用签名工具。记录缺失或不匹配时直接失败，
不会改用源码重建。输出仍是未签名的暂存归档，不是 APK 或 IPK。

**在另一台工作站复用单个架构**：检出同一笔提交，在空的原生输出目录下原样放入
`bin/packages/happy-$NATIVE_VERSION-linux-arm64/happy` 和
`bin/packages/native-evidence/happy-$NATIVE_VERSION/arm64-product.json`。
两者都用普通文件，不要链接、编辑记录或重建原机路径。除以上三项外，另从独立核准渠道取得
**该 JSON 原始文件**的 SHA-256；不要从待核验副本自行生成批准值。

```sh
python3 packaging/native/openwrt-procd/build-from-source.py \
  --target linux-arm64 --output "$ARM64_STAGING_ARCHIVE" \
  --native-version "$NATIVE_VERSION" --revision "$APPROVED_COMMIT" \
  --sha256 "$APPROVED_ARM64_ELF_SHA256" \
  --transferred-product-sha256 "$APPROVED_ARM64_PRODUCT_JSON_SHA256"
```

单架构程序升级也可加此选项，仍须另行提供原安装程序摘要及三个旧文件副本。
切换到 amd64 时须一起换用其程序、记录、核准值和输出路径。这不是双架构一致性证明。

**异机一次准备两种架构的首装归档**：按上文双架构 APK 的转移布局准备两份程序及两份
原始构建记录，使用独立核准的四项摘要。两份记录都必须是带有相同前端摘要的 v2 记录。
在 Linux 上使用非 root 账号，在自己拥有的 0700 目录内选择一个不存在的新绝对路径：

```sh
python3 -IB packaging/native/openwrt-procd/build-from-source.py --stage-native-pair \
  --native-version "$NATIVE_VERSION" --revision "$APPROVED_COMMIT" \
  --amd64-sha256 "$APPROVED_AMD64_ELF_SHA256" --arm64-sha256 "$APPROVED_ARM64_ELF_SHA256" \
  --relocated-product-pins "$AMD64_RECORD_SHA,$ARM64_RECORD_SHA" --output "$NEW_PAIR_DIRECTORY"
```

核对两份归档后一次发布 `linux-amd64/happy.tar.gz` 和 `linux-arm64/happy.tar.gz`，
不重编、不签名。若失败后已有输出，请保留并复核，不要直接使用。两份归档均须另行核准
归档摘要，才能作为上文单架构 APK 或 IPK 的 `--archive` 输入；不代表通过设备验收。

已有独立核准的目标二进制时，可以直接使用原暂存入口：

```sh
python3 packaging/native/openwrt-procd/stage-openwrt.py \
  --binary "$OPENWRT_ARM64_BINARY" --sha256 "$APPROVED_SHA256" \
  --target linux-arm64 --output "$ARM64_STAGING_ARCHIVE"
```

暂存器核对摘要、ELF 架构、静态可执行格式，并输出只含二进制、procd 脚本、只读 UCI 核验器、默认关闭的
UCI 配置及逐文件摘要的归档。不会覆盖已有输出。检查 `go version -m` 中的产品路径、
`GOOS`、`GOARCH`、`CGO_ENABLED`、`vcs.revision` 与 `vcs.modified`；ELF 校验本身
不证明来源。归档不包含账号、状态、密钥、OpenWrt 固件或发布签名。

## 专用目标的安装前置条件

- 必须是授权的 OpenWrt 设备，管理员核对固件、CPU、持久 overlay、时钟、剩余空间和执行权限。
- 由目标系统的管理流程预先建立专用非 root 用户及同名组 `happy`。默认保留
  `storage=overlay`，使用持久目录 `/etc/happy/state`。状态目录归 `happy:happy`、
  模式 0700，父目录归 `root:root`、模式 0755 或 0711。状态文件、登记标记与
  `password-policy.json` 应为 `happy:happy` 的 0600 普通单链接文件。把状态当作
  秘密；不要指向 `/tmp`，也不要无核对地纳入固件或通用升级存档。
- 在由该账号持有的专用终端里，先完成项目[本机账号初始化](../../../docs/local-identity.md)。
  适配器不生成口令，不运行首次登记，也不会默认开启服务。仅复制候选文件不等于启用。
- 程序、init 脚本和 UCI 文件由 root 管理。启用后，脚本仅在已有安全登记状态、
  专用账号和端口有效时配置 procd。管理地址固定为 `127.0.0.1`，启动输出不会写入
  procd 日志。单个用户后续自行配置的业务监听不由此约束。没有防火墙开口或远程配置动作。
- 更新前保存完整状态和旧二进制，按数据格式契约决定能否回滚；停用或撤下服务不删
  `/etc/happy/state`。不要让旧二进制打开不兼容的状态。


### 首装：应用数据和用户文件使用两块独立挂载

以下步骤仅用于获准、已停服且从未登记的全新安装。两版均须先独立核对软件源签名和包。
`x86/64` 对应 `linux-amd64`、`x86_64`，`armsr/armv8` 对应 `linux-arm64`、`aarch64_generic`。
已登记、升级、重装或状态不明的实例不能走首装，不要覆盖原管理员身份、TLS 或文件库。

- **25.12.6 APK**：核对 `/etc/apk/arch`。ARM 目标的 `apk --print-arch` 显示编译架构
  `aarch64`，不能据此选包。离线时由匹配固件和架构的 OpenWrt 签名索引解析官方依赖，
  不要强装未独立签名的本地依赖。
- **24.10.8 IPK**：仅用上述原厂固件、默认根目的地和 opkg 签名索引。先按“升级或恢复前，
  核对单独留存的旧 IPK”的方法核验本次**新装版本**的 IPK 原件与原签名索引，保留其中的
  `target`、`version`、`binarySha256`、`initSha256`、`readerSha256`、`installedManifestSha256`。
  不把设备上自行计算的值当作批准依据。

1. 从原厂签名源安装 `shadow-groupadd`、`shadow-useradd`（源会解析 `shadow-common`）、
   `block-mount`、`coreutils-stat` 和 `coreutils-timeout`。先核对 `groupadd`、
   `useradd`、`/sbin/block`、`stat`、`timeout`、`start-stop-daemon` 可用。不要临时用
   BusyBox 的同名命令代替未提供的工具。安装包不替管理员创建服务账号。
2. 仅在管理员明确批准且系统里确无同名用户和组时，在本机控制终端分别执行：

   ```sh
   groupadd --system happy
   useradd --system --gid happy --no-user-group --no-create-home \
     --home-dir /mnt/happy-data/state --shell /bin/false happy
   ```

   保持账号密码锁定，不给它 SSH 或交互登录权限。如果名称已存在，不改密码、不重新建账号：
   由管理员核对它确为这台 Happy 的专用非 root 用户和同名组；UID 和主 GID 都不复用，组里不得加入其他用户名，
   `happy` 也不得加入其他组。恢复固件的账号文件后同样要核对。已绑定双盘的实例在启动和健康检查时也要求该账号的登录 shell 为 `/bin/false`。若不匹配，保留原数据和磁盘绑定，先由管理员核对账号，不要改用单盘配置绕过检查。此项不改变旧内置或单应用盘的 shell 检查规则。
3. 通过 OpenWrt 的挂载管理将两块不同的可写 ext4 文件系统持久挂载到 `/mnt/happy-data`
   和 `/mnt/happy-user-files`，独立记录批准的两个 UUID。按下方挂载核对方法分别检查
   两个真实块设备；没有核对就不要创建目录、改属主或登记。核实后仅给应用盘上的
   `state` 目录及已挂好的用户文件盘根设置 `happy:happy`、模式 `0700`；应用盘根
   和 `/mnt` 保持 root 所有，模式 `0755` 或 `0711`。不要对现有目录树递归改权限，
   也不要把普通目录、临时盘、同一盘的另一个目录当作独立文件盘。
4. 安装已批准的 Happy 包后，保持 `happy.main.enabled=0`，核对仍是出厂配置且无待提交变更。
   在管理员终端进入同版受信、仅管理员可改的脚本目录执行[首装检查](check-first-install.sh)。
   两个 UUID 必须来自独立批准记录。只选对应系统的一条命令。

   **25.12.6**：ELF 摘要取自同一份已独立核验的目标架构签名 APK 中的 `/usr/sbin/happy`。

   ```sh
   sh ./check-first-install.sh "$APPROVED_APP_UUID" "$APPROVED_FILES_UUID" "$APPROVED_HAPPY_ELF_SHA256"
   ```

   检查前后均只读确认 Happy 没有任何 procd 登记，且没有未处理的 `happy.apk-new`。
   仍有旧登记、查询失败或存在待合并文件时保持禁用，不登记、不重复启停，也不删除冲突文件。
   旧两参数形式仅核对首装环境，不确认程序字节；不要据此提交首次登记输入。

   **24.10.8**：同一目录必须有本版 `check-installed-ipk.sh`。输入上面留存的六项批准值和两盘 UUID：

   ```sh
   sh ./check-first-install.sh --first-ipk "$TARGET" "$PACKAGE_VERSION" \
     "$APPROVED_HAPPY_ELF_SHA256" "$INIT_SHA256" "$READER_SHA256" "$INSTALLED_MANIFEST_SHA256" \
     "$APPROVED_APP_UUID" "$APPROVED_FILES_UUID"
   ```

   IPK 入口在检查前后均核对同版脚本摘要，并调用它核对原厂板型、根 opkg 记录、四个已装文件及
   procd 空登记，不调用 apk 或 opkg。缺少原件或核验失败时停止，不要改用另一系统的检查。
   两种检查均拒绝已有 `state.json`（包括失效链接），即使目录缺少所有者登记标记也不得走首装。
   保留原状态，从独立的升级或停用恢复流程核对；不要删除旧状态重试。预先准备的密码策略和 TLS
   文件仍可保留，首装检查不读取这些内容或证明其有效。
   两种检查都不代替停服确认、设备授权或启动验收，不改配置，不执行登记。

   对应检查通过、管理员批准后，保持服务和自启停用。两版包使用同一个原生首次政策入口，
   不要求路由器安装 Python。若应用目录尚无状态和政策（允许保留同一账号下的两份私有 TLS 文件），
   将已独立批准的 `password-policy.json` 放在
   专用账号持有的另一处 0700 私有目录内，文件模式为 0600。独立核对政策字节的
   SHA-256。以下 `HAPPY_UID`、`HAPPY_GID` 为前面核准的专用账号数字身份；
   从同一挂载命名空间记录已核准的应用目录设备、inode 和挂载 ID：

   ```sh
   APP_STATE=/mnt/happy-data/state
   APP_MOUNT_ID="$(awk '$5 == "/mnt/happy-data" { print $1; n++ } END { exit !(n == 1) }' /proc/self/mountinfo)"
   APP_STATE_DEV_INO="$(stat -c '%d:%i' "$APP_STATE")"
   APP_STATE_ID="$APP_STATE_DEV_INO:$APP_MOUNT_ID:$HAPPY_UID:$HAPPY_GID"
   start-stop-daemon -S -c happy:happy -x /usr/sbin/happy -- \
     password-policy-install-first --file "$PRIVATE_POLICY_FILE" --sha256 "$APPROVED_POLICY_SHA256" \
     --data "$APP_STATE" --data-id "$APP_STATE_ID" --confirm import-first-policy-only
   ```

   只有退出码 0、`first-policy-installed` 和原批准的 SHA-256 都一致才继续。此命令不替换文件，
   不登记账号、不启动服务，也不触碰文件盘。若已按其他受信程序放入合格政策，保留原文件，
   先另行核对，不用此首装入口覆盖。不会读取或验证 TLS 内容。遇到不确定回执，保留现场，不要重试覆盖。
   该操作依赖本章已有的 `start-stop-daemon`、`stat`、真实 procfs，以及两版原厂内核
   的 mount ID 和 ext4 匿名文件支持。同版程序的普通启动和首次登记在首次创建
   `state.json.lock` 时会与政策导入互斥；旧程序或人工写入不受该锁约束，因此仍要保持停服和独占维护。
   服务器仍停用时在同一控制终端做[首次登记](../../../docs/local-identity.md)：

   ```sh
   start-stop-daemon -S -c happy:happy -x /usr/sbin/happy -- \
     --data=/mnt/happy-data/state --identity-action=initialize-interactive \
     --password-policy=/mnt/happy-data/state/password-policy.json
   ```

   只在同一终端核对并确认程序给出的计划 ID。再按
   [独立文件夹登记](../../../docs/files/owned-folders.md#单独的文件存储盘linux-原生新文件夹库)
   用已有所有者身份准备另一份私有临时输入，在同一控制终端以相同方式降权执行：

   ```sh
   start-stop-daemon -S -c happy:happy -x /usr/sbin/happy -- \
     folders-enroll --data=/mnt/happy-data/state --media-root=/mnt/happy-user-files --media-profile=mounted-media-v1 \
     --owner-input="$PRIVATE_FOLDER_OWNER_INPUT"
   ```

   两次确认使用不同的程序计划。资料核对完成后安全清理临时输入，保留应用状态和独立
   文件盘。先按下文准备管理端 HTTPS 证书、私钥和 CA，暂不启动服务。

   **在管理员工作站生成双盘首装配置**：仅适用于已完成上述登记、保持停服、禁用且
   `/etc/config/happy` 仍是未修改出厂文件的实例。把该文件逐字节复制为 `untouched-happy`，
   不使用 `uci export`。在私有空目录中执行以下命令。`TRUSTED_DIR` 指向已核准的同版 Linux
   原生包离线帮助中的 `packaging/native/openwrt-procd`，其中包含[首装配置工具](prepare-split-uci.py)。
   两个 UUID 必须沿用首装检查的独立批准值，端口也须事先核准。

   ```sh
   umask 077
   set -C
   python3 -IB "$TRUSTED_DIR/prepare-split-uci.py" \
     --approved-app-uuid "$APPROVED_APP_UUID" --approved-files-uuid "$APPROVED_FILES_UUID" \
     --approved-port "$APPROVED_PORT" < untouched-happy > proposed.uci
   ```

   仅审阅成功输出的六条 UCI 设置：`enabled=0`、`management_transport=https`、端口、
   应用盘 UUID、文件盘 UUID 和 `storage=mounted`。不要当作 shell 脚本运行或直接管道传给设备。
   若不是全新默认文件，勿重置或覆盖原配置。管理员另行授权后，先核对仍是同一份默认文件、
   服务和自启均已停用、`uci changes happy` 无待提交内容，再决定是否使用 `uci batch`。
   批处理不是原子操作；核对生效的六项和待提交变更，确认无其他改动后才单独提交。
   保持禁用，按下文用两个 UUID 执行 `check_storage` 和带原端口的 `check_https`。
   工具不会提交、启用或重启，也不适用于升级或恢复。

   启动、健康和恢复检查不会把未提交、
   临时移除或与持久设置不符的盘绑定当成旧单盘配置。双盘服务还要求现有文件夹库登记的路径
   正好是 `/mnt/happy-user-files`；登记缺失、不安全或指向其他路径时，Happy 不会启动监听。
   只有确认从未登记过，才按上面的停服务、本机登记步骤操作。恢复或情况不明时保留原盘及应用状态，
   由管理员核对原登记；不要删除登记、另建库或改用单盘来绕过检查。两项检查通过且获准后再手动启用；
   对含 `start_split_https` 命令的本版 IPK 或 APK，保持停服、另行确认已提交启用后，
   用当初独立批准的两个 UUID 和 HTTPS 端口发起一次启动（不要从当前配置反填）：

   ```sh
   /etc/init.d/happy start_split_https "$APPROVED_APP_UUID" "$APPROVED_FILES_UUID" "$APPROVED_PORT"
   ```

   此命令不修改 UCI、不开启开机登记，也不预先停止已有服务。它核对启用状态、双盘布局和
   端口，沿正常启动路径复核本次挂载计划和 TLS；不固定上次检查时的证书字节或物理磁盘。
   若检查失败，不要改用不带批准参数的普通启动代替。旧版脚本没有此命令，先核对脚本版本。
   提交启用设置后，`start` 只发起一次启动请求，随后最多执行两次 `health`，间隔一秒。
   每次限时 12 秒，超时再给一秒结束检查。`health` 在探测前后都确认 procd
   的 `happy instance1` 是同一个已安装程序进程，并在当前网络命名空间持有同一个
   `127.0.0.1` 监听。其他进程应答、只监听通配地址或无法核对 procfs 时不确认就绪。
   未就绪会返回非零，不会自动停服、重启或回滚；先检查 `status` 和 `health`，
   不要把失败当作已停机。禁用时仍不启动、不探测。
   原实例也可能继续应答；成功只说明这次检查的进程与端点一致，不证明本次注册成功、
   进程已替换或持续可用。启动后，由获准管理员在设备上
   分别读取两次 `ubus call service list '{"name":"happy"}'` 的成功结果，保存为私有采集文件。
   可在 Linux 管理工作站用 [注册核对工具](verify-mounted-procd-registration.py)
   `python3 verify-mounted-procd-registration.py --split --port "$APPROVED_PORT" "$FIRST_CAPTURE" "$SECOND_CAPTURE"`
   检查这份 mounted HTTPS 配置的注册元数据是否一致。该工具不连接设备，不证明本次启动
   成功，也不判断进程就绪。再运行 `/etc/init.d/happy health`，登录核对两块盘。
   **如需开机自启**，先完成这次手动验收，再由管理员运行 `/etc/init.d/happy enable`，
   随后在设备上用随本版本审阅的只读脚本
   `sh ./check-boot-registration.sh "$APPROVED_HAPPY_INIT_SHA256"` 核对 S95、K10 两个链接和目标脚本。
   摘要取自同一份已验证的安装包内的 `/etc/init.d/happy`，不要现场对设备上的脚本计算摘要代替。
   若检查失败，核对两个链接与安装包；检查器不会改动设备。UCI 的 `happy.main.enabled=1`、
   立即 `start` 与开机注册是不同操作；安装包不替你注册开机启动。
   在授权的维护窗口做一次冷启动验收，重新检查两块盘、`health`、登录和原文件；
   盘未就绪时保留失败结果，待两块盘核实后再手动启动，不退回其他数据路径。
   取消自启用 `/etc/init.d/happy disable`；它不停止当前实例，需要停服时另用 `stop`。
   迁移或升级已登记实例时不要重新初始化，也不要对替换盘重做登记。



### 手动双盘启动后没有收到回执

适用于已获准提交启用、已发出一次启动请求、**还没有登记开机启动**的 25.12.6 双盘 HTTPS 升级窗口。
不要重复启动、停服或重新初始化。UCI 仍为禁用时不用本模式，保持禁用，改用上文的双盘禁用恢复检查。
如有未决更改、原盘或程序身份不明，先核对维护记录，不要为使核验通过而修改现场。

1. 在设备上分两次运行 `ubus call service list '{"name":"happy"}'`，分别保存成功的完整输出。
   不要覆盖旧采集、改换行或重排 JSON。将两份采集分别传到 Linux 管理工作站的私有目录，各为本人所有的 0600 普通文件。
   在工作站读取原批准端口对应的登记：

   ```sh
   python3 -IB verify-mounted-procd-registration.py --split --manual-binding \
     --port "$APPROVED_PORT" "$FIRST_CAPTURE" "$SECOND_CAPTURE"
   ```

2. 仅在两份独立采集字节完全相同、登记命令、账号和双盘参数均符合预期时，才将输出的
   `observation` 和 `bindingSHA256` 分别作为下方最后两项输入。该摘要只绑定采集及其解释，不是签名。
   init 和 ELF 摘要来自同一已核准安装包；**启用版** UCI 的原始字节摘要、双盘 UUID 和 HTTPS 端口来自
   升级前独立批准的记录，不是禁用副本或当前设备临时计算的替代值。在设备上从可信副本执行：

   ```sh
   sh ./check-boot-registration.sh --manual-split "$INIT_SHA256" "$ENABLED_SHA256" \
     "$APPROVED_PORT" "$APPROVED_APP_UUID" "$APPROVED_FILES_UUID" "$ELF_SHA256" \
     "$OBSERVATION" "$BINDING_SHA256"
   ```

脚本只读核对已提交和生效的设置、受信程序、开机链接未登记，以及间隔一秒的两次当前 procd 回复。
`running:PID` 还要求观察前后同一进程目录、启动时刻和已安装可执行文件；`stopped:退出码`
表示 procd 仍保留停止登记，不证明进程已退出。无登记或内容变化则不确认。
成功也不能证明这次启动请求被接受、旧进程已更换、挂载或服务健康。仍需独立核对两块盘、健康、登录及文件；
结果不明时不要开启自启、替换程序、重放启动请求或据此回滚。开机登记完成后使用
`--activated-split` 核对启用配置和登记链接，不再使用本模式。

## 已登记实例：启用前只读核对存储布局

24.10 IPK 和 25.12 APK 均可使用本版本的 `/etc/init.d/happy check_storage`。
在维护窗口确认服务已停止、UCI 已提交 `enabled=0` 后，按原始部署记录选**一条**命令。
不要从待核对的当前配置反抄 UUID，也不要为通过检查而切换布局。

```sh
/etc/init.d/happy check_storage overlay
/etc/init.d/happy check_storage "$APPROVED_APP_UUID"
/etc/init.d/happy check_storage "$APPROVED_APP_UUID" "$APPROVED_FILES_UUID"
```

依次对应内置、单应用盘、独立应用盘和文件盘。缺少文件盘绑定时，第三条不会按单盘通过。
核对失败时保持停用，检查 UCI 未提交的改动、`storage`、`mount_uuid`、`user_files_uuid`
及实际挂载，勿重新登记。命令只检查配置、所选挂载、服务账号及登记文件权限，
不会迁移数据或启动服务；它不判断进程是否已停，也不验证库内容、证书链或替代启动后的健康检查。

已停服且明确提交 `enabled=0` 和 `management_transport=https` 时，按原布局选一条，
在启用前核对已批准的端口、管理证书、私钥和 CA：

```sh
/etc/init.d/happy check_https overlay "$APPROVED_PORT"
/etc/init.d/happy check_https "$APPROVED_APP_UUID" "$APPROVED_PORT"
/etc/init.d/happy check_https "$APPROVED_APP_UUID" "$APPROVED_FILES_UUID" "$APPROVED_PORT"
```

双盘不能省略文件盘 UUID。检查使用与启动相同的非 root TLS 预检，并复核原配置和挂载；
不启用服务，不证明进程已退出或 HTTPS 监听可用。检查失败时保持停用，核对原布局和证书材料。

## 管理端使用 HTTPS（可选）

默认在回环地址 `127.0.0.1:16666` 提供 HTTP。启动和 `health` 检查要求端口与管理协议和已保存的 UCI 配置一致；更改后请先核对并提交配置。
独立文件夹库需要管理端直接使用 HTTPS，不能用反代替代 Happy 本身的 TLS。
为当前状态目录准备由 Happy 账号独占的 `management-tls.json`（仅含 `certificatePEM` 证书链和
`privateKeyPEM`）及 `management-ca.pem`（用于核对该链的 CA）。两者须为 Happy 账号及同名组所有、
模式 `0600` 的普通单链接文件。证书须适用于 `127.0.0.1` 的 IP SAN；不读取其他目录的证书。
启用 HTTP 和 HTTPS 都需要同固件、同架构的可信 `coreutils-timeout`。脚本在提交启动请求前会检查限时工具是否可用，HTTPS 预检也使用该工具。

停服务后，用 UCI 将 `happy.main.management_transport` 设为 `https` 并保存，再启动并运行
`/etc/init.d/happy health`。在受信客户端通过原有本地转发访问
`https://127.0.0.1:16666`（端口使用当前 UCI 值），仅信任经核对的 CA。材料缺失、证书不匹配或
CA 校验不通过时不会改用 HTTP；修复后重新启动。HTTPS 模式下进程异常退出后需要手动启动，
让服务重新核对材料，不自动跳过预检。请停服务再更换证书文件，不手工向 daemon 加旗标。

## 为现有实例准备只换程序的升级包

已运行本适配方案且 procd 脚本和只读 UCI 核验器均未变更时，不要用首装归档覆盖路由器：首装包含默认关闭的
UCI 文件。改用同架构的只换程序归档。用此前可信清单里的已安装二进制摘要作为
`APPROVED_INSTALLED_SHA256`；不把现场未知程序的摘要当成可信版本。

```sh
python3 packaging/native/openwrt-procd/stage-openwrt.py --binary "$OPENWRT_ARM64_BINARY" \
  --sha256 "$APPROVED_SHA256" --target linux-arm64 --upgrade-from "$APPROVED_INSTALLED_SHA256" \
  --output "$ARM64_UPGRADE_ARCHIVE"
```

若仅留有该目标的已审首装暂存归档，可在同一套可信打包脚本所在的 Linux 工作站
直接转制，不需要手工解包、编译或在交付目录中保留裸程序。用非 root 账号，
全部使用无链接的绝对路径和独立的普通文件；输出为本人独占的 0700 目录下的新文件。
原归档、原安装程序和新程序的三个摘要必须分别来自可信批准记录。

```sh
python3 -IBS packaging/native/openwrt-procd/prepare-package-input.py \
  --archive "$APPROVED_ARM64_FRESH_STAGE" --archive-sha256 "$APPROVED_FRESH_STAGE_SHA256" \
  --sha256 "$APPROVED_NEW_ELF_SHA256" --target linux-arm64 \
  --upgrade-from "$APPROVED_INSTALLED_SHA256" --installed-binary "$OBSERVED_HAPPY_BINARY" \
  --installed-init "$OBSERVED_HAPPY_INIT" --installed-split-reader "$OBSERVED_SPLIT_READER" \
  --output "$ARM64_UPGRADE_ARCHIVE"
```

此模式只输出未签名的只换程序归档，不再输出单个 ELF。首装归档必须匹配当前打包脚本，
包括默认禁用的 UCI、init 和核验器，后两项还要与原安装副本一致。工具使用私有临时
文件进行打包和回读，不运行目标程序。它不从旧归档推断 Git 版本、编译信息或整机状态；
退出失败时不要使用任何残留输出。转制成功仍须单独批准新归档摘要，再按下文核对。
不要用它代替 APK 或 IPK 的签名升级流程。

归档只含 `payload/happy` 和 `manifest.json`，没有覆盖 `/usr/sbin`、UCI、procd 或状态
目录的条目。清单绑定原二进制、新二进制及所需的 procd 脚本和 UCI 核验器摘要，不是发布签名。
在管理工作站上可先进行不解包的整包核对。把目标正在使用的程序、init 脚本和 UCI 核验器复制到
私有目录（不复制业务数据或密钥）。使用批准记录里的**归档**摘要，不用现场重新算出的
摘要替代。架构应来自已核对的目标信息。

```sh
python3 packaging/native/openwrt-procd/stage-openwrt.py --verify-upgrade \
  --archive "$ARM64_UPGRADE_ARCHIVE" \
  --archive-sha256 "$APPROVED_ARCHIVE_SHA256" --target linux-arm64 \
  --installed-binary "$OBSERVED_HAPPY_BINARY" --installed-init "$OBSERVED_HAPPY_INIT" \
  --installed-split-reader "$OBSERVED_SPLIT_READER"
```

成功时会输出新旧程序、init 脚本和整个归档的核对摘要。该命令不写文件、不运行程序、不连接
路由器；它只说明传入的副本相互匹配，不证明目标自取样后未变、没有未保存的配置或可安全回滚。

如需在管理工作站取出候选程序，不要另行解开 tar。使用非 root Linux 账号，把上面的
`--verify-upgrade` 改为 `--prepare-upgrade`，保留其余参数并追加：

```sh
  --replacement-sha256 "$APPROVED_NEW_ELF_SHA256" --output "$NEW_PRIVATE_DIRECTORY"
```

新程序的 SHA-256 必须来自独立核准的构建记录，不能从待验归档自行取值。
归档及三份现场副本须为无链接的绝对路径；目标须为本人所有、权限 0700 的目录中的
新绝对路径，文件系统支持 `renameat2(RENAME_NOREPLACE)`。工具从同一次核验的内存数据
默认只写入固定的 `payload/happy`，回读字节后整目录发布。文件权限为 0600，不可直接执行；
不会安装、停服、启动或变更原件。仅使用成功返回的候选，失败时先核对现有目录，不要覆盖重试。
如需留存原程序，给 `--prepare-upgrade` 另加
`--retain-previous-sha256 "$APPROVED_INSTALLED_SHA256"`。必须使用独立批准的原程序摘要。
工具将同一次读取核验过的原程序副本写入 `previous/happy`（0600），和新程序一起回读、
同步并整目录发布。成功时输出 `retainedPreviousSha256`。这只保留程序，不备份配置、
状态或用户文件，不保证旧程序能读取更新后的数据，也不提供自动降级。由 opkg 或 apk
管理的安装应使用原包管理流程，不要用这两个文件覆盖。
原 `--verify-upgrade` 仍只读。

**同批留存已停用的双盘配置**（仅手动部署）：若还要保留当前已提交的双盘 HTTPS 配置，
在含 `--retain-previous-sha256` 的准备命令后追加以下五项。使用独立批准的原配置
SHA-256、两个 UUID 和端口。原始逐字节副本用本人独占的 0600 普通文件绝对路径，
与两个程序和归档分开。使用同版可信工具目录和独占的私有输出工作区。

```sh
--retain-uci "$PREVIOUS_HAPPY_UCI" --previous-uci-sha256 "$APPROVED_PREVIOUS_UCI_SHA256" \
  --approved-app-uuid "$APPROVED_APP_UUID" --approved-files-uuid "$APPROVED_FILES_UUID" \
  --approved-port "$APPROVED_PORT"
```

同目录的 `prepare-disabled-restore.py` 按默认双盘 HTTPS 规则处理至多 1024 字节的副本，
不接受旧布局。输出只增加 `disabled/disabled-happy`（0600），不会将启用配置写入留存目录。
成功时另输出 `previousUciSha256` 和 `disabledUciSha256`；独立保管原件与批准值。
**下文中断核对时**，对此三目录批次还须追加上面三个 `--approved-*` 参数，
并用 0600 的新现场 UCI 副本和**原配置**的批准摘要。工具从现场副本重新推导停用字节，
与同批留存件逐字节比对。未选此模式的双目录仍按原命令核对。
目录整批发布后若同步或复核失败，可能已有完整输出；保留现场，未成功退出不能视为确认。
这不防范同账号任意并发修改，不备份应用状态或用户文件，不是恢复或降级授权。

更新前，仍需在目标只读核对 `sha256sum /usr/sbin/happy /etc/init.d/happy /usr/libexec/happy/openwrt-split-uci.uc`，
分别对照清单的 `expectedInstalledBinarySha256`、`requiredInitSha256` 和 `requiredSplitReaderSha256`，另核对暂存
`payload/happy` 的摘要及设备架构。任一不符时不要替换；缺少核验器、新 init 脚本或 UCI 迁移应另行评审完整签名软件包。
确认有停机窗口和完整冷备份后，才由目标管理员换程序；保留 UCI、init 和原状态，不重新登记。
恢复服务后用原管理员登录并读回已知业务配置。这个归档不安装、不自动回滚，也未在路由器上验收。

### 换程序中断后，只读比对现场副本

换程序前应单独核准并留存原 `/etc/config/happy` 的逐字节 SHA-256，并按上文同时留存新旧程序。
中断后不要重试覆盖。在管理工作站用同一份批准归档、私有留存目录及重新取得的四份现场副本核对：

```sh
python3 packaging/native/openwrt-procd/stage-openwrt.py --check-upgrade-state \
  --archive "$ARM64_UPGRADE_ARCHIVE" --archive-sha256 "$APPROVED_ARCHIVE_SHA256" --target linux-arm64 \
  --prepared "$NEW_PRIVATE_DIRECTORY" --previous-sha256 "$APPROVED_INSTALLED_SHA256" \
  --replacement-sha256 "$APPROVED_NEW_ELF_SHA256" --installed-binary "$OBSERVED_HAPPY_BINARY" \
  --installed-init "$OBSERVED_HAPPY_INIT" --installed-split-reader "$OBSERVED_SPLIT_READER" \
  --installed-uci "$OBSERVED_HAPPY_UCI" --previous-uci-sha256 "$APPROVED_PREVIOUS_UCI_SHA256"
```

使用原非 root 账号、各自独立且无链接的绝对路径。UCI 副本最多 64 KiB，注释或换行变化也会拒绝。
成功时 `observedProgram` 为 `previous`（原程序）或 `replacement`（新程序）。只比对文件内容，
不能区分从未替换与已换回相同字节，也不证明现场运行版本、未提交的 UCI 变更、状态兼容性或恢复成功。
缺失或不符时先人工核查。命令不写配置、不启停服务，也不授予安装或回滚许可。

### 单独导出待复核的旧程序与停用配置

仅当现场程序副本为新版本、UCI 仍是原件且原先已用 `--retain-uci` 留存三目录时，
可在上述核对命令中同时追加：

```sh
--approved-app-uuid "$APP_UUID" --approved-files-uuid "$FILES_UUID" --approved-port "$PORT" \
  --export-previous "$NEW_REVIEW_DIRECTORY"
```

使用原先独立批准的盘 UUID 和 HTTPS 端口。在留存目录外选择本账号私有的 0700 父目录，
指定其下不存在的新绝对路径。成功只导出 `previous/happy`、`disabled/disabled-happy`
两份 0600 文件，按 `exportedPreviousSha256` 与 `disabledUciSha256` 再核对。
失败时若目录已出现，保留现场并单独核查，不要直接使用。导出不改动现场，不含状态及用户文件，
不证明旧程序能读取新状态，不能替代完整冷备份、兼容性评审与恢复授权。

## 选用单独的持久盘

1. 在目标上通过 OpenWrt 自己的挂载管理，将为 Happy 准备的可写 ext4 文件系统完整挂载到
   `/mnt/happy-data`。软件不会格式化、挂载或编辑固件配置。不要在**未挂载**的底层目录
   预建 `state`；`/mnt` 和挂载根应归 `root:root`、模式 0755 或 0711。
2. 在已挂载的盘上准备 `/mnt/happy-data/state`，权限同上。新实例在此完成首次账号登记。
   迁移既有实例时先停止原服务，留完整私有备份，再迁移全部状态、身份标记和策略；
   不要在新目录重新登记。这个适配器不移动或删除旧状态。
3. 先独立记下批准使用的 ext4 **文件系统 UUID**，不是硬盘序列号或分区号。要求目标提供
   OpenWrt 的 `block-mount`（`/sbin/block`）。在目标的 root 终端核对挂载记录和同一
   来源块设备的 UUID；不要把不认识的盘读取到的 UUID 当作预期值：

   ```sh
   awk '$5 == "/mnt/happy-data" { print }' /proc/self/mountinfo
   # 读取上一行显示的实际 /dev 设备节点；DEVICE 必须是刚核对的来源。
   /sbin/block info "$DEVICE"
   ```

   这两个读操作必须一致：只有一条目标挂载记录、ext4、可写且实际 UUID 与预存值一致。
   [OpenWrt 24.10](https://github.com/openwrt/openwrt/blob/openwrt-24.10/package/system/fstools/files/fstab.init)
   和 [25.12](https://github.com/openwrt/openwrt/blob/openwrt-25.12/package/system/fstools/files/fstab.init)
   的 fstab 脚本在开机阶段负责批量挂载；普通 `fstab start/restart` 返回成功本身不证明盘
   已挂上。晚到的 USB 盘应在实际挂载并重新核对后再手动启动 Happy。
4. 设置 `uci set happy.main.storage=mounted` 和
   `uci set happy.main.mount_uuid="$APPROVED_UUID"`。双盘首装另外设置
   `uci set happy.main.user_files_uuid="$APPROVED_FILES_UUID"`，再运行 `uci commit happy`。
   该字段只核对挂载，不代替 Happy 内的文件夹登记。
   已配置文件盘 UUID 时，`start` 和 `health` 都要求它在 `/mnt/happy-user-files` 独立可写，
   且与应用盘的 UUID 和块设备不同。任一核对失败均返回非零。不配置此字段的旧单盘
   或内置存储保持原有行为；旧版本的 `status` 或 `health` 不能替代双盘核对。
   保持 `happy.main.enabled=0` 直到已有数据和挂载均核实；启用并确认旧服务已停止后才
   执行 `/etc/init.d/happy start`。旧 overlay 用户不用填 UUID。已使用实验版 mounted
   模式的用户需补填这个字段，宁可拒绝启动也不打开一块未经核对的盘。
5. 启动时 Happy 交叉核对实际挂载和 UUID；没有确定挂载、只读、叠加、UUID 不符或状态目录下
   存在其他挂载时拒绝。无盘不会退回内置存储，也不会新建设定。挂载模式不使用 procd 自动
   重启。卸盘或改挂载前先停止 Happy；这不是运行中断电恢复或热移除保障。实机验收至少含
   已挂盘冷启动并登录读旧配置、缺盘拒绝、晚挂盘人工启动，以及停机后的冷备份。

[OpenWrt procd 参考](https://openwrt.org/docs/guide-developer/procd-init-scripts)。
现有主机验证只检查脚本参数、失败保护和可重复归档。上述 x86-64 虚拟机已验证真实 procd、开机关停及一次升级；升级回滚、断电保存、长期负载及实体设备仍不能据此确认。
