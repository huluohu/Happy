# 随原生大喜启动本机 FRP

`--frp-native-local-profile=/absolute/private/frp.json` 用于已初始化的 Linux 原生管理 HTTPS，
默认关闭。配置文件由本机所有者放在私有目录（0700）的 0600 文件中。示例字段：

```json
{"version":1,"serverBinary":"/opt/owned/frps","serverSHA256":"<64位小写十六进制>","clientBinary":"/opt/owned/frpc","clientSHA256":"<64位小写十六进制>","controlPort":14450,"relayPort":14451,"targetPort":14452,"mode":"tcp","fastLink":true}
```

只能使用三个互不重复的本机高位端口，不得与大喜管理端口或其本机 SMB 端口冲突。
使用新建的临时认证材料、校验后的确切二进制和既有的本机受控运行方式。不读取 PATH
中的替代 FRP，不接受网页命令、任意地址或公网暴露。退出大喜时，受监督的子进程和两端
监听都停止。

管理接口只显示本机进程状态。端口已绑定不表示目标服务可用。

## 普通 Linux 版：准备和核对原版 FRP 组件

仅需在管理页配置访客、连接器和中继时，使用本节。无需上面的自动启动配置，
也不要用下文的专用 STCP 辅助程序代替原版 `frpc` 和 `frps`。

从可信的同版 Happy 源码目录运行。按主机架构选择已有的
[FRP v0.72.0 官方 Linux 发布归档](https://github.com/fatedier/frp/releases/tag/v0.72.0)
`frp_0.72.0_linux_amd64.tar.gz` 或 `frp_0.72.0_linux_arm64.tar.gz`，不要使用源码 ZIP。
`ARCH` 取 `amd64` 或 `arm64`，`ARCHIVE` 指向原归档。
`STAGE` 是可信私有目录下尚不存在的绝对路径，不能是安装位置或数据目录。

```sh
(
  set -euC
  umask 077
  mkdir -- "${STAGE:?}"
  python3 -IBS scripts/frp-native-supplement.py --arch "${ARCH:?}" \
    --archive "${ARCHIVE:?}" > "$STAGE/frp-$ARCH.tar"
)
```

命令成功后，在部署前用原归档进行只读核对。转交后，收件人也应使用可信脚本和
同架构原归档重新检查。暂存目录须为自己的 0700 目录，tar 为自己的 0600 普通文件，
不使用链接。不要把检查输出重定向到待检文件。

```sh
python3 -IBS scripts/frp-native-supplement.py --arch "${ARCH:?}" \
  --archive "${ARCHIVE:?}" --check-payload "${STAGE:?}/frp-$ARCH.tar"
```

脚本核对固定归档、架构、两个程序和许可证，再逐字比对整个补充包。
任一步失败都不要部署。成功时 JSON 列出版本、架构、归档、补充包、两程序及许可证
的 SHA-256；这不是签名或运行许可。`--client-only` 只用于下文的单客户端包，
生成和检查时须一致，此时 `frpsSHA256` 为 null。

由管理员在全新目标上核对后按包内路径部署，不覆盖已有文件。两个程序
`/usr/local/libexec/happy/frpc` 和 `/usr/local/libexec/happy/frps` 为 0755，各自的
`.sha256` 及 `/usr/local/share/licenses/happy-frp/LICENSE` 为 0644。
从 `/usr/local` 开始的目录和文件均须 root 持有、非链接且组及其他用户不可写。
用非特权账号保留原本机 HTTPS、数据目录和本地账号设置启动 Happy，原所有者登录
「FRP」分别审核、保存并手动启动所需角色。脚本不安装、不启动，检查通过不证明
服务可达。停一个客户端不等于单独撤销旧共享中继中的一项。

## 可选：只撤销两项 STCP 服务中的一项

这不是上面的 TCP 配置。Linux 普通版已包含受管 STCP 的所有者控制入口，默认关闭。
仍需独立核准的辅助程序；普通包不内置它，也不会把原来的外置 FRP、两项旧服务或
Compose 部署自动切换到此模式。以下命令在项目根目录执行；审核命令输出一个启动
参数或一份客户端配置对照表，不启动程序，也不写入配置。

**已有 Linux 便携版，保留普通主程序**：先按下文「一次构建普通 Linux 包和独立的
STCP 专用套件」取得同一提交、同一架构的配对产物。核对独立审核的
`pairing.json` 摘要、其中的普通归档与 `products` 程序摘要，以及配对的
`cohort.json` 和对应架构的套件清单。用第 2、3 步的 `review` 核对完整的
专用套件目录，保持原套件不动。使用本机非特权账号，在新的私有目录解压普通包，
只把该套件中的 `happy-frp-managed-helper`（0500）和 `FRP-LICENSE` 另存到普通
`happy` 旁边；不要覆盖已有文件或使用符号链接。复核两份程序的独立摘要：
`happy` 对照配对记录中的普通程序，辅助程序对照套件清单。不要把普通版程序
放回专用目录冒充专用主程序。第 2、3 步的参数可用于此普通版程序，保持原管理
HTTPS、账号及数据目录不变；先停妥原实例，不能让两个实例共用数据运行。
辅助程序缺失或不匹配时不能完成审核或启用。不要用原版 `frps` 替代。
专用 systemd 服务仍使用完整的专用套件，不修改既有服务或发行包。

### 1. 准备同版本前端和双程序

使用与源码根目录 `.go-version` 一致的 Go 1.27.5，准备本地 Go 模块缓存、锁定的 Node.js 和前端依赖，
以及官方 FRP v0.72.0 **Go 模块 ZIP**（不是上文的 Linux 二进制归档）。先在网页构建前检查两种架构
所需的离线输入。此检查不编译、不安装，也不会启动服务：

```sh
(
  set -eu
  for arch in amd64 arm64; do
    python3 scripts/build-managed-stcp.py --frp-zip "${FRP_ZIP:?}" --arch "$arch" --check-inputs
  done
)
```

两项均通过后，从同一版本构建网页。为 amd64、arm64 分别指定新的输出目录：

```sh
(cd web && npm run build)
python3 scripts/build-managed-stcp.py --frp-zip "$FRP_ZIP" --arch amd64 --output /opt/happy-kit-amd64
python3 scripts/build-managed-stcp.py --frp-zip "$FRP_ZIP" --arch arm64 --output /opt/happy-kit-arm64
```

`--check-inputs` 只解析辅助程序依赖，不证明主程序或前端已构建。输出目录应只包含
`happy`、`happy-frp-managed-helper`、`FRP-LICENSE`、`managed-stcp.json`。
从可信交付记录单独取得已审核的 `managed-stcp.json` 文件 SHA-256，赋给
`BUNDLE_SHA`。不要把收到的目录自带的摘要当作独立批准。下文用 amd64 举例。

#### 可选：一次构建普通 Linux 包和独立的 STCP 专用套件

需要两种架构的普通版和专用版时，用下列命令**替代**上面的构建步骤。在 Linux 上使用
新的干净检出，预先备好锁定的前端依赖、Go 依赖和工具链缓存，不提前构建网页。
`web/dist` 必须不存在，`bin/packages` 和 `bin/native-helper` 须不存在或为空。
`COMMIT`、`TREE` 是独立核对的完整提交号及其根树号；`PAIR` 是仓库外、自己独占的
0700 目录下尚不存在的绝对路径。本例另带原版客户端；不需要客户端请删除最后一行
和前一行末尾的反斜线。

```sh
python3 -IBS scripts/build-linux-stcp-pair.py \
  --source-commit "$COMMIT" --source-tree "$TREE" --version "$VERSION" \
  --frp-zip "$FRP_ZIP" --output "$PAIR" \
  --frpc-archives "$FRPC_AMD64_TAR_GZ" "$FRPC_ARM64_TAR_GZ"
```

普通版仍由 `package.sh --linux-only` 输出到 `bin/packages`，不含专用构建标签。
仅当普通版四个归档、两份 V2 产品记录、同一网页输入和双架构专用套件都核对通过后，
才一并生成 `$PAIR/pairing.json` 与 `$PAIR/service/`。前者仅记录构建对应关系，不是
签名或授权。后者可作为下文 `verify-service` 的 `OUT`，仍需独立审核摘要并按原流程
安装和逐项确认。若失败，普通版路径可能已有部分输出，不要当作配对成功，不覆盖或
续拼已有产物，保留原件并改用新的干净检出。

#### 可选：为已完成的桌面发行构建配对，不再编译普通版

此入口只能在原构建机的同一干净源码目录内使用，不接受仅下载的发行包。
不自动触发发布。与上一节从空目录构建的方式二选一：

1. 保留普通发行流程 `sh scripts/package.sh "$VERSION"`、
   `python3 scripts/verify-packages.py "$VERSION"` 和
   `python3 -IB scripts/release-downloads.py inventory "$VERSION"` 的完整输出。
   使用原生产步骤单独保管的 `bin/packages/desktop.json` SHA-256 作为 `DESKTOP_SHA`。
   保留原来的六份归档、`SHA256SUMS`、构建记录、程序及 `web/dist`，不要从其他机器补入。
2. 按上一节准备同一构建的提交、树号、全新私有输出路径、FRP 原始模块及离线依赖，
   使用完整版本标签（如 `v1.2.3`）运行：

   ```sh
   python3 -IBS scripts/build-linux-stcp-pair.py \
     --source-commit "$COMMIT" --source-tree "$TREE" --version "$VERSION" \
     --reuse-desktop-sha256 "$DESKTOP_SHA" --frp-zip "$FRP_ZIP" --output "$PAIR"
   ```

   只另编译两架构的专用主程序和辅助程序，不再生成网页或普通包。
   可用 `python3 scripts/verify-packages.py --native-handoff --desktop "$VERSION"`
   单独复核全部六份归档并输出两个 Linux 原生包的交接摘要。原材料有变时拒绝配对，
   不回退到重新构建。配对结果只记录原来的四份 Linux 归档，不把 macOS 当作 FRP 目标。
3. 单独审核 `$PAIR/pairing.json` 后，按下节分别导出所需架构，并核对选配包。
   这不会修改 `desktop.json` 或正式下载清单。

#### 可选：只领取普通 Linux 便携版需要的辅助程序

GitHub Release 默认不带选配包。发布方可在运行 **Happy release** 前设置仓库变量
`HAPPY_STCP_RELEASE` 为 `v1.2.3@完整的40位小写提交号`（替换为实际版本和提交）。
默认分支手动运行仍仅演练，正式发布仍要求原有受保护标签和发布环境审批。
变量留空或指向其他有效版本时维持原清单；同版本提交不符、格式无效、任一架构失败
都会阻止发布。选配不改普通安装、Compose 或启用状态。

选配时，候选任务从官方 Go 模块代理取得固定的 FRP 模块，核对 ZIP、补丁与依赖清单，
再复用本次普通包配对。两个 `happy-frp-$VERSION-linux-$ARCH.tar` 均为**未签名**附件。
先独立核准发布来源和 `SHA256SUMS.release` 的摘要，再核对清单中的 `release.json`、
普通便携包及选配包。从核对过的 `release.json` 读取 `stcp.pairingSHA256` 作为
`PAIR_SHA`，用清单中对应的普通便携包与选配包 SHA-256 作为 `PORTABLE_SHA` 和
`COMPANION_SHA`，直接按接收方步骤核验。摘要不是签名或运行授权。

也可手动交接。两种方式都需要同一版本的可信源码和 Linux。
下列两条命令中，`VERSION` 使用配对时的完整版本标签（例如 `v1.2.3`），
`COMMIT`、`TREE` 为完整 Git 提交和树号，`ARCH` 选 `amd64` 或 `arm64`。
所有输入和输出都用绝对路径。`DROP`、`RECEIVED` 指向仓库外、当前用户独占的
0700 目录；不要放到程序目录、账号目录、配对目录或运行中的服务目录内。输出不能已存在。

**交付方**：在上一节核对过的双架构配对目录中，使用独立审核得到的
`pairing.json` SHA-256（`PAIR_SHA`）。若原配对包含客户端，请在命令末尾另加
`--frpc-archives "$FRPC_AMD64_TAR_GZ" "$FRPC_ARM64_TAR_GZ"`，以便复核原件。

```sh
python3 -IBS scripts/linux-stcp-companion.py export \
  --source-commit "$COMMIT" --source-tree "$TREE" --version "$VERSION" --arch "$ARCH" \
  --pair "$PAIR" --pair-sha256 "$PAIR_SHA" \
  --output "$DROP/happy-frp-$VERSION-linux-$ARCH.tar"
```

导出前后均复查两架构原套件。仅分发所选架构的辅助程序、FRP 许可证和三份原始记录，
不含另一份主程序、客户端、配置或密钥。独立审核并传递选配包摘要 `COMPANION_SHA`、
配对摘要 `PAIR_SHA` 和所选普通便携包摘要 `PORTABLE_SHA`。不要把同目录的摘要当作批准。

**接收方**：先核对普通便携包 `happy-$VERSION-linux-$ARCH.tar.gz` 的实际 SHA-256
与 `PORTABLE_SHA` 相同，解到新的独立目录 `PORTABLE`，保持其中的 `happy` 为 0755。
接收命令只核对传入的归档摘要与配对记录，并直接读取已解压的普通主程序核对架构和字节；
它不读取原来的便携压缩包。无需领取专用主程序。不要自行解包选配 tar。

```sh
python3 -IBS scripts/linux-stcp-companion.py receive \
  --source-commit "$COMMIT" --source-tree "$TREE" --version "$VERSION" --arch "$ARCH" \
  --pair-sha256 "$PAIR_SHA" --portable-sha256 "$PORTABLE_SHA" --program "$PORTABLE/happy" \
  --archive "$DROP/happy-frp-$VERSION-linux-$ARCH.tar" --archive-sha256 "$COMPANION_SHA" \
  --output "$RECEIVED/companion"
```

成功后只生成私有的 `companion/` 目录，包含 `happy-frp-managed-helper`（0500）、
`FRP-LICENSE`、`companion.json`。核对结果后，保持原件不动，将前两项另存到
`$PORTABLE/happy` 旁边，不覆盖旧文件。对照独立审核的 `programSHA256`、
`helperSHA256` 和 `licenseSHA256` 重验三份文件。失败时检查现有目录，不覆盖重试。

此单独领取方式不使用专用套件的 `review --bundle`。按第 2 步准备六份私有材料，
用核准的辅助程序摘要 `HELPER_SHA`，把
`--frp-managed-stcp-prepare-pins="$HELPER_SHA,$CA_SHA,$SERVER_SHA,$A_SHA,$B_SHA"`
和 `--frp-managed-stcp-dir="$PROFILE"` 加到普通主程序的原生本机 HTTPS 启动参数。
第 2 步登录确认后停服，核对 `approved.json` 的实际摘要与原页面保存的
`APPROVED_SHA` 一致；保留目录参数，把准备参数替换为
`--frp-managed-stcp-sha256="$APPROVED_SHA"`。按第 3 步重新登录并逐项预览、确认。
程序仍会检查所有者、凭据、辅助程序和撤销记录。该交接不处理恢复或专用 systemd 服务，
不启动监听，也不会自动导入原外置 FRP 配置。

#### 可选：只为一台 Linux 主机构建和核对

只需要一个架构时，可用以下步骤**替代**上面的前端及双程序构建。使用装好锁定依赖且尚无
`web/dist` 的干净检出、独立审核的完整提交号及仓库外尚不存在的绝对输出路径。
这里选择 amd64，并另带原版 FRP v0.72.0 的本机客户端。arm64 请同时替换架构和归档。

```sh
python3 scripts/build-managed-stcp-cohort.py build-single --arch amd64 \
  --source-commit "$COMMIT" --frp-zip "$FRP_ZIP" --output "$OUT" \
  --frpc-archive "$FRPC_AMD64_TAR_GZ"
```

收件人在同版本可信源码目录中复核。要求单独取得已审核的 `cohort.json` 及原版归档的
SHA-256，不要用收到的文件自行生成批准值：

```sh
python3 scripts/build-managed-stcp-cohort.py verify-single --arch amd64 \
  --source-commit "$COMMIT" --directory "$OUT" --cohort-sha256 "$COHORT_SHA" \
  --frpc-archive "$FRPC_AMD64_TAR_GZ" --frpc-archive-sha256 "$FRPC_AMD64_SHA"
```

不打包客户端时，两条命令均省略最后一行和前一行末尾的反斜线。核对通过后，用
`$OUT/amd64` 作为下文程序目录，按已审核清单的 `bundles.amd64` 核对 `BUNDLE_SHA`。
同版检查脚本和可选的 `frpc-amd64.tar` 在程序目录之外，客户端部署要求与下文相同。
单架构清单格式为 `happy-managed-stcp-single-v1`，不能用于双架构服务交接或 Docker
配对。构建和核对不会安装、签名或启动服务。

#### 单架构套件：生成待核对的本机参数

仅限已初始化的 Linux 手动实例。本机使用无特权账号，在**受信任的源码目录**运行
`plan-single`，不要运行收到的检查脚本。`OUT`、`DATA`、`PROFILE` 均为独立的绝对路径。
`DATA` 与 `PROFILE` 必须由当前账号独占（0700）。沿用已有账号、密码策略和管理
HTTPS 文件，`DATA` 中的 `state.json`、身份标记、`password-policy.json`、
`management-tls.json`、`management-ca.pem` 均为 0600。不要自行创建身份标记。

以下示例使用不含客户端的 amd64 套件。若包含客户端，两条命令都应补齐上文
`verify-single` 所用的 `--frpc-archive`、`--frpc-archive-sha256`。这是同一套件的两个
阶段，**不要连续执行**。先按第 2 步在新 `PROFILE` 内只放六份材料，再核对准备参数：

```sh
python3 -IBS scripts/build-managed-stcp-cohort.py plan-single --arch amd64 \
  --directory "$OUT" --source-commit "$COMMIT" --cohort-sha256 "$COHORT_SHA" \
  --data "$DATA" --profile "$PROFILE" --certificate-pins "$CA_SHA,$SERVER_SHA,$A_SHA,$B_SHA"
```

每次输出都只是本机待审参数（`review-only`），不是脚本、签名或授权。核对路径和摘要，
确认原实例已停止且管理端口 16666 可用。逐项使用 `tlsCheck` 参数检查管理 TLS，
通过后才可手动使用 `owner` 参数，保留数组中每个参数的边界，不用 `eval`。
本机管理固定为 `https://127.0.0.1:16666`，中继需另选端口。工具不启动程序，不探测
已有进程或端口，不验证登录、证书有效期或在线预览。准备阶段的证书匹配由 Happy 核验。

按第 2 步登录确认，由 Happy 生成 `approved.json`；保存页面给出的原始摘要后停止该实例。
首次登记中继前，使用原始 A、B 证书顺序核对第二阶段参数：

```sh
python3 -IBS scripts/build-managed-stcp-cohort.py plan-single --arch amd64 \
  --directory "$OUT" --source-commit "$COMMIT" --cohort-sha256 "$COHORT_SHA" \
  --data "$DATA" --profile "$PROFILE" --approved-sha256 "$APPROVED_SHA" --client-plan "$A_SHA,$B_SHA"
```

重新核对并手动启动，仍需原所有者登录、预览和确认登记及启动。已有登记、撤销记录
或待恢复状态时不使用此入口，保留原目录，按第 6 步处理。计划含本机绝对路径，不能搬到
其他机器复用；程序包本身不变。已安装专用服务的主机请继续使用下文的专用检查流程。

#### 可选：同时准备本机访客和连接器

如果还需要在 Happy 中设置 A、B 各自的访客和连接器，可用以下命令**替代**上面的
构建步骤。在锁定依赖已就绪、尚无 `web/dist` 的干净检出中，使用已审核的完整提交号、
仓库外新目录及原版 FRP v0.72.0 Linux 发布归档（先 amd64，后 arm64）：

```sh
python3 scripts/build-managed-stcp-cohort.py --source-commit "$COMMIT" \
  --frp-zip "$FRP_ZIP" --output "$OUT" \
  --frpc-archives "$FRPC_AMD64_TAR_GZ" "$FRPC_ARM64_TAR_GZ"
```

此时用 `$OUT/amd64` 或 `$OUT/arm64` 替代下文的程序目录。独立的
`frpc-amd64.tar`、`frpc-arm64.tar` 不放入程序目录。按架构核对经独立审核的
`cohort.json` 中 `clientSupplements` 的包摘要和客户端摘要；它不是签名。
交由管理员按原路径部署同架构客户端、摘要及许可证，不覆盖既有实例。
`/usr/local/libexec/happy/frpc` 和相邻的 `frpc.sha256` 以及从 `/usr/local`
开始的父目录须由 root 持有、非链接且组和其他用户不可写。补充包不含 `frps`，
构建不会安装或启动任何服务。只用专用主程序和辅助程序并不会自动提供客户端。

若已有同版主程序及辅助程序，只缺本机客户端，无须重新构建。仍用同一版本脚本和
官方 FRP v0.72.0 Linux 完整归档，按主机架构单独输出客户端包。下例为 amd64；
arm64 须同时更换 `--arch`、归档及输出文件名。`$CLIENT_STAGE` 应是受信私有目录
下尚不存在的新目录，不能是安装目录或程序包目录。

```sh
(
  set -euC
  umask 077
  mkdir -- "${CLIENT_STAGE:?}"
  python3 scripts/frp-native-supplement.py --client-only --arch amd64 \
    --archive "${FRPC_AMD64_TAR_GZ:?}" > "$CLIENT_STAGE/frpc-amd64.tar"
  sha256sum "$CLIENT_STAGE/frpc-amd64.tar"
)
```

只使用命令成功且与独立审核记录中同架构客户端包摘要一致的文件。任何一步失败都
不要部署输出文件。脚本仍核对完整归档中的客户端、服务端和许可证，`--client-only`
仅省去输出中的服务端及其摘要。省略此选项会同时打包 `frps`，不适用于此步骤。
本操作不改动已有配置、授权或服务。

### 2. 先审核，不启用

在应用数据目录之外，另建当前运行用户独占的绝对路径目录 `$PROFILE`（0700）。
将已批准的 `ca.crt`、`server.crt`、`a.crt`、`b.crt`、`server.key` 和 `token`
作为独立普通文件放入，权限均为 0600。每个证书文件仅放一个 PEM 证书。服务器证书
须匹配 127.0.0.1 且只用于服务器认证；A、B 必须是不同的客户端认证证书，
三者均由该 CA 直接签发且密钥互异。令牌为随机的 64 位小写十六进制文本。
不要将私钥或令牌写入命令行。四个证书的 SHA-256 必须来自独立审核，按 DER 字节计算，
顺序为 CA、服务器、A、B，均用小写十六进制。

```sh
python3 scripts/build-managed-stcp.py review --bundle /opt/happy-kit-amd64 \
  --arch amd64 --bundle-sha256 "$BUNDLE_SHA" \
  --certificate-pins "$CA_SHA,$SERVER_SHA,$A_SHA,$B_SHA"
```

核对返回的 `argument`，将其作为一个独立参数与 `--frp-managed-stcp-dir="$PROFILE"`
加入该目录的 `happy` 原有启动参数。保留已初始化的本地账号和原生管理 HTTPS，仅监听
127.0.0.1。审核工具不读取证书文件，实际证书、私钥和令牌由 Happy 在准备时校验。
用本机所有者登录 `https://127.0.0.1:管理端口`，打开「FRP → 准备受管 STCP」，
按 A、B 证书填写两个代理名，选择允许单独撤销的服务。核对端口、服务映射及各摘要，
确认后保存页面给出的 `approved.json` 文件 SHA-256 为 `APPROVED_SHA`，不要混用
页面的路由 Manifest 摘要。配置包含私密材料，无需复制或展示文件内容。

### 3. 核对已保存的配置

```sh
python3 scripts/build-managed-stcp.py review --bundle /opt/happy-kit-amd64 \
  --arch amd64 --bundle-sha256 "$BUNDLE_SHA" \
  --profile "$PROFILE" --approved-sha256 "$APPROVED_SHA"
```

此步骤核对文件摘要与同包辅助程序绑定，不代替运行时的所有者、路由及撤销记录校验。
失败时不要替换摘要来强行通过。通过后仍未启用：需要所有者手动移除准备参数，保留
私有目录参数，改用本次返回的 `--frp-managed-stcp-sha256=…` 参数重启同包主程序。
两个模式不能同时使用。登录后还须分别预览并确认初始化和启动；端口已绑定不等于
服务已可达。撤销操作另需确认，只针对审核时选定的服务。

### 4. 对应两组本机客户端

使用上面的可选客户端时，先按准备时独立审核过的 A、B 客户端证书指纹核对服务顺序。
即使选择撤销 B，也不要交换两组证书：

```sh
python3 scripts/build-managed-stcp.py review --bundle /opt/happy-kit-amd64 \
  --arch amd64 --bundle-sha256 "$BUNDLE_SHA" \
  --profile "$PROFILE" --approved-sha256 "$APPROVED_SHA" \
  --client-plan "$A_SHA,$B_SHA"
```

此模式只输出本机端口与两组建议配置，不输出启动参数、令牌或私钥。
请使用原私有目录：仅适用于尚未初始化或撤销记录仍为原始空白的两组配置。
若已撤销一项，不要删除撤销记录或改用旧副本；已固定本机客户端和恢复摘要的专用
服务请用下文的 `service-client-plan`，只导出保留项。
`retirementTarget` 表示允许撤销的目标，不是当前撤销状态。登录后按 `roles`
在 FRP 的两个连接器和两个访客中分别设置 A、B；带 `-secondary` 的是第二组。
对照表不读取现有客户端设置，也不能证明客户端已安装或可用。
每组两端使用相同的已批准服务名、该组客户端证书及配套私钥、该组独有的访客密钥；
访客密钥使用 64 位小写十六进制随机值，不能与中继令牌相同。两组均使用同一受审 CA、
中继令牌及 `127.0.0.1` 上已批准的监听端口，不填共享入口 TLS 名称。分别指定连接器
目标端口和访客本机端口；两访客端口须互异，且不能指向任一目标端口。逐项审核、保存、
启动。不要另外启动普通中继。

### 5. 撤销 A，保留 B

以下假设已批准的撤销目标是 A。若目标是 B，互换下文中的 A、B。

1. 保持原所有者登录，确认两组连接器均已连上。先通过 B 的访客端口正常使用 B，
   让这条连接在预览和确认期间保持打开。只有进程已启动、没有 B 的实际连接时，不能完成预览。
2. 在「本机受管 STCP」点「刷新状态」，核对端口、批准摘要、「批准的撤销目标」A
   和「不在撤销范围内」B。点「预览 · 只撤销这项服务」，核对无误再点「确认」。
   若连接已更换，不要沿用旧预览。
3. 显示「已撤销该服务并关闭旧连接」后，继续在 B 的原连接上使用服务。
   撤销针对中继中的 A，不会自动关闭 A 的本机访客端口。若要停掉本机客户端，
   只停止 A 对应的访客和连接器。不要停止共用中继或退出启动监听的所有者会话，
   否则 B 也会中断。
4. 若结果未确认，在原会话点「刷新状态」。只有「已保存撤销记录」时，不能据此判断
   旧连接已经关闭。不要重复提交，也不要删除撤销记录或重新初始化。

### 6. 监听结束后恢复 B

恢复监听不会保留原连接，也不会恢复 A。保留原批准目录、配置摘要及同一套主程序和
辅助程序，不要用新生成的配置覆盖原目录。

- **只有辅助程序退出，Happy 仍在运行**：须有本次撤销成功的回执，且辅助程序已正常退出。
  退出后再用原所有者的本机密码重新登录。账号凭据或授权版本已变更时，不能沿用此次交接。
  同一次 Happy 运行期间只能这样恢复一次。
- **整个 Happy 已重启**：沿用第 3 步的启动参数，登录原所有者账号。已有撤销记录时，
  不要再次初始化。

打开「本机受管 STCP」，点「刷新状态」，核对 A、B、端口和批准摘要。选择
「保留撤销记录并恢复监听」，重新预览并确认。只恢复 B 需要的连接器和访客，
再通过访客端口重新连接 B。若没有恢复选项，先核对批准配置与当前登录，不要改写记录。

## 可选：用独立的 systemd 服务托管已批准的本机 STCP

仅适用于专用 Linux 主程序和辅助程序。它与普通 `happy.service`、Docker 分开，
不接管已有安装，也不自动启动中继。管理端固定使用 `https://127.0.0.1:16666`，
请勿与其他服务共用该端口或数据目录。先关停用来准备配置的实例，保留原配置和撤销记录。

构建双架构套件时，可为 `build-managed-stcp-cohort.py` 加上 `--systemd-checker`，
与 `--frpc-archives` 分开或同时使用。此时 `$OUT/build-managed-stcp.py` 与两个架构
目录平级，不要放进任一程序目录。用已独立审核的同版脚本和第三版 `cohort.json`
中的 `systemdChecker` 核对文件名和 SHA-256，不要直接运行收到的脚本。安装时仍需
独立取得脚本、包清单和配置三项批准摘要。

在**受信任的同版源码**中可独立核对这套交付，不需要 Docker。请把独立取得的
`cohort.json` SHA-256 和完整提交号分别赋给 `COHORT_SHA`、`COMMIT`；
`OUT` 为收到的完整套件绝对路径。若包含客户端，使用两份原版发布归档和
各自独立核准的归档 SHA-256，顺序均为 amd64、arm64：

```sh
python3 scripts/build-managed-stcp-cohort.py verify-service \
  --directory "$OUT" --source-commit "$COMMIT" --cohort-sha256 "$COHORT_SHA" \
  --frpc-archives "$FRPC_AMD64_TAR_GZ" "$FRPC_ARM64_TAR_GZ" \
  --frpc-archive-sha256 "$AMD64_ARCHIVE_SHA" "$ARM64_ARCHIVE_SHA"
```

若未打包客户端，去掉最后两个选项及其值。命令只核对收据声明的提交、双架构
程序包、服务脚本和已选客户端；不证明编译来源，不安装或启动程序。

在 Linux 上，可将同一套件中选定的架构整理到一个新的交接目录。输出路径必须为
绝对路径，父目录须为自己独占的 0700 目录，且位于仓库及套件外。下例包含客户端：

```sh
python3 scripts/build-managed-stcp-cohort.py stage-service \
  --directory "$OUT" --source-commit "$COMMIT" --cohort-sha256 "$COHORT_SHA" \
  --arch amd64 --output "$HANDOFF" \
  --frpc-archives "$FRPC_AMD64_TAR_GZ" "$FRPC_ARM64_TAR_GZ" \
  --frpc-archive-sha256 "$AMD64_ARCHIVE_SHA" "$ARM64_ARCHIVE_SHA" \
  --frpc-sha256 "$FRPC_SHA"
```

`FRPC_SHA` 为独立核对的所选架构客户端程序摘要。省略最后一项就不交付客户端；
若原套件有客户端，即使本次不交付仍需核对两份原版归档。原套件没有客户端时省略
以上所有 `--frpc-*` 选项。arm64 改用 `--arch arm64` 及其客户端摘要。
交接目录内的 `happy-managed-stcp/` 包含对应主程序、辅助程序及同版检查脚本。
可选客户端仍为单独的 tar。管理员应对照独立审核过的 `cohort.json` 核对
`handoff.json` 的提交、架构和摘要，不能用交接清单本身替代审核。
此命令不安装、不解包客户端、不写配置，也不启动程序。

**在接收端只核对收到的架构**：发送端仍须完成上面的双架构核验和交接。接收端使用
同一版本的可信源码，不执行交接件中的脚本。保留交接目录的 0700 权限和内部文件模式；
将独立审核的原版双架构 V3 清单放在交接目录之外，`COHORT_FILE` 为这份 `cohort.json`
的绝对路径。提交号和清单摘要必须来自独立审核记录，不从交接件反推。收到客户端时，
还要提供所选架构的原版发布归档、归档摘要和客户端程序摘要：

```sh
python3 -IBS scripts/build-managed-stcp-cohort.py verify-handoff \
  --directory "$HANDOFF" --arch amd64 --source-commit "$COMMIT" \
  --cohort "$COHORT_FILE" --cohort-sha256 "$COHORT_SHA" \
  --frpc-archive "$FRPC_AMD64_TAR_GZ" --frpc-archive-sha256 "$AMD64_ARCHIVE_SHA" \
  --frpc-sha256 "$FRPC_SHA"
```

不接收客户端时同时省略三个 `--frpc-*` 选项。arm64 请替换架构、对应的归档及摘要。
此命令只比较收到的单架构文件，不验证另一架构的实物，也不代替安装后的检查或所有者授权。

请管理员预置以下路径。程序、脚本、unit 及它们的父目录由 root 持有，组和其他用户
均不可写，不使用符号链接或硬链接。用专门的无特权本机账号运行，UID、主 GID
固定在 1 至 65533，不与其他服务共用。

- `/opt/happy-managed-stcp/build-managed-stcp.py`：独立审核的本版脚本，使用
  `/usr/bin/python3`。在运行前独立核对脚本摘要，不以脚本自己的输出建立信任。
- `/opt/happy-managed-stcp/amd64/` 或 `/opt/happy-managed-stcp/arm64/`：
  保留同一架构包内原有四个文件，脚本按本机架构选择。
- `/var/lib/happy-managed-stcp/` 由 root 持有。其下 `data/` 和 `profile/`
  是专用账号各自持有的两个独立 0700 目录，不互相嵌套。将审核过的密码策略
  `password-policy.json` 和管理 HTTPS 的 `management-tls.json`、`management-ca.pem`
  放在 `data/`，均由专用账号持有，权限 0600。

**仅全新安装，尚无本机账号**：管理员将已核对的交接目录中的
`happy-managed-stcp/` 按上述路径安装到 `/opt/happy-managed-stcp/`。先不要安装
unit 或放入任何中继资料。`profile/` 必须为空，`data/` 只能有以上三个文件。
以专用账号核对脚本和本架构清单的独立摘要，取得本机初始化命令：

```sh
/usr/bin/python3 -I -B -S /opt/happy-managed-stcp/build-managed-stcp.py owner-init-command \
  --script-sha256 "$SCRIPT_SHA" --bundle-sha256 "$BUNDLE_SHA"
```

此命令只输出 JSON 参数列表，不创建账号、不启动服务。逐项核对，在本机交互终端
仍以专用账号手动执行。例如 amd64 如下，arm64 使用对应架构目录；不要用
`eval`，密码只在交互提示中输入，检查预览后确认。

```sh
/opt/happy-managed-stcp/amd64/happy --identity-action=initialize-interactive \
  --data=/var/lib/happy-managed-stcp/data \
  --password-policy=/var/lib/happy-managed-stcp/data/password-policy.json
```

**已有账号**：跳过初始化，保留原来的完整私有目录，包括 0600 的
`state.json`、`state.json.identity-required` 和已有的 `profile/approved.json`。
发现标记缺失、错误或有 `state.json.identity-pending` 时，先停止并按原身份恢复流程
处理。不要删除原状态、补造标记或重新初始化。生成服务和启动前均检查标记，
身份内容仍由 Happy 验证。

**首次准备，未生成批准配置时**：如需直接在这个专用服务里完成第 2 步，在
`profile/` 放好第 2 步的六份文件。不能有原批准配置、撤销记录或锁文件。以专用账号
生成准备模式的 unit，不能同时指定已批准的配置、恢复记录或客户端选项：

```sh
/usr/bin/python3 -I -B -S /opt/happy-managed-stcp/build-managed-stcp.py service \
  --script-sha256 "$SCRIPT_SHA" --bundle-sha256 "$BUNDLE_SHA" \
  --certificate-pins "$CA_SHA,$SERVER_SHA,$A_SHA,$B_SHA"
```

按下文由管理员核对、安装并手动启动。脚本只核对资料文件的元数据；登录本机
管理页后，Happy 在预览和确认时核验证书与密钥。为 STCP 选用不同于管理端口
16666 的高位端口。记下生成的 `APPROVED_SHA`，停止准备实例，按第 3 步核对。
保存后准备模式不能再启动，不要删除原配置。使用下方命令重新生成已批准配置的
unit，经管理员重新核对和替换、重载 systemd 配置后再手动启动；不会自动切换模式。

由专用账号使用独立审核的脚本、包清单和配置三项 SHA-256 生成 unit 文本：

```sh
/usr/bin/python3 -I -B -S /opt/happy-managed-stcp/build-managed-stcp.py service \
  --script-sha256 "$SCRIPT_SHA" --bundle-sha256 "$BUNDLE_SHA" --approved-sha256 "$APPROVED_SHA"
```

若要求本机同时提供两组连接器和访客，在 `service` 和 `service-check` 命令末尾
都加上 `--frpc-sha256 "$FRPC_SHA"`。使用同一架构经独立核对的
`clientSupplements` 中的 `frpcSHA256`（不是归档摘要）。生成服务文件和每次启动前
均检查 `/usr/local/libexec/happy/frpc`、相邻的 `frpc.sha256` 及安装路径。
这不会安装或启动客户端，也不证明已建立连接。省略此选项时，不要求安装客户端。

**专用服务首次配置两组客户端**：先安装并手动启动已固定 `FRPC_SHA` 和
`APPROVED_SHA` 的 unit。原所有者登录 Happy，预览并确认初始化中继记录，
暂不启动监听。以专用账号按原 A、B 顺序核对客户端证书指纹：

```sh
/usr/bin/python3 -I -B -S /opt/happy-managed-stcp/build-managed-stcp.py service-initial-client-plan \
  --script-sha256 "$SCRIPT_SHA" --bundle-sha256 "$BUNDLE_SHA" --approved-sha256 "$APPROVED_SHA" \
  --frpc-sha256 "$FRPC_SHA" --client-plan "$A_SHA,$B_SHA"
```

只在原撤销记录为未撤销的第 1 版、原锁空闲且磁盘上的 unit 和程序均匹配时输出
两组配置建议。核对后按第 4 步在未配置的槽位导入、分别审核；命令不读取现有
客户端配置，不写配置、不启动客户端，也不证明服务在线。缺记录或锁被占用时
先核对原安装，不要删锁或重建记录。已撤销一项请用下文的 `service-client-plan`。

若本次**只能恢复仍获准的服务**，在原机由原所有者确认指定服务已撤销、核对原回执、
停妥原实例后，将原私有目录内 `frp-ordinary-stcp-retirement-v1.json` 的 SHA-256
与原批准摘要分开保管。不要用待恢复副本生成可信摘要，也不要公开文件内容。
在 `service` 和 `service-check` 都加上 `--resume-ledger-sha256 "$LEDGER_SHA"`，
手动运行则在第 3 步的 `review` 命令末尾加同一选项。核对返回的
`arguments` 数组，保留原私有目录设置，按顺序将两个元素分别作为启动参数：
`--frp-managed-stcp-sha256="$APPROVED_SHA"` 和 `--frp-managed-stcp-resume-sha256="$LEDGER_SHA"`。
这只适用于原两项服务从第 1 版到第 2 版的一次撤销。脚本将摘要固定到服务文件；
Happy 打开时核对原记录，禁止改为重新初始化或全新启动。仍须原所有者登录后重新预览、
确认恢复；不自动启动，不补发旧回执。若没有独立可信的原摘要，不要用旧备份代替。

**手动启动后核对保留项**：只有未安装专用 systemd 方案的本机，才可由原非特权运行账号
在第 3 步手动核准同一原配置和撤销记录后，另外生成仅保留项的客户端方案。须已按
第 1 步部署本架构客户端，`FRPC_SHA` 是单独核准的客户端程序摘要，不是归档摘要。

```sh
python3 scripts/build-managed-stcp.py manual-client-plan --bundle /opt/happy-kit-amd64 \
  --arch amd64 --bundle-sha256 "$BUNDLE_SHA" --profile "$PROFILE" \
  --approved-sha256 "$APPROVED_SHA" --resume-ledger-sha256 "$LEDGER_SHA" \
  --frpc-sha256 "$FRPC_SHA" --client-plan "$A_SHA,$B_SHA"
```

命令不检查在线进程、不启动或改写配置。按下面的原槽位导入规则操作。
专用 unit、数据根或程序根任一已存在时，不可使用此命令，不要删除它们。

**专用服务恢复后只配置保留项**：若已安装的专用 unit 同时固定本机客户端和原撤销记录，
可由专用账号按原 A、B 顺序提供独立核过的证书摘要，生成仅剩余一组的导入方案：

```sh
/usr/bin/python3 -I -B -S /opt/happy-managed-stcp/build-managed-stcp.py service-client-plan \
  --script-sha256 "$SCRIPT_SHA" --bundle-sha256 "$BUNDLE_SHA" --approved-sha256 "$APPROVED_SHA" \
  --frpc-sha256 "$FRPC_SHA" --resume-ledger-sha256 "$LEDGER_SHA" --client-plan "$A_SHA,$B_SHA"
```

此命令只核对磁盘上的原 unit 和资料，不启动、不恢复、不校验运行状态。
核对输出的服务名、端口和客户端证书摘要。若撤销 A，保留 B 的第二组位置，不挪到
第一组；若撤销 B，则保留 A 的第一组。在 Happy 对应的两个未配置槽内分别粘贴
完整 JSON，按第 4 步另行填写凭据并人工审核。已有配置不覆盖，仍须原所有者
明确批准恢复。不要用首次双组方案代替本次核对。

请管理员独立核对全部输出、服务账号、路径和摘要，不要直接将账号可写的文件作为
系统服务。核对无误后原样安装到 `/etc/systemd/system/happy-managed-stcp.service`。
将命令中的 `service` 改为 `service-check` 可只读复查已安装文件。这个检查不代替
管理员核对 systemd 实际加载的服务和覆盖项。没有自动重启或开机启用。

每次手动启动前，unit 都会重查配置、两份程序、安装路径和 unit 文件，并调用
`management-tls-check`。检查不通过时不要改写摘要来强行启动。服务启动后仍须
在 Happy 用原所有者登录，按当前状态预览并确认启动或恢复监听。
