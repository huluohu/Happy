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

管理接口只返回本机监督程序状态，不宣称流量可用。原生 Linux 主程序同机实测覆盖真实 FRP
子进程、指定目标字节和监听清理。相同监督器另测模拟连接器退出后重新转发相同字节。仅为 TCP 同机验收；
不代表跨机、访客、公网 STUN、路由器或正式安装已经完成。

## 可选：只撤销两项 STCP 服务中的一项

这不是上面的 TCP 配置。请使用同一份源码生成的 Linux 专用主程序和辅助程序。
普通版、外置 FRP 和 Compose 均不会自动开启此功能。以下命令在项目根目录执行；
审核命令输出一个启动参数或一份客户端配置对照表，不启动程序，也不写入配置。

### 1. 准备同版本前端和双程序

需要本地已有 Go 1.27.4、依赖缓存、Node.js、前端锁定依赖和原版 FRP v0.72.0 模块 zip。
先从同一版本构建网页。为 amd64、arm64 分别指定新的输出目录：

```sh
(cd web && npm run build)
python3 scripts/build-managed-stcp.py --frp-zip "$FRP_ZIP" --arch amd64 --output /opt/happy-kit-amd64
python3 scripts/build-managed-stcp.py --frp-zip "$FRP_ZIP" --arch arm64 --output /opt/happy-kit-arm64
```

`--check-inputs` 只解析辅助程序依赖，不证明主程序或前端已构建。输出目录应只包含
`happy`、`happy-frp-managed-helper`、`FRP-LICENSE`、`managed-stcp.json`。
从可信交付记录单独取得已审核的 `managed-stcp.json` 文件 SHA-256，赋给
`BUNDLE_SHA`。不要把收到的目录自带的摘要当作独立批准。下文用 amd64 举例。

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
`retirementTarget` 表示允许撤销的目标，不是当前撤销状态。登录后按 `roles`
在 FRP 的两个连接器和两个访客中分别设置 A、B；带 `-secondary` 的是第二组。
对照表不读取现有客户端设置，也不能证明客户端已安装或可用。
每组两端使用相同的已批准服务名、该组客户端证书及配套私钥、该组独有的访客密钥；
访客密钥使用 64 位小写十六进制随机值，不能与中继令牌相同。两组均使用同一受审 CA、
中继令牌及 `127.0.0.1` 上已批准的监听端口，不填共享入口 TLS 名称。分别指定连接器
目标端口和访客本机端口；两访客端口须互异，且不能指向任一目标端口。逐项审核、保存、
启动。不要另外启动普通中继。重启 Happy 后按原批准参数重新登录，已有撤销记录时
使用「保留撤销记录并恢复监听」，仅恢复未撤销服务所需的客户端。持久记录不是旧连接
已经关闭的回执。

如果已收到撤销成功的回执，随后只有受管助手正常退出，Happy 仍在运行，可在助手退出后
用原所有者的本机密码重新登录。若原账号的凭据或授权版本已变更，不能沿用此次交接。打开「本机受管 STCP」，点「刷新状态」，核对服务、端口
和批准摘要，选择「保留撤销记录并恢复监听」，重新预览并确认。此方式只可恢复一次，
不会恢复已撤销的服务，也不会保留或重建原连接。若没有恢复选项，请勿重新初始化记录。
