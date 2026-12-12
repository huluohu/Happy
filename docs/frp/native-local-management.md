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
审核命令只输出一个 JSON 参数，不启动程序，也不写入配置。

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
