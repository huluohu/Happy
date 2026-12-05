# 管理 HTTPS：不重启换证

原生 Happy 管理端默认在启动时读取一次 TLS 文件。启用 `--management-tls-reload` 后，它每 10 秒重新检查同一个 `--management-tls-input`。要求原生 HTTPS、绝对路径、当前进程所有者的 0700 私有目录和 0600 常规文件。保持现有管理地址、监听网卡、SNI 和访问规则不变。

1. 启动文件须包含叶证书、正确配对的私钥，以及从叶证书依次排列到指定 CA（可为中间 CA）的证书链。
2. 先以 0600 在同一私有目录写好完整 JSON，再原子替换原文件。不要在原文件里分步更新证书和私钥。JSON 字段为 `certificatePEM` 和 `privateKeyPEM`，不要把私钥放进命令行、日志或浏览器。
3. Happy 只接受对同一管理主机有效、以启动时最后一张 CA 证书结尾、并且整条链有效期比当前链更长的候选。新连接使用新证书，现有加密连接不需要重建。旧证书仍可继续当前握手一小段时间。坏文件、权限不正确、换签发链或旧证书回退会保留当前证书。

`management_tls_reload_activated` 表示新证书已被选中，请另用客户端核对证书指纹和信任链。`management_tls_reload_rejected` 表示没有采用候选，不意味着原证书尚未到期。更换 CA 需要另行核对客户端信任并重新启动管理端。此功能没有申请证书，不接触外部 CA，也不热更新反代业务证书。Docker Compose、NAS 和软路由换证未验收。

签发链和回退比较是当前进程的保护，不会另存一份磁盘信任配置。重启会以当时输入文件重新建立基线。若日志提示拒绝，先修正文件，再重启或升级，避免误用留在磁盘上的候选。

## Linux：把已签发的证书交给在线热更新

`happy tls-deploy` 是本机管理员或续签程序的部署钩子。它不签发证书、不联系 CA，也不会启用定时任务。先确认本机原生管理 HTTPS 已启用热更新，并通过可信客户端读取当前**在线叶证书** DER 的 SHA-256。准备与现有输入相同格式的候选 JSON，将它放入由当前进程用户拥有的 0700 私有目录并设为 0600。不要把密钥作为命令参数。

```sh
happy tls-deploy --origin=https://localhost:16666 \
  --input=/opt/happy-private/management-tls.json \
  --candidate=/opt/happy-private/renewed.json \
  --expect-leaf-sha256="$CURRENT_ONLINE_LEAF_SHA256"
```

钩子要求磁盘基线与指定叶指纹一致、新证书匹配原主机、最终 CA 字节不变、整条链有效期更长且私钥匹配。更新以同目录原子替换写入，Happy 钩子互斥。启用后请停止其他脚本直接覆盖该配置；目录锁不约束外部脚本。钩子保留候选文件，由调用者管理其保密及后续清理。

收到 `staged-not-confirmed <新叶指纹>` 只表示输入已更新，**仍需用新 TLS 连接核对在线指纹**。当前链已过期、输入不一致或发行链变更时，此钩子不会替换输入。若报 `tls_deploy_durability_unknown`，文件可能已经替换，先核对磁盘与在线指纹，不要盲目重试。当前不提供自动申请、通知、重试或续签排程。

## 核对在线叶证书

`happy tls-confirm` 是只读命令，用 `staged-not-confirmed` 输出的**新叶指纹**核对本机原生监听端口。它只连 IPv4 回环，不解析 DNS；TLS 使用原管理主机名、当前输入中的固定 CA，以及全新握手，不接管现有连接。

```sh
happy tls-confirm --origin=https://localhost:16666 \
  --input=/opt/happy-private/management-tls.json \
  --expect-leaf-sha256="$NEW_LEAF_SHA256"
```

仅当输入文件和实际在线叶证书都匹配时，才返回 `live-leaf-confirmed <指纹>`。短暂出现 `tls_confirm_leaf_mismatch` 表示监听端仍返回旧叶或另一张同一信任链的证书；可等热更新窗口后再执行只读核对，不要重复部署。无有效握手、主机名或信任链不匹配，不会发给应用层请求，也不会输出成功。这个结果不代表已自动签发、已设置续签任务、外部入口已换证或服役环境全量验收。

验收人员无需读取含私钥的部署 JSON。也可用单独保管的可信 CA 证书（单张 PEM，按
本机私有输入规则存放）和已确认的叶指纹进行检查：

```sh
happy tls-confirm --origin=https://localhost:16666 \
  --trust-ca=/private/approved-ca.pem --expect-leaf-sha256="$NEW_LEAF_SHA256"
```

`--trust-ca` 与 `--input` 只能二选一。不要将监听器临时返回的证书当作可信 CA 或预期
指纹。通过只表示该本机端口的全新握手呈现了正确叶证书及受信链，不会签发、安装或更换证书。

## 到达续期窗口时自动切换已批准的证书（Linux 原生）

如果替换证书**已经签发**，可在原有 `--management-tls-reload` 参数上加：

```sh
--management-tls-rotation-candidate=/path/to/approved-tls.json \
--management-tls-rotation-current-sha256=旧叶证书SHA256 \
--management-tls-rotation-next-sha256=新叶证书SHA256
```

指纹以叶证书 DER 的小写 SHA-256 为准。把替换 JSON 保存在本机私有目录，不在参数里传私钥。只有两张指定证书可以分别用于启动和切换；旧证书达到自身有效期的三分之二、仍未过期且新证书链和私钥通过校验时才启用新证书。轮询间隔为 10 秒。换证后重启不需再次读取候选文件，不会退回旧证书。用 `tls-confirm` 从实际 HTTPS 握手核实生效。过期旧证书、CA 变化、错配的私钥或未批准的候选均不会被这套流程自动启用。

这个流程不接触 CA，不下 ACME 订单，也不请求签发或续签。新证书仍须由签发流程准备，不支持 Compose 容器模式。

同一私钥续发时，可以用
`--management-tls-rotation-public-chain=/path/to/approved-chain.pem`
替代 `--management-tls-rotation-candidate`。候选文件仍须放在本机私有目录，
但只包含证书链，不需要复制私钥，也不接受混入的密钥块。新叶证书必须使用
现有私钥对应的公钥，仍须提供批准的旧、新叶指纹，CA、域名和续期窗口检查不变。
