# 原生 ACME 续签前置核验

先验证要续签的证书确实是这套安装已经签发并封存的旧证书，再判断是否到续签窗口。
本指令默认在 Linux 本机离线核对。它不连接 CA 或管理站点、不触发挑战、不签名、
不开续签订单、不部署证书，也不授予后续执行权限。

```sh
happy acme-renewal-preflight --policy /absolute/private/predecessor.json
```

在本机拥有的 0700 目录中准备 0600 策略和 0600 证书文件。证书文件只含一张
当前选定的公开 PEM 叶证书，不包含私钥。策略使用以下字段（占位符必须替换）：

```json
{
  "version": 1,
  "vault": "/absolute/private/existing-vault",
  "master": "/absolute/another-private-dir/master.json",
  "binding": {"owner": "original-local-owner", "epoch": 1},
  "installation": "original-enrolled-installation",
  "issuedOriginSHA256": "原签发账本记录的完整来源摘要",
  "managementOrigin": "https://server.example:19443",
  "certificate": "/absolute/private/old-leaf.pem",
  "expiresAt": "2026-11-28T12:00:00Z"
}
```

`issuedOriginSHA256` 是原签发结果记录中的 64 位小写十六进制来源摘要，
不是证书指纹。策略有效期至多为未来 24 小时，示例日期须换为实际获准的时间。
需要同一安装的完整签发终态、同一 CA 和账户记录、证书链、SAN、SPKI 及字节匹配。
现有保险库必须可以取得排他锁；缺失的锁不会自动创建。审批被撤回、未封存、
签发结果未知、证书过期或核验对不上时不输出状态，不修改原账本。

成功输出 `upcoming` 或 `due`、旧证书指纹、进入最后三分之一有效期的时间和到期时间。
这只确认提供的证书，不证明管理监听器实际上正在提供它。`due` 不代表已签发、已提交续签
或已切换正在服务的证书；自动申请签发仍需要独立的授权、事务记录和真实签发验收。

### 只有已封存旧证书的公开链时（可选）

若手头只有这次已封存签发的**公开** PEM 链，可先离线拆出上面 `certificate` 所需的
一张叶证书。需已有可信的 Python `cryptography`（支持 UTC 有效期及直接签发关系核验）。
仅输入公开证书链，不要传入管理 TLS 配置、私钥或保险库。主机名须与原批准一致，
`$OLD_LEAF_SHA256` 须是独立审核的原叶证书 DER 指纹，不是来源摘要，也不能从待核文件现算。

```sh
(
  set -euC
  umask 077
  mkdir -- "${LEAF_DIR:?}"
  python3 -I -B scripts/acme-public-leaf.py --host server.example \
    --expect-leaf-sha256 "${OLD_LEAF_SHA256:?}" \
    < "${PUBLIC_CHAIN:?}" > "$LEAF_DIR/old-leaf.pem"
)
```

`$LEAF_DIR` 是当前服务用户控制的新私有绝对目录。仅当命令成功后使用输出。
工具要求叶证书当前有效、仅含对应 DNS 名，且指纹匹配；如带上级证书，须从叶到签发者
依次排列。它不证明根可信、已封存、在线部署或已续签。仍须用原批准策略与
`happy acme-renewal-preflight` 核对。未完成订单恢复得到的候选不能代替原签发记录。

### 核对正在服务的旧证书（可选）

```sh
happy acme-renewal-preflight --policy /absolute/private/predecessor.json --check-live
```

完成上述离线核验后，命令在回环地址按策略中的端口建立一次新的 TLS 握手，按原签发
记录固定的发行信任和策略主机名验证服务端，再核对实际返回的叶证书指纹。
不解析 DNS、不访问 CA、不发送 HTTP，不使用管理证书私钥。只有账本认可的同一张证书
正在被这一监听器提供，输出才包含 `liveLeafConfirmed: true`；即使另一张证书也由同一信任链
签出并覆盖相同域名，指纹不同时仍失败，不输出成功状态。握手期间策略、叶证书文件或
保险库发生可见变化，也不确认。此项只确认本次本机握手，不验证外部入口，也不签发或部署。

开发中的重建续签组件及其限制见[跨启动续签控制器](native-resumed-controller.md)；
本命令不会启动续签模块。
