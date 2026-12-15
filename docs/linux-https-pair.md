# Linux systemd：独立 HTTPS 新装候选

只适用于全新安装和同一发行版、同一配置的重启。不是默认 ABI 1 包、旧安装迁移工具、跨版本升级包或回滚包。两个架构均未签名；核对成功不表示已做实机测试、获准安装或允许发布。

## 核对拿到的两包

在可信、干净、对应完整提交的源码检出中运行（Python 3.11+，无需启动服务）。从独立可信渠道取得版本、Git 提交和 `PAIR_SHA256`，不要用同一次下载里的摘要替代审批值。

```sh
SELECT="$VERSION@$COMMIT"  # 例如 VERSION=v1.2.3，COMMIT 为完整 40 位提交
python3 -IB scripts/linux-https-pair.py check "$SELECT" "$PAIR_SHA256" "$PAIR_DIR"
```

目录仅含 `restart-https-v2.json` 和 `happy-native-restart-https-v2-$VERSION-linux-{amd64,arm64}.tar.gz` 两包。缺少任一包、混版、额外文件或摘要不符均拒绝。此步只核对独立批准的清单与传输字节，不运行或解压下载包。

已登记状态支持 3–12、16–28、31–36（包括 20、22、24、26、36），仍须通过完整状态检查。不得用来接管既有 HTTP 部署。全新主机审核安装后先保持停用，独立完成首个 owner 登记、文件库授权及本地 TLS 配置，运行 `happy-native check-management-tls` 后再明确启动。只通过回环 HTTPS 访问；重启不会另授定时任务权限。[在浏览器登录](native-linux-systemd.md#在浏览器登录-linux-https-候选版)，无桌面主机也用同一地址。详见[主机要求和证书配置](../packaging/native/linux-systemd/README.md#separate-abi-2-loopback-https-candidate)。

## 构建方：显式选择并封存

先完成标准六包构建、`python3 scripts/verify-packages.py "$VERSION"` 和 `python3 -IB scripts/release-downloads.py inventory "$VERSION"`（按原流程设置 GITHUB_SHA 和 RUNNER_TEMP）。保留原目录、固定工具链、前端、双架构产品与 helper 库存。只能在默认包上传完成后或独立的完整构建目录中执行，避免默认上传通配符收进新文件。不要修改默认 SHA256SUMS。

```sh
python3 -IB scripts/linux-https-pair.py build "$SELECT" "$DESKTOP_SHA256"
# 暂停并独立审核两个候选。build 输出仅供比较，不是审批。
python3 -IB scripts/linux-https-pair.py collect "$SELECT" "$DESKTOP_SHA256" \
  "$APPROVED_AMD64_SHA256" "$APPROVED_ARM64_SHA256" "$PAIR_DIR"
```

`DESKTOP_SHA256` 是独立核准的原始 desktop.json 摘要。build 复用原二进制，仅生成两个 HTTPS 新归档；collect 用原校验器分别重建归档作比对，不重新编译产品或 helper 发布文件。两步都需要原构建环境和 Go 打包工具。仅使用受控目录，禁止并发写入。PAIR_DIR 为检出目录外尚不存在的新目录；失败时不使用残留件，不覆盖重试。仅在 collect 成功后通过独立渠道核准和传递其 receiptSHA256 值用于 check。此流程不修改默认包，不上传、不发布。
