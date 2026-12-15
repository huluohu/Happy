# Linux HTTPS 双包的离线审核记录

这是独立核对工具，不会上传、批准发版、签署安装包或操作 systemd。仅核对未签名的 HTTPS 新装、同版重启候选；不是旧安装迁移入口。须先完成原生构建器的严格重建核验，见[双包核对](linux-https-pair.md)。本工具不重复编译，也不能替代该核验。

在可信、干净、同一完整提交的检出中执行。使用 Python 3.11+；验签还需要可用的 cryptography Ed25519 支持。准备两个独立目录：

- DESKTOP：同一次构建的原始六个默认包、SHA256SUMS、desktop.json。
- PAIR：两个独立 HTTPS 候选包和 restart-https-v2.json，不放审核文件。

从可信的 huluohu/Happy 构建记录另取 RUN_ID、DESKTOP_ID 和 PAIR_ID。后两项是同次运行各自的产物 ID，不是名称、重试序号或当前时间。离线工具无法查询 GitHub 证明 ID 的归属；取件方必须核实仓库、运行和 ID 的对应关系。只重跑核对时沿用原 ID；重新生产须重新审核。

```sh
SELECT="$VERSION@$COMMIT"  # 例如 v1.2.3@完整40位提交
python3 -IB scripts/review-linux-https-pair.py observe \
  "$SELECT" "$RUN_ID" "$DESKTOP_ID" "$PAIR_ID" "$DESKTOP" "$PAIR" > "$NEW_STATEMENT"
```

仅写入两个目录及源码检出之外的全新文件。成功输出仍是**待审记录**。审核人应独立查看版本、原始来源和文件，重算摘要；不能直接把流水线输出当审批。记录格式为 happy-linux-https-review-v1，包含仓库、三个十进制字符串 ID、原始双包清单摘要及其内容（源提交和树、前端、两架构、原始桌面清单摘要、安装限制）。确定性编码为 ASCII JSON，递归按键排序，无多余空白，末尾一个 LF。

接受的审核签名为 Ed25519，消息按顺序拼接 ASCII 字符串 `Happy/Linux/https-restart-pair-review/v1`、一个零字节和上述完整文件的 SHA-256 原始 32 字节。审核用公钥 32 字节、公钥原始字节的独立 SHA-256、签名 64 字节均传小写十六进制。公钥指纹须来自独立受保护配置，不从待核对的包、记录或签名同一来源自取。此工具不接收私钥。

```sh
python3 -IB scripts/review-linux-https-pair.py check \
  "$SELECT" "$RUN_ID" "$DESKTOP_ID" "$PAIR_ID" "$DESKTOP" "$PAIR" \
  "$REVIEWED_STATEMENT" "$REVIEWER_PUBLIC_KEY" "$TRUSTED_KEY_SHA256" "$SIGNATURE"
```

只有退出码 0 且状态为 offline-review-matched 才表示当前文件与指定审核记录一致。该结果不是发布许可，也不是设备验证、签名安装包或跨版本升级许可。
