# 阿里云盘：原生只读接入的隔离配置

正常启动默认关闭。原生 IPv4 环回 HTTPS 可显式加 `--alipan-read-profile=/absolute/private/alipan-read.json`，用已有管理账户进入 Happy 的网盘页。该启动配置只支持自建的同机测试服务，不能连接阿里云盘正式服务或放行写入。配置及证书须保存在 Happy 数据目录之外，文件权限 0600、目录权限 0700。

```json
{
  "version": 1,
  "mode": "owned-reference",
  "clientId": "owned-application",
  "accountId": "owned-test-account",
  "driveId": "owned-resource-drive",
  "folderId": "owned-selected-directory",
  "apiOrigin": "https://127.0.0.1:18441",
  "qrOrigin": "https://127.0.0.1:18441",
  "mediaOrigin": "https://127.0.0.1:18442",
  "caFile": "/absolute/private/owned-root.pem",
  "caSha256": "<自建根证书 DER 的 64 位小写十六进制 SHA-256>"
}
```

仅承认配置内的独立 HTTPS 地址和自建根证书，不读取系统代理或系统证书。二维码、令牌和授权状态不进入配置或备份。只读授权绑定账号、资源盘和指定目录，拒绝不同账号、超范围目录和多余权限。浏览必须取完分页，文件读取限制为一份 16 MiB 以内，独立文件服务仅收到本次签名地址，不收到令牌或管理 Cookie；跳转、未登记文件地址和签名参数内夹带的令牌均拒绝。不提供网盘上传或同步按钮。断开、重启或移除此配置都不会续用之前的授权。

按[个人版公开 SDK](https://alibaba.github.io/aliyunpan-ios-sdk/) 的授权、目录与下载模型在隔离服务验证；不把隔离地址用作供应商批准信息，不证明正式应用资格、实际二维码站点、CDN 或账号互通。测试命令：

```sh
scripts/interop/alipan/owned-read-profile.sh /absolute/path/to/chromium
go test ./cmd/happy -run TestAlipanNativeProfilesActualProcess -count=1
```

授权到期会取消尚未结束的阿里云盘请求，即使没有页面刷新。已接收但未完整核对的下载不会返回内容；重新扫码获得的是新授权，不会复用旧请求。

## 重启后只读核对一份文件

如果隔离写入失去完成回执，停止写入进程，另存一份只读配置。保留原账号、资源盘、目录和自建 HTTPS 地址，将 `mode` 改为 `owned-recovery-reference`，填入[原写入配置](alipan-native-write.md)中已审核的 `journalDirectory`、`journalIdentity` 和 `journalFingerprint`，不要带入 `uploadOrigin`。用同一个 `--alipan-read-profile` 入口启动，不要改用写入参数。

在 Happy 重新扫码授权原账号，再到原目录输入原文件名并点“核对”。只有原日志已绑定对应文件 ID、且读回字节的 SHA-256 相符时，才显示已核对；找不到原记录、日志换盘或读取失败时保留结果不明。不要用备份副本的指纹替换原值。这个模式不提供上传、补传或定时启动，也不会恢复原任务。
