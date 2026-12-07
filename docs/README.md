# 大喜文档

按你要做的事找入口。标为试用或隔离验收的功能，不代表已支持生产环境或所有设备。

## 安装和维护

| 要做什么 | 看哪份 |
| --- | --- |
| 用 Docker Compose 安装 | [Docker 安装指南](docker.md) |
| 不用 Docker，直接运行大喜 | [原生版手册](native-operator-guide.md) |
| 将备份恢复到新数据卷 | [Docker 冷备份恢复](docker-cold-restore-stage.md) |
| 查设备和系统支持情况 | [平台与安装支持表](platform-installation-matrix.md) |

## 配置功能

- **网络**：[反向代理](proxy-workflow.md) · [IPv6 端口转发](forwarding-ipv6.md) · [FRP 私有访问](frp-peer.md)
- **文件与共享**：[文件夹库](files/owned-folders.md) · [SMB](smb-local-serve.md) · [只读 WebDAV](webdav/read-only-accounts.md)
- **网盘**：[各平台支持范围](cloud-storage/provider-scope.md)
- **证书与账号**：[管理端 HTTPS](native-management-https.md) · [管理员密码策略](password-policy.md)
- **集成**：[外部 MCP 接入](mcp/external-management.md)
