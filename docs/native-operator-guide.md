# 大喜原生包：离线操作手册

这是原生候选包的操作入口，不是 Docker 镜像，也不代表 27 项功能都已通过验收。先用发包方独立提供的摘要核对下载文件；压缩包内的摘要或清单不能单独证明来源。

## 选择安装方式

- 目录里有 `happy`、没有 `happy-native` 时，这是便携包。解包后，仅从目标系统匹配的版本启动。Linux 与 macOS 的文件不可互换。先运行 `./happy -help` 查看当前二进制的参数。
- 同时有 `happy-native`、`manifest.json` 和 `happy.service.in` 时，这是 Linux systemd 候选包。按包内 `docs/native-linux-systemd.md` 核对体系结构、信任和指令，再决定是否安装。不要在 macOS、NAS 容器或 OpenWrt 运行 systemd 安装器。
- Linux 原生预览、systemd 安装、Docker Compose、NAS 和 OpenWrt 的验收分别记录；一个环境成功不代表其他环境已通过。

## 第一次登录

1. 先读[本机账号登记](local-identity.md)和[密码策略](password-policy.md)。使用本机用户独占的私有数据目录及自己的合法密码拒绝库，不存在预设管理员密码或可共享的演示令牌。
2. 先在宿主机回环访问管理端。在已有可信远程通道中做转发时仍应保留默认回环监听；不要把未验收的管理端直接暴露到公网。
3. 变更版本前先读[回滚与保留数据](rollback.md)。先备份当前版本和数据，保留原数据目录，不能用删除身份文件、清空卷或伪造安装回执绕过失败。

## 可选原生功能

| 功能 | 手册 | 仍需单独验证 |
| --- | --- | --- |
| 只读 WebDAV 来源登记、文件列表和下载 | [WebDAV 来源](webdav/native-files-source.md) | 实际远端与浏览器保存 |
| 同一监听器提供多个签名只读 SMB 共享 | [本机 SMB 共享](smb-local-serve.md) | 局域网、各设备客户端、写入与完整权限管理 |
| OneDrive 个人版指定目录浏览和下载 | [OneDrive 只读接入](onedrive-personal-readonly.md) | Microsoft 真账号、写入与同步 |
| OneDrive 单独授权后仅新建上传 | [OneDrive 新建上传](onedrive-personal-create-only.md) | 微软真账号、覆盖／删除未开放及同步尚未完成 |
| OneDrive 只补缺失文件 | [从已授权的 Happy 文件夹单向补齐](cloud-storage/onedrive-one-way-fill.md) | 微软真账号、后台或双向同步 |
| 百度网盘指定目录：浏览、下载、导入、定时导入与选配的定时上传（仅便携 Linux 的同机浏览器） | [启用与冷恢复](cloud-storage/baidu-native-profile.md) | 真实百度应用与账号、跨设备授权；包内附文档不表示 systemd 安装器支持该选项 |
| 阿里云盘隔离演练：指定目录只读、选配写入与双向补齐（便携 Linux，同机自建服务） | [只读](cloud-storage/alipan-native-read.md) · [写入与冷恢复](cloud-storage/alipan-native-write.md) | 正式阿里云盘、systemd 适配、Docker Compose；包内文档不是这些环境的验收证明 |
| 连接已信任的外部 MCP、列工具和显式断开／撤销 | [外部 MCP](mcp/external-management.md) | 实际提供方的撤销结果、完整 MCP Host |
| 校验证书续期前置条件 | [ACME 离线预检](acme/native-renewal-preflight.md) | 主程序自动向 CA 申请续签，不由预检完成 |

这些可选原生流程按各自手册核对平台和权限。不要把提供方令牌、密码、私钥或备份内容复制到公开日志。

## gRPC 反向代理

[配置、启停与 gzip 客户端兼容性](grpc-operator.md)。这一节只覆盖当前受控本机入口和固定 TLS 上游，不是公网安装指南。
