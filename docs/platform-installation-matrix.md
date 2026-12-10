# 平台与安装支持

| 目标 | 已实测范围 | 仍未验收 |
| --- | --- | --- |
| Linux x86-64 原生 / systemd | Ubuntu 24.04 隔离虚拟机：`6233836` 候选包通过首装、管理员登录和重启后配置保留。原生安装器要求运行中的 systemd ≥255、cgroup v2 和独立本地服务账号。 | 正式安装包、托管升级、ARM64 原生 systemd 首装和重启，以及其他发行版。 |
| Linux x86-64 / Docker Compose | 隔离 Linux 上真实 Engine 28.5.2：离线首装、初始管理员登录、保留数据卷升级、独立新卷冷恢复和原账号读回。 | 客户设备与网络、ARM 及 NAS 厂商运行环境。 |
| Linux x86-64 / Docker Compose（独立文件目录） | 隔离 Linux 的真实 Docker 26.1.5 与 Compose 2.26.1，使用两个本地测试镜像：自定义端口跨版本升级，保留原管理员、规则和文件；在独立 Docker 环境从升级前备份恢复旧版，两次均验证登录和文件读写。 | 正式发布镜像、其他架构与客户环境。 |
| Linux ARM64 / Docker Compose（独立文件目录） | 隔离 ARM64 Linux 的真实 Docker 26.1.5：单架构归档离线导入、首次登录、重建；将配置和用户文件冷恢复到两个独立目录，并用原账号读回。 | 正式多架构镜像、客户设备和 NAS 厂商环境。 |
| OpenWrt 25.12.6 x86-64 原生 APK | 官方固件虚拟机：签名包离线首装、升级和重启后读回原账号与规则；较早版本另通过独立外置 ext4 冷恢复，错误盘或缺盘不启动。升级前可[检查系统分区空间](../packaging/native/openwrt-procd/README.md)。 | 当前版本的独立外置盘冷恢复、实体路由器。 |
| OpenWrt 25.12.6 ARM64 原生 APK（armsr/armv8） | 官方固件参考虚拟机：签名首装、升级、自动挂盘和启动、独立外置盘冷恢复，原账号读回规则；缺盘和错误 UUID 均不启动。 | 物理 ARM 板型、其他 OpenWrt 目标及版本。 |
| OpenWrt 24.10.8 x86-64 原生 IPK（旧固件兼容试装） | 官方固件虚拟机：签名离线首装、同固件应用升级保留原账户和配置、实际重启后 procd 自动启动。 | 实际路由器、其他架构和跨固件迁移。 |
| 威联通 QNAP x86-64 / Container Station 3 | 离线试装包已生成；同一归档及 YAML 在隔离 Linux 的真实 Docker 26.1.5 上离线导入、首登、重建保留原卷与账户。 | 实机导入、QTS/QuTS hero、ARM64、实机升级和独立恢复。 |
| 群晖 Synology NAS | 通用 Linux Compose 证据不替代 DSM 实机。 | 厂商环境上的首装、升级、冷恢复。 |

表中虚拟机与隔离环境的验证不代表设备实机或全部功能已验收。独立存储盘的 Compose 使用方式仍须按部署指南确认。

OpenWrt 24.10 已[结束上游安全维护](https://lists.openwrt.org/pipermail/openwrt-announce/2026-December/000091.html)，不建议新部署。新原生部署和验收优先采用上游仍维护的 OpenWrt 25.12 系列。
