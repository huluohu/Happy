<p align="center">
  <img src="web/public/brand/logos/qilin-primary.svg" width="80" alt="大喜的麒麟标识">
</p>

<h1 align="center">Happy · 大喜</h1>

<p align="center"><strong>为家庭实验室和小型自托管环境打造的网络与服务管理台。</strong></p>
<p align="center">转发流量、管理文件和设备，在一个浏览器里完成。</p>
<p align="center"><a href="#快速试用">快速试用</a> · <a href="docs/native-operator-guide.md">原生版手册</a> · <a href="docs/docker.md">Docker 指南</a></p>

![大喜实际界面：左侧按用途组织功能，当前打开文件管理](docs/images/readme/file-manager.png)

<sub>大喜管理台实拍，使用隔离演示环境。</sub>

## 能做什么

| 场景 | 用大喜做什么 |
| --- | --- |
| 网络与站点 | 配置 TCP／UDP 转发、HTTP 反向代理和静态站点，查看运行状态。 |
| 文件与存储 | 在网页管理本地文件，按权限提供 SMB／WebDAV 访问，或连接授权网盘目录。 |
| 设备与日常维护 | 管理网络唤醒分组、证书和任务，查看操作记录。 |
| 瑞兽与 MCP | 在管理台发起受支持的操作；有影响的变更先预览、再确认。 |

![使用示意：通过浏览器进入自托管的大喜，集中管理网络、文件及设备](docs/images/readme/product-map.svg)

## 快速试用

- **Linux 原生**：按[原生版手册](docs/native-operator-guide.md)选择便携版或 systemd 版，不需要 Docker。
- **Docker 分发**：见 [Docker 快速启动](#docker-快速启动)，默认使用 Docker Hub 的单份部署文件。
- **OpenWrt 原生**：查[构建与兼容说明](packaging/native/openwrt-procd/README.md)。25.12 APK 是新部署的主线；24.10 IPK/opkg 仅供旧固件兼容，[上游已停止安全维护](https://lists.openwrt.org/pipermail/openwrt-announce/2026-December/000091.html)，不建议新部署。正式发布后，从对应 Release 选择匹配固件和架构的软件源，先独立核对签名公钥。

### Docker 快速启动

`main` 是开发预览。正式镜像发布后，普通用户使用根目录唯一的 `docker-compose.yml`，按 **[Docker Hub 首装](docs/docker-hub-install.md)** 用对应 [GitHub Release](https://github.com/huluohu/Happy/releases) 的完整镜像摘要安装一次即可。应用数据与用户文件分别持久化；到 Happy 管理台配置和启用功能，不为每个功能加一份 Compose。尚无已发布索引时，不要猜镜像名或使用 `latest`。

已有 Hub 实例按[更新与核对](docs/docker-advanced.md#docker-hub-更新前核对)操作，不重新建户。从源码构建或维护已验证的旧本地镜像，见[兼容维护指南](docs/docker.md)；这些模板不参与标准 Hub 部署。

## 当前支持范围

旧版兼容单卷部署的首装、升级和备份恢复已在隔离的 Linux Docker Engine 28.5.2 环境验证；这一结果不适用于上文的标准双挂载部署。NAS、OpenWrt 和跨设备兼容性仍待实机验收。网盘功能按平台和权限逐项验证，[网盘支持表](docs/cloud-storage/provider-scope.md) 区分自建环境与正式服务；瑞兽和 MCP 仅覆盖部分操作。
