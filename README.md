<p align="center">
  <img src="web/public/brand/logos/qilin-primary.svg" width="80" alt="大喜的麒麟标识">
</p>

<h1 align="center">Happy · 大喜</h1>

<p align="center"><strong>为家庭实验室和小型自托管环境打造的网络与服务管理台。</strong></p>
<p align="center">转发流量、管理文件和设备，在一个浏览器里完成。</p>
<p align="center"><a href="#快速试用">快速试用</a> · <a href="#docker-安装">Docker</a> · <a href="#linux-原生快速启动">Linux 原生</a> · <a href="#openwrt-原生安装">OpenWrt</a></p>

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

**v0.1.3 已发布 Docker 和 Linux 原生版。** Docker 镜像在 [Docker Hub](https://hub.docker.com/r/fooololo/happy/tags)，Linux 安装包在 [GitHub Releases](https://github.com/huluohu/Happy/releases/tag/v0.1.3)。

| 你要装在哪 | 选哪种 |
| --- | --- |
| 已有 Docker 的 Linux 主机 | [Docker 安装](#docker-安装)，x86-64 或 ARM64。 |
| 不用容器的 Linux 主机 | [Linux 原生快速启动](#linux-原生快速启动)，便携版或 systemd 版。 |
| 使用 OpenWrt 的路由器 | [OpenWrt 原生安装](#openwrt-原生安装)尚未发布，暂不可下载。 |

### Docker 安装

**镜像已发布：** [Docker Hub](https://hub.docker.com/r/fooololo/happy/tags)，支持 x86-64 和 ARM64。无需自己构建镜像。

**v0.1.4 起，单文件首装：** 只要一个专用的空文件目录。在项目根目录执行：

```bash
HAPPY_STORAGE_DIR=/srv/happy-files docker compose up -d
docker compose logs happy | grep "setup code"
```

第一条会拉取镜像、完成初始化并启动服务；第二条输出一行设置码。打开 <https://localhost:16666>，输入设置码并创建管理员，服务自行重启后即可登录，文件目录同时登记为文件库。详见[单文件首装](docs/docker-hub-install.md#单文件首装)。

**v0.1.3：** 首次安装需要 HTTPS 证书、密码策略和一个单独的用户文件目录。按[按索引摘要首装](docs/docker-hub-install.md#按索引摘要首装高级用法)准备这些文件，再用[同版安装脚本](https://github.com/huluohu/Happy/tree/v0.1.3/docker)和根目录的 `docker-compose.yml` 启动。

应用配置由 Happy 保存，用户文件单独挂载。功能都在管理台配置，不需要为每个功能加一个 Compose。已有实例先看[更新前核对](docs/docker-advanced.md#docker-hub-更新前核对)，不要按首装流程重建账号。

### Linux 原生快速启动

从同一 Release 选择对应 CPU 的便携包，解压前核对通过可信渠道取得的校验值。新装便携版时，把经过核准的 [`password-policy.json`](docs/password-policy.md#format-and-provenance) 放进应用数据目录；没有默认密码。

```sh
DATA="$HOME/.local/share/happy"
mkdir -p -m 700 "$DATA"
# 把 password-policy.json 放入 "$DATA" 后再继续。
chmod 600 "$DATA/password-policy.json"
./happy -data "$DATA" -identity-action initialize-interactive \
  -password-policy "$DATA/password-policy.json"
```

按提示登记管理员；已有账号就跳过登记，继续用原数据目录。在同一终端启动：

```sh
./happy -data "$DATA" -listen 127.0.0.1:16666 \
  -password-policy "$DATA/password-policy.json"
```

用本机浏览器访问 <http://127.0.0.1:16666>，不要把管理端直接暴露到公网。需要系统服务的用户选择 [systemd 版](docs/native-linux-systemd.md)，先独立核对清单及安装工具的摘要；首发包只支持全新安装和同版重启，不用于升级、迁移或回滚。

### OpenWrt 原生安装

**v0.1.3 尚未发布 OpenWrt 软件包或软件源。** 以下是计划支持的固件与目标。

全新安装检查支持原厂 **25.12.6（APK）**；原厂 **24.10.8（IPK/opkg）** 仅供旧固件，[24.10 系列已停止安全维护](https://lists.openwrt.org/pipermail/openwrt-announce/2026-December/000091.html)。这两版只支持以下参考目标：

| 固件目标 | 软件包架构 |
| --- | --- |
| `x86/64` | `x86_64` |
| `armsr/armv8` | `aarch64_generic` |

先核对 `/etc/openwrt_release` 中的版本和目标，再用 `cat /etc/apk/arch`（25.12.6）或 `opkg print-architecture`（24.10.8）核对包架构。其他补丁版或设备目标即使能匹配软件源，也不在全新安装检查的支持范围内。正式发布后，从同一 Release 取对应包、软件源和公钥；先从独立可信渠道核对公钥指纹，再按[软件源配置步骤](packaging/native/openwrt-procd/README.md#为一台设备准备软件源)导入并安装。

## 当前支持范围

旧版兼容单卷部署的首装、升级和备份恢复已在隔离的 Linux Docker Engine 28.5.2 环境验证；这一结果不适用于上文的标准双挂载部署。NAS、OpenWrt 和跨设备兼容性仍待实机验收。网盘功能按平台和权限逐项验证，[网盘支持表](docs/cloud-storage/provider-scope.md) 区分自建环境与正式服务；瑞兽和 MCP 仅覆盖部分操作。
