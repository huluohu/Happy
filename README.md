<p align="center">
  <img src="web/public/brand/logos/qilin-primary.svg" width="80" alt="大喜的麒麟标识">
</p>

<h1 align="center">Happy · 大喜</h1>

<p align="center"><strong>为家庭实验室和小型自托管环境打造的网络与服务管理台。</strong></p>
<p align="center">转发流量、管理文件和设备，在一个浏览器里完成。</p>
<p align="center"><a href="#快速试用">快速试用</a> · <a href="#docker-快速启动">Docker</a> · <a href="#linux-原生快速启动">Linux 原生</a> · <a href="#openwrt-原生安装">OpenWrt</a></p>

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

从 [GitHub Releases](https://github.com/huluohu/Happy/releases) 选择一个正式版本。镜像引用、安装包和软件源以同一版本的发布说明为准；`main` 和 Actions 里的预览工件不是正式发布。

| 你要装在哪 | 选哪种 |
| --- | --- |
| 已有 Docker 的 Linux 主机 | [Docker 快速启动](#docker-快速启动)，x86-64 或 ARM64。 |
| 不用容器的 Linux 主机 | [Linux 原生快速启动](#linux-原生快速启动)，便携版或 systemd 版。 |
| 使用 OpenWrt 的路由器 | [OpenWrt 原生安装](#openwrt-原生安装)，新装用原厂 25.12.6 APK（见下方适用目标）。 |

### Docker 快速启动

以下用于 **Linux 全新安装**。需要 Docker Engine 28+、Buildx、Compose 2.24.4+、Python 3.11+ 和本地默认 Docker 套接字。下载发布说明里链接的**同版本源码归档**并解压，仅用其中的安装脚本和根目录 `docker-compose.yml`，不在本机构建镜像。

1. 从可信发布记录取得完整版本号和 `docker.io/…@sha256:…` 双架构索引引用。没有已发布且核对过的索引，不要猜镜像名，也不要用 `latest`。
2. 准备一个新项目名、一个已有的空文件目录（属主 `10001:10001`、权限 `0700`），以及项目和文件盘之外的私有目录（`0700`）。执行安装的本机账号必须能读取文件目录和自己的私有输入；仅有 Docker 权限不够，不要放宽目录权限。私有目录内放三个 `0600` 普通文件：[含 localhost 证书及匹配私钥的 management-tls.json](docs/native-management-https.md)、`management-ca.pem` 和[密码策略](docs/password-policy.md#format-and-provenance) `password-policy.json`。首装前确认本机 `127.0.0.1:16666` 未占用。
3. 在解压目录用 Bash 预检，再安装。填入实际 `IMAGE` 和 `VERSION`，改成自己的路径；64 位 ARM 用 `--arch arm64`。

```bash
install_happy=(python3 -IB docker/install-hub.py --project happy-home
  --image "${IMAGE:?请填入完整索引引用}" --version "${VERSION:?请填入完整版本号}"
  --arch amd64 --storage-dir /srv/happy-files)
"${install_happy[@]}" &&
  "${install_happy[@]}" --private-dir /your/private --apply
```

按提示登记管理员，用信任该 CA 的浏览器访问 <https://localhost:16666>。应用配置和账号在应用卷，用户文件另挂目录；功能在 Happy 管理台配置，不另加 Compose。要启用独立文件库，按[首次登记步骤](docs/docker-hub-install.md#登记独立文件盘并验收)操作。已有实例见[更新前核对](docs/docker-advanced.md#docker-hub-更新前核对)，不要重建账号。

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

全新安装检查支持原厂 **25.12.6（APK）**；原厂 **24.10.8（IPK/opkg）** 仅供旧固件，[24.10 系列已停止安全维护](https://lists.openwrt.org/pipermail/openwrt-announce/2026-December/000091.html)。这两版只支持以下参考目标：

| 固件目标 | 软件包架构 |
| --- | --- |
| `x86/64` | `x86_64` |
| `armsr/armv8` | `aarch64_generic` |

先核对 `/etc/openwrt_release` 中的版本和目标，再用 `cat /etc/apk/arch`（25.12.6）或 `opkg print-architecture`（24.10.8）核对包架构。其他补丁版或设备目标即使能匹配软件源，也不在全新安装检查的支持范围内。正式发布后，从同一 Release 取对应包、软件源和公钥；先从独立可信渠道核对公钥指纹，再按[软件源配置步骤](packaging/native/openwrt-procd/README.md#为一台设备准备软件源)导入并安装。

## 当前支持范围

旧版兼容单卷部署的首装、升级和备份恢复已在隔离的 Linux Docker Engine 28.5.2 环境验证；这一结果不适用于上文的标准双挂载部署。NAS、OpenWrt 和跨设备兼容性仍待实机验收。网盘功能按平台和权限逐项验证，[网盘支持表](docs/cloud-storage/provider-scope.md) 区分自建环境与正式服务；瑞兽和 MCP 仅覆盖部分操作。
