<p align="center">
  <img src="web/public/brand/logos/qilin-primary.svg" width="80" alt="大喜的麒麟标识">
</p>

<h1 align="center">Happy · 大喜</h1>

<p align="center"><strong>为家庭实验室和小型自托管环境打造的网络与服务管理台。</strong></p>
<p align="center">转发流量、管理文件和设备，在一个浏览器里完成。</p>
<p align="center"><a href="#部署">部署</a> · <a href="#docker-compose">Docker</a> · <a href="#linux-原生">Linux</a> · <a href="#openwrt">OpenWrt</a></p>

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

## 部署

| 你要装在哪 | 看哪一节 |
| --- | --- |
| 已有 Docker 的 Linux 主机 | [Docker Compose](#docker-compose)（推荐）或 [docker run](#docker-run)。 |
| 不用容器的 Linux 主机 | [Linux 原生](#linux-原生)：一键脚本，或手动解压。 |
| 使用 OpenWrt 的路由器 | [OpenWrt](#openwrt)：签名 APK 或 IPK。 |
| NAS（群晖 / 飞牛 / 威联通） | [NAS](#nas)。 |

所有安装包在 [GitHub Releases](https://github.com/huluohu/Happy/releases)，Docker 镜像在 [Docker Hub](https://hub.docker.com/r/fooololo/happy/tags)。

---

### Docker Compose

需要 Docker Engine 和 Compose v2。选一个专用的**空目录**放用户文件（下例 `/srv/happy-files`，建议单独挂载一块盘）：

```bash
mkdir -p /srv/happy-files /opt/happy-compose
curl -fL https://raw.githubusercontent.com/huluohu/Happy/main/compose.yaml -o /opt/happy-compose/compose.yaml
```

`compose.yaml` 描述两个容器：一次性的 `happy-init`（生成 `localhost` 证书、内置密码策略、核对文件目录）和常驻的 `happy` 服务（只读根文件系统、无特权、内置健康检查）。**第 2 步：启动**：

```bash
cd /opt/happy-compose
HAPPY_STORAGE_DIR=/srv/happy-files docker compose up -d
```

**第 3 步：创建管理员**。用浏览器打开 <https://localhost:16666>，填管理员用户名和密码（至少 12 位），提交后直接进入管理台；文件目录同时登记为文件库。

浏览器首次会提示证书不受信任：`localhost` 证书由实例自己的 CA 签发（CA 在应用卷 `/var/lib/happy/management-ca.pem`），选「高级 → 继续」或导入该 CA。管理端口被占用时用 `HAPPY_PORT` 换端口。

**升级到新版本**：保留原 `HAPPY_STORAGE_DIR`，重新取一份 `compose.yaml`（其默认镜像随发布递进），然后：

```bash
curl -fL https://raw.githubusercontent.com/huluohu/Happy/main/compose.yaml -o compose.yaml
HAPPY_STORAGE_DIR=/srv/happy-files docker compose pull
HAPPY_STORAGE_DIR=/srv/happy-files docker compose up -d
```

**日常维护**：`docker compose down`（不带 `-v`）保留账号配置与用户文件；`down -v` 删除账号和配置，不删用户文件。已有实例升级前先看[更新前核对](docs/docker-advanced.md#docker-hub-更新前核对)，不要按首装流程重建账号。其余安装姿势（按索引摘要首装、离线安装等）见[安装文档](docs/docker-hub-install.md)。

### docker run

不用 Compose 时，等价的两条 docker 命令（先初始化、后起服务）。`VERSION` 取 [Releases](https://github.com/huluohu/Happy/releases) 页最新发布的标签（如 `v0.1.5`）：

```bash
VERSION=v0.1.5
docker volume create happy_data

docker run --rm \
  -v happy_data:/var/lib/happy \
  -v /srv/happy-files:/var/lib/happy-storage \
  fooololo/happy:$VERSION container-init \
  -data /var/lib/happy \
  -storage /var/lib/happy-storage \
  -management-origin https://localhost:16666

docker run -d --name happy \
  -p 127.0.0.1:16666:16666 \
  -v happy_data:/var/lib/happy \
  -v /srv/happy-files:/var/lib/happy-storage \
  --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777 \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --pids-limit 128 --memory 512m --restart unless-stopped \
  fooololo/happy:$VERSION \
  -data /var/lib/happy \
  -listen 127.0.0.1:16666 \
  -container-bind 0.0.0.0:16666 \
  -password-policy /var/lib/happy/password-policy.json \
  -container-management-network 172.30.92.0/24 \
  -management-origin https://localhost:16666 \
  -management-tls-input /var/lib/happy/management-tls.json
```

升级：`VERSION` 换成新发布标签，`docker rm -f happy` 后重跑这两条命令。浏览器首次的证书提示与上节相同。

### Linux 原生

**一键安装**（下载最新发布、校验 SHA256 后装好）：

```sh
curl -fL https://raw.githubusercontent.com/huluohu/Happy/main/install.sh -o install-happy.sh
sh install-happy.sh                 # 便携：装到 ~/.local/share/happy
sudo sh install-happy.sh --systemd  # systemd：装 /opt/happy/bin 并启动 happy.service
```

装完打开 <http://localhost:16666>，在页面里创建第一位管理员即可使用。

**手动安装**——从 [Releases](https://github.com/huluohu/Happy/releases) 取最新便携包（名字形如 `happy-<版本>-linux-<架构>.tar.gz`），核对 `SHA256SUMS.release` 后解压运行：

```sh
DATA="$HOME/.local/share/happy"
mkdir -p -m 700 "$DATA" && tar -xzf happy-<版本>-linux-<架构>.tar.gz
./happy -data "$DATA" -listen 127.0.0.1:16666
```

可选放入核准的 [`password-policy.json`](docs/password-policy.md#format-and-provenance)，没有就用内置规则，没有默认密码。systemd 的完整运维边界（专用账号、只支持全新安装与同版本重启）见 [systemd 文档](docs/native-linux-systemd.md)。

### OpenWrt

设备固件只支持原厂 **25.12.6（APK）** 与 **24.10.8（IPK）** 的参考目标 `x86/64`（包架构 `x86_64`）和 `armsr/armv8`（包架构 `aarch64_generic`）。先在设备上核对：

```sh
cat /etc/openwrt_release && cat /etc/apk/arch     # 25.12
opkg print-architecture                            # 24.10
```

**25.12（APK）**——从最新 Release 取两把签名公钥放到设备，加软件源并安装：

```sh
curl -fL https://github.com/huluohu/Happy/releases/latest/download/happy-openwrt-apk.pem -o /etc/apk/keys/happy-apk.pem
curl -fL https://github.com/huluohu/Happy/releases/latest/download/happy-openwrt-index.pem -o /etc/apk/keys/happy-index.pem
mkdir -p /etc/apk/repositories.d
printf 'https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/stable/25.12/%s/packages.adb\n' "$(cat /etc/apk/arch)" > /etc/apk/repositories.d/happy.list
apk update && apk add happy
```

**24.10（IPK）**——取 usign 公钥，确认 `/etc/opkg.conf` 含 `option check_signature`，然后：

```sh
curl -fL https://github.com/huluohu/Happy/releases/latest/download/happy-openwrt-ipk.pub -o /etc/opkg/keys/happy.pub
usign -F -p /etc/opkg/keys/happy.pub   # 记下 16 位指纹并改名 /etc/opkg/keys/<指纹>
printf 'src/gz happy https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/stable/24.10/%s\n' "$(opkg print-architecture)" > /etc/opkg/happy.conf
opkg update && opkg install happy
```

升级只需要重复 `update` 与安装命令（软件源 `stable` 随发布更新）。离线核对、设备信息预检与例外见 [OpenWrt 打包文档](packaging/native/openwrt-procd/README.md#为一台设备准备软件源)。

### NAS

NAS 包（群晖 SPK、飞牛 FPK，均为未签名包）随发布提供，在 [GitHub Releases](https://github.com/huluohu/Happy/releases) 的 NAS 一节下载，文件名与校验清单一并核对。威联通 QPKG 在生命周期脚本完成实机验收后提供。审核流程见 [NAS 发布配置](docs/nas-release.md)。

## 当前支持范围

旧版兼容单卷部署的首装、升级和备份恢复已在隔离的 Linux Docker Engine 28.5.2 环境验证；这一结果不适用于上文的标准双挂载部署。NAS、OpenWrt 和跨设备兼容性仍待实机验收。网盘功能按平台和权限逐项验证，[网盘支持表](docs/cloud-storage/provider-scope.md) 区分自建环境与正式服务；瑞兽和 MCP 仅覆盖部分操作。
