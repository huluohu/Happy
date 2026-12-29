<h1 align="center">Happy · 大喜</h1>

<p align="center">自托管服务器管理面板</p>

<p align="center">
  <a href="https://github.com/huluohu/Happy/actions/workflows/ci.yml"><img src="https://github.com/huluohu/Happy/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://hub.docker.com/r/fooololo/happy"><img src="https://img.shields.io/docker/v/fooololo/happy?sort=semver&label=Docker%20Hub" alt="Docker Hub"></a>
  <a href="https://hub.docker.com/r/fooololo/happy"><img src="https://img.shields.io/badge/arch-amd64%20%7C%20arm64-blue" alt="amd64 | arm64"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
</p>

<p align="center">装在自己的服务器上，用浏览器把网站、端口、文件和设备管起来：反向代理与 HTTPS 证书、端口转发、DDNS、SMB / WebDAV 共享、远程开机，都在一个页面里。数据全部留在自己的设备上，没有云端、没有订阅费。</p>

<p align="center">
  <a href="#能做什么">能做什么</a> ·
  <a href="#部署">部署</a> ·
  <a href="#docker-compose">Docker Compose</a> ·
  <a href="#直接安装到-linux">Linux</a> ·
  <a href="#在-openwrt-路由器上安装">OpenWrt</a> ·
  <a href="#在-nas-上安装">NAS</a> ·
  <a href="#部署后-3-分钟上手">首次登录</a> ·
  <a href="https://github.com/huluohu/Happy/releases">下载</a> ·
  <a href="docs/README.md">文档</a>
</p>

![大喜管理台总览，展示示例服务的运行状态、今日作业和快捷操作](docs/images/readme/overview.png)

## 能做什么

每一条改动都先预览再应用，谁在什么时候改了什么都有记录。

| 你想做什么 | 大喜能做什么 |
| --- | --- |
| 给自建服务配域名和 HTTPS | 反向代理、重定向、固定应答和静态站点；自动申请和续期公开证书；按域名决定哪些站点可以对外发布 |
| 让外网访问到家里 | DDNS 让域名始终指向当前地址（Cloudflare）；Cloudflare Tunnel 与 FRP 内网穿透；STUN 探测公网地址 |
| 转发端口 | TCP / UDP 端口转发，支持 IPv6、连接数与空闲超时限制、实时流量统计 |
| 共享文件 | 文件管理：上传、搜索、断点续传、纸篓恢复；SMB、WebDAV 与 FTPS 共享给电脑和手机；DLNA 推送给电视和播放器 |
| 同步网盘 | 浏览、下载入库、上传与定时导入，支持百度网盘、阿里云盘、夸克、115、OneDrive、Google Drive、Dropbox（各平台范围不同，见[支持表](docs/cloud-storage/provider-scope.md)） |
| 远程开机 | 网络唤醒：设备分组、选择网卡，确认后发送唤醒包 |
| 定时和自动化 | 计划任务按间隔、每天或 Cron 巡检服务状态；Web 终端；Docker 容器启停；把管理能力通过 MCP 接给 AI 助手 |
| 管好账号 | 多账户与范围授权、Passkey 与第三方登录、会话管理、密码策略、访问日志与审计导出 |
| 用得顺手 | 六种界面语言；明暗两套外观；手机、平板和大屏都能用 |

## 界面一览

|  |  |
| --- | --- |
| <img src="docs/images/readme/web-service.png" alt="Web 服务列表"> **Web 服务**：一条规则一个域名，保存前先看改动预览，上游连不上时拒绝启用 | <img src="docs/images/readme/ddns.png" alt="新建 DDNS 记录"> **DDNS**：Cloudflare 记录由实例自己保持指向，密钥只存引用，不存明文 |
| <img src="docs/images/readme/forwarding.png" alt="端口转发列表"> **端口转发**：TCP / UDP 规则与运行状态一目了然 | <img src="docs/images/readme/terminal.png" alt="Web 终端"> **Web 终端**：浏览器里打开本机 shell，启动前经审查，离开页面即结束 |

<details>
<summary>查看文件管理界面</summary>

![大喜文件管理示例，展示私有文件库、文件名搜索、下载和纸篓](docs/images/readme/file-manager.png)

</details>

<a name="docker-快速启动"></a>
<a name="docker-compose"></a>

## 部署

只需要 Docker Engine 和 Compose v2，大喜用到的反向代理、证书和穿透工具都在镜像里，宿主机不用再装别的。

| 要素 | 值 | 说明 |
| --- | --- | --- |
| 镜像 | `docker.io/fooololo/happy:latest`（amd64 / arm64） | 升级只需 `docker compose pull` |
| 端口 | `16666` | 管理台与接口同用一个端口，默认只监听本机 `127.0.0.1` |
| 数据 | 数据卷 `happy_data` → `/var/lib/happy` | 账号、配置和证书 |
| 文件目录 | 你指定的专用空目录 → `/var/lib/happy-storage` | 上传的文件都在这里，与数据卷分开 |
| 地址 | <https://localhost:16666> | 首次启动自签管理台证书，浏览器会提示不受信任 |

按主机选择一种方式：[Docker Compose](#使用-docker-compose-安装)（推荐）、[手动创建容器](#docker-run)、[直接安装到 Linux](#直接安装到-linux)、[OpenWrt 路由器](#在-openwrt-路由器上安装)、[NAS](#在-nas-上安装)。

### 使用 Docker Compose 安装

在装有 Docker Engine 和 Compose v2 的 Linux 主机上按以下三步安装。使用网页面板时，准备好文件目录后直接看[第 2 步](#2-保存配置)。

如果只装了 Docker Engine，可以[手动创建并启动容器](#docker-run)。

#### 1. 准备文件目录

大喜用 Docker 数据卷 `happy_data` 保存账号和配置，上传的文件保存在你指定的目录。首次安装请选择一个**专用空目录**，初始化时会更改该目录的所有者和权限。

下面的命令在 `~/happy-compose` 中生成 `.env`。如果你想把文件保存在其他磁盘上，修改第一行的路径。

```sh
files="/srv/happy-files"
sudo mkdir -p "$files" &&
mkdir "$HOME/happy-compose" &&
cd "$HOME/happy-compose" &&
printf 'HAPPY_STORAGE_DIR=%s\n' "$files" > .env
```

#### 2. 保存配置

**在终端部署**　把下面的 YAML 保存为 `~/happy-compose/compose.yaml`，与 `.env` 放在同一目录。

**在面板部署**　将下面的 YAML 粘贴到 Compose 编辑器，设置项目环境变量 `HAPPY_STORAGE_DIR=/srv/happy-files`。把路径改成主机上的专用空目录后，在面板中启动项目。

```yaml
# 默认的 Docker 部署：这个文件、发布镜像和一个文件目录。
#
#   HAPPY_STORAGE_DIR=/srv/happy-files docker compose up -d
#
# 然后打开 https://localhost:16666，在浏览器里创建第一位管理员，
# 不需要安装码，也不需要令牌文件。文件目录会成为这位管理员的文件夹库。
# 容器以 root 启动，每次启动时准备好应用数据卷和文件目录，
# 然后在打开任何监听之前降到非特权服务账号。
services:
  happy:
    image: ${HAPPY_IMAGE:-docker.io/fooololo/happy:latest}
    pull_policy: ${HAPPY_PULL_POLICY:-missing}
    user: "0:0"
    init: true
    command:
      - -data
      - /var/lib/happy
      - -listen
      - 127.0.0.1:${HAPPY_PORT:-16666}
      - -container-bind
      - 0.0.0.0:${HAPPY_PORT:-16666}
      - -password-policy
      - /var/lib/happy/password-policy.json
      - -container-management-network
      - ${HAPPY_STORAGE_SUBNET:-172.30.92.0/24}
      - -management-origin
      - https://localhost:${HAPPY_PORT:-16666}
      - -management-tls-input
      - /var/lib/happy/management-tls.json
    ports:
      - "127.0.0.1:${HAPPY_PORT:-16666}:${HAPPY_PORT:-16666}"
    volumes:
      - happy_data:/var/lib/happy
      - type: bind
        source: ${HAPPY_STORAGE_DIR:?Set HAPPY_STORAGE_DIR to a dedicated, empty file directory}
        target: /var/lib/happy-storage
        bind:
          create_host_path: false
    read_only: true
    tmpfs:
      - /tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777
    cap_drop:
      - ALL
    cap_add:
      - CHOWN
      - FOWNER
      - DAC_OVERRIDE
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    mem_limit: 512m
    restart: unless-stopped
    stop_grace_period: 10s
    healthcheck:
      test: ["CMD", "/usr/local/bin/happy", "-healthcheck", "-listen", "127.0.0.1:${HAPPY_PORT:-16666}", "-management-origin", "https://localhost:${HAPPY_PORT:-16666}", "-management-ca", "/var/lib/happy/management-ca.pem"]
      interval: 10s
      timeout: 3s
      start_period: 5s
      retries: 3
    logging:
      driver: json-file
      options:
        max-size: "10m"
        max-file: "3"
    networks: [happy_storage_management]

volumes:
  happy_data:

networks:
  happy_storage_management:
    ipam:
      config:
        - subnet: ${HAPPY_STORAGE_SUBNET:-172.30.92.0/24}
```

#### 3. 启动并检查服务

在终端运行以下命令。通过面板部署时，可以在容器列表里查看服务状态。

```sh
cd "$HOME/happy-compose" &&
docker compose up -d &&
docker compose ps -a
```

容器启动时会自动完成初始化并降权到非 root 账号。等 `happy` 显示 `healthy`，在主机上打开 **<https://localhost:16666>** [创建管理员](#部署后-3-分钟上手)。如果还在启动，稍后重新运行 `docker compose ps -a`。

<details>
<summary>启动失败或端口被占用怎么办？</summary>

在 `~/happy-compose` 里运行 `docker compose logs --tail=80 happy` 查看启动日志。调整下列选项后，运行 `docker compose up -d` 重新启动。

- **文件目录非空**　首次安装时，将 `HAPPY_STORAGE_DIR` 改为另一个专用空目录。已有实例要挂回原来的文件目录。
- **端口被占用**　首次安装时，在 `.env` 加一行 `HAPPY_PORT=18666`，改用 <https://localhost:18666> 打开管理台。
- **Docker 网段冲突**　在 `.env` 设置 `HAPPY_STORAGE_SUBNET`，换一个与当前网络不重叠的私有网段。

</details>

<a name="docker-run"></a>

<details>
<summary>手动创建并启动容器</summary>

以下命令适用于首次安装。先准备好专用空目录 `/srv/happy-files`，并确认 `172.30.92.0/24` 与已有网络没有重叠。运行后，Docker 会初始化存储、创建并启动管理台容器。

```bash
(
  set -e
  IMAGE="docker.io/fooololo/happy:latest"
  sudo mkdir -p /srv/happy-files
  docker volume create happy_data
  docker network create --subnet 172.30.92.0/24 happy-net

  docker run --rm --init --user 0:0 --network none --read-only \
    --cap-drop ALL --cap-add CHOWN --cap-add FOWNER --cap-add DAC_OVERRIDE \
    --security-opt no-new-privileges:true \
    -v happy_data:/var/lib/happy \
    --mount type=bind,source=/srv/happy-files,target=/var/lib/happy-storage \
    "$IMAGE" container-init \
    -data /var/lib/happy \
    -storage /var/lib/happy-storage \
    -management-origin https://localhost:16666

  docker run -d --init --name happy --network happy-net \
    -p 127.0.0.1:16666:16666 \
    -v happy_data:/var/lib/happy \
    --mount type=bind,source=/srv/happy-files,target=/var/lib/happy-storage \
    --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=16m,mode=1777 \
    --cap-drop ALL --security-opt no-new-privileges:true \
    --health-cmd "/usr/local/bin/happy -healthcheck -listen 127.0.0.1:16666 -management-origin https://localhost:16666 -management-ca /var/lib/happy/management-ca.pem" \
    --pids-limit 128 --memory 512m --restart unless-stopped \
    "$IMAGE" \
    -data /var/lib/happy \
    -listen 127.0.0.1:16666 \
    -container-bind 0.0.0.0:16666 \
    -password-policy /var/lib/happy/password-policy.json \
    -container-management-network 172.30.92.0/24 \
    -management-origin https://localhost:16666 \
    -management-tls-input /var/lib/happy/management-tls.json
  docker ps --filter name=happy
)
```

在输出中看到 `healthy` 后，打开 <https://localhost:16666> [创建管理员](#部署后-3-分钟上手)。

</details>

### 升级与备份

升级前，备份账号和配置所在的 `happy_data` 数据卷，以及 `HAPPY_STORAGE_DIR` 指向的文件目录。

默认跟随 `latest`，升级只需在 `~/happy-compose` 里拉取新镜像并重建：

```sh
cd "$HOME/happy-compose" &&
docker compose pull &&
docker compose up -d &&
docker compose ps
```

想钉住某个版本，在 `.env` 里加一行 `HAPPY_IMAGE=docker.io/fooololo/happy:<标签>`，标签从 [Docker Hub](https://hub.docker.com/r/fooololo/happy/tags) 复制；之后升级改成修改这一行，再运行上面的命令。暂停服务用 `docker compose stop`，再次启动用 `docker compose up -d`。`docker compose down -v` 会删除账号和配置所在的数据卷。

[其他安装选项](docs/docker-hub-install.md) · [按镜像摘要升级](docs/docker-advanced.md#docker-hub-更新前核对) · [从备份恢复](docs/docker-cold-restore-stage.md)

<a name="linux-原生快速启动"></a>
<a name="linux-原生"></a>

### 直接安装到 Linux

支持 x86-64 和 ARM64。选择一种运行方式即可。安装脚本会下载对应架构的发行包，并核对 SHA-256 校验值。

#### 以当前用户身份运行

```sh
curl -fL https://raw.githubusercontent.com/huluohu/Happy/main/install.sh -o install-happy.sh &&
sh install-happy.sh &&
DATA="$HOME/.local/share/happy" &&
"$DATA/happy" -data "$DATA" -listen 127.0.0.1:16666
```

保持终端打开，在浏览器访问 **<http://127.0.0.1:16666>** [创建管理员](#部署后-3-分钟上手)。按 `Ctrl+C` 停止。下次启动只需运行最后两行。

<details>
<summary>作为系统服务运行，开机自动启动</summary>

在使用 systemd 的 Linux 上，首次安装时运行以下命令。

```sh
curl -fL https://raw.githubusercontent.com/huluohu/Happy/main/install.sh -o install-happy.sh &&
sudo sh install-happy.sh --systemd
```

脚本会启动 `happy.service` 并设置开机自启。访问地址是 <http://127.0.0.1:16666>，数据保存在 `/var/lib/happy`。用 `systemctl status happy` 查看运行状态。

</details>

<details>
<summary>手动下载并安装便携版</summary>

从 [GitHub Releases](https://github.com/huluohu/Happy/releases) 下载 `happy-版本-linux-amd64.tar.gz` 或 `happy-版本-linux-arm64.tar.gz` 以及同一版本的 `SHA256SUMS.release`。核对校验值后解压，在包含 `happy` 的目录中运行。

```sh
DATA="$HOME/.local/share/happy"
mkdir -p -m 700 "$DATA" &&
./happy -data "$DATA" -listen 127.0.0.1:16666
```

[原生版使用手册](docs/native-operator-guide.md) · [设置密码规则](docs/password-policy.md#format-and-provenance) · [配置 HTTPS](docs/native-management-https.md)

</details>

<a name="openwrt"></a>

### 在 OpenWrt 路由器上安装

用 `cat /etc/openwrt_release` 查看设备的原厂固件版本和 `DISTRIB_TARGET`。首次安装按固件版本选择安装包，按设备型号选择软件源。

| 原厂固件 | 包格式 | 查看软件包架构 |
| --- | --- | --- |
| 25.12.6 | APK | `cat /etc/apk/arch` |
| 24.10.8 | IPK | `opkg print-architecture` |

- `x86/64` 对应 `x86_64`。
- `armsr/armv8` 对应 `aarch64_generic`。

先[检查存储和专用账号](packaging/native/openwrt-procd/README.md#专用目标的安装前置条件)，再按固件[核对软件源公钥](packaging/native/openwrt-procd/README.md#为一台设备准备软件源)。以下命令以 `x86_64` 为例，ARM 设备请把 `arch` 的值改成 `aarch64_generic`。

<details>
<summary>在 OpenWrt 25.12.6 上添加软件源并安装 APK</summary>

用 `cat /etc/apk/arch` 确认架构，将验过指纹的[软件包公钥](https://github.com/huluohu/Happy/releases/latest/download/happy-openwrt-apk.pem)和[索引公钥](https://github.com/huluohu/Happy/releases/latest/download/happy-openwrt-index.pem)放入 `/etc/apk/keys/`。

```sh
arch=x86_64
mkdir -p /etc/apk/repositories.d
printf 'https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/stable/25.12/%s/packages.adb\n' "$arch" > /etc/apk/repositories.d/happy.list
apk update
```

确认验签通过，按[安装指南](packaging/native/openwrt-procd/README.md#从已验签的软件源首次安装)核对软件源和版本。把 `PACKAGE_VERSION` 设为含 `-r0` 的完整包版本后安装。

```sh
apk add "happy=${PACKAGE_VERSION:?请先设置完整包版本}"
```

</details>

<details>
<summary>在 OpenWrt 24.10.8 上添加软件源并安装 IPK</summary>

运行 `opkg print-architecture` 核对架构，确认 `/etc/opkg.conf` 中有 `option check_signature`。将核对过指纹的[软件源公钥](https://github.com/huluohu/Happy/releases/latest/download/happy-openwrt-ipk.pub)保存为 `/tmp/happy-openwrt-ipk.pub`。

```sh
arch=x86_64
key=/tmp/happy-openwrt-ipk.pub
id=$(usign -F -p "$key") &&
cp "$key" "/etc/opkg/keys/${id:?}" &&
printf 'src/gz happy https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/stable/24.10/%s\n' "$arch" > /etc/opkg/happy.conf &&
opkg update
```

确认 Happy 软件源通过签名检查，用 `opkg list happy` 核对版本后，运行 `opkg install happy`。

</details>

安装完软件包后，按[首次启动说明](packaging/native/openwrt-procd/README.md#首装应用数据和用户文件使用两块独立挂载)配置存储、创建管理员并启用服务。

<a name="nas"></a>

### 在 NAS 上安装

在 [GitHub Releases](https://github.com/huluohu/Happy/releases) 的 NAS 一节下载对应的安装包和校验清单。群晖使用 `SPK`，飞牛使用 `FPK`，两者均为未签名包，安装时系统会提示，确认后继续。威联通的 QPKG 以发布页列出的附件为准。

[NAS 发布说明](docs/nas-release.md) · [设备与系统支持情况](docs/platform-installation-matrix.md)

## 部署后 3 分钟上手

1. **创建管理员**　在安装大喜的电脑上打开管理台地址，在「初始化设置」里输入管理员用户名和密码（默认至少 12 个字符），点击「完成设置并进入」。
2. **上传第一个文件**　用 Docker 安装时，管理员的文件夹库已经关联到准备好的目录。打开「文件 → 文件管理」就能上传。
3. **发布第一个网站**　打开「网站 → Web 服务」，点「新建 Web 服务」，填名称、监听端口和上游地址，预览后应用；上游端口上的服务跑起来后，在列表里打开「启用」。需要 HTTPS 就到「公开证书」申请证书。

| 安装方式 | 管理台地址 |
| --- | --- |
| Docker Compose 或手动创建的容器 | **<https://localhost:16666>** |
| Linux 便携版或系统服务 | **<http://127.0.0.1:16666>** |

<details>
<summary>装在远程服务器上，怎么从自己的电脑访问？</summary>

在自己的电脑上打开终端，把 `user@server` 换成服务器的 SSH 用户名和地址。运行以下命令建立 SSH 隧道。

```sh
ssh -N -L 127.0.0.1:16666:127.0.0.1:16666 user@server
```

保持终端打开，在本机浏览器里访问上表对应的地址。端口改动后，SSH 命令和浏览器地址里的端口也要一起改。

</details>

<details>
<summary>浏览器提示 Docker 实例的证书不受信任，怎么办？</summary>

大喜在首次启动时为 `localhost` 签发本地证书。核对地址后，在浏览器中选择「高级 → 继续」。你也可以在服务器的 Compose 项目目录导出这台实例的 CA 证书，将它导入访问管理台的浏览器。

```sh
docker compose cp happy:/var/lib/happy/management-ca.pem ./management-ca.pem
```

</details>

## 不止网页能用

| 入口 | 适合场景 |
| --- | --- |
| Web 管理台 | 全部功能：网络、网站、文件、设备、自动化与系统设置 |
| SMB / WebDAV / FTPS | 从电脑、手机的文件管理器直接读写大喜的文件库，WebDAV 可建只读账号 |
| DLNA | 电视和播放器直接浏览大喜的媒体库 |
| MCP | 把管理能力接给 Claude 等支持 MCP 的 AI 助手，在「自动化 → MCP 授权」里按连接授权、随时撤销 |
| Web 终端 | 浏览器里运行实例预先批准的程序，启动前审查，离开页面即结束 |
| 计划任务 | 按间隔、每天或 Cron 定时巡检服务状态 |
| Docker 管理 | 本机容器的状态、统计与启停 |

## 能力边界

- **管理台默认只监听本机**。远程访问走 SSH 隧道，或者自己放在反向代理后面；公网暴露请套 HTTPS 并用强密码。
- **Docker 实例的管理台证书是首次启动自签的**，浏览器会提示不受信任，需要手动信任一次或导入 CA。
- **Web 终端只在 Linux 上可用**，并且只能运行实例配置里预先批准的程序，不是任意命令入口；Docker 镜像默认不开启。
- **FTP 只支持 FTPS**（显式或隐式加密），且只监听回环地址；不支持明文 FTP 和主动模式。
- **DLNA 依赖组播**，在 Docker 网络里可能发现不了设备。
- **网盘各平台支持范围不同**，部分平台的正式接入需要向平台申请资格，接入前先看[支持表](docs/cloud-storage/provider-scope.md)。
- **NAS 安装包未签名**（群晖 SPK、飞牛 FPK），安装时系统会提示。

## 使用文档

- **文件与共享**　[文件夹库](docs/files/owned-folders.md) · [SMB 共享](docs/smb-local-serve.md) · [WebDAV 只读账号](docs/webdav/read-only-accounts.md)
- **网络与网站**　[反向代理](docs/proxy-workflow.md) · [IPv6 端口转发](docs/forwarding-ipv6.md) · [FRP 私有访问](docs/frp-peer.md)
- **扩展功能**　[外部 MCP 接入](docs/mcp/external-management.md)
- **安装与维护**　[原生版使用手册](docs/native-operator-guide.md) · [设备兼容性](docs/platform-installation-matrix.md) · [全部文档](docs/README.md)

## 许可证

[MIT](LICENSE) — 可自由使用、修改、分发与二次开发，仅需保留版权与许可声明。第三方组件的许可见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
