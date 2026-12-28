<h1 align="center">Happy · 大喜</h1>

<p align="center">把大喜装在自己的服务器上，用浏览器管理网站、配置端口转发、整理文件和唤醒电脑。</p>

<p align="center">
  <a href="#使用-docker-compose-安装">Docker Compose</a> ·
  <a href="#直接安装到-linux">Linux</a> ·
  <a href="#在-openwrt-路由器上安装">OpenWrt</a> ·
  <a href="#在-nas-上安装">NAS</a> ·
  <a href="#首次登录">首次登录</a> ·
  <a href="https://github.com/huluohu/Happy/releases">下载</a> ·
  <a href="docs/README.md">文档</a>
</p>

![大喜管理台总览，展示示例服务的运行状态、今日作业和快捷操作](docs/images/readme/overview.png)

## 常用功能

- **检查服务状态**　打开「总览」，查看哪些服务正在运行、今天的任务有没有失败。
- **给相册配置域名**　在「网站 → Web 服务」新建[反向代理](docs/proxy-workflow.md)，把请求转到自建相册。
- **转发端口**　在「网络 → 端口转发」点「新建转发」，选择 TCP 或 UDP，填写监听端口和目标端口。
- **管理文件**　在「文件 → 文件管理」上传、搜索或下载文件。误删的文件可以从纸篓恢复。
- **远程开机**　在「服务与设备 → 网络唤醒」选择[已配置的设备](docs/wol-device-groups.md)，确认后发送唤醒包。

<details>
<summary>查看文件管理界面</summary>

![大喜文件管理示例，展示私有文件库、文件名搜索、下载和纸篓](docs/images/readme/file-manager.png)

</details>

<a name="docker-快速启动"></a>
<a name="docker-compose"></a>
<a name="部署"></a>

## 使用 Docker Compose 安装

在装有 Docker Engine 和 Compose v2 的 Linux 主机上按以下三步安装。使用网页面板时，准备好文件目录后直接看[第 2 步](#2-保存配置)。

如果只装了 Docker Engine，可以[手动创建并启动容器](#docker-run)。

### 1. 准备文件目录

大喜用 Docker 数据卷 `happy_data` 保存账号和配置，上传的文件保存在你指定的目录。首次安装请选择一个**专用空目录**，初始化时会更改该目录的所有者和权限。

下面的命令在 `~/happy-compose` 中生成 `.env`。如果你想把文件保存在其他磁盘上，修改第一行的路径。

```sh
files="/srv/happy-files"
sudo mkdir -p "$files" &&
mkdir "$HOME/happy-compose" &&
cd "$HOME/happy-compose" &&
printf 'HAPPY_STORAGE_DIR=%s\n' "$files" > .env
```

### 2. 保存配置

**在终端部署**　把下面的 YAML 保存为 `~/happy-compose/compose.yaml`，与 `.env` 放在同一目录。

**在面板部署**　将下面的 YAML 粘贴到 Compose 编辑器，设置项目环境变量 `HAPPY_STORAGE_DIR=/srv/happy-files`。把路径改成主机上的专用空目录后，在面板中启动项目。

```yaml
services:
  happy-init:
    image: ${HAPPY_IMAGE:-docker.io/fooololo/happy:v0.1.5}
    pull_policy: ${HAPPY_PULL_POLICY:-missing}
    user: "0:0"
    init: true
    network_mode: none
    read_only: true
    cap_drop:
      - ALL
    cap_add:
      - CHOWN
      - FOWNER
      - DAC_OVERRIDE
    security_opt:
      - no-new-privileges:true
    pids_limit: 32
    mem_limit: 256m
    restart: "no"
    healthcheck:
      disable: true
    command:
      - container-init
      - -data
      - /var/lib/happy
      - -storage
      - /var/lib/happy-storage
      - -management-origin
      - https://localhost:${HAPPY_PORT:-16666}
    volumes:
      - happy_data:/var/lib/happy
      - type: bind
        source: ${HAPPY_STORAGE_DIR:?Set HAPPY_STORAGE_DIR to a dedicated, empty file directory}
        target: /var/lib/happy-storage
        bind:
          create_host_path: false

  happy:
    image: ${HAPPY_IMAGE:-docker.io/fooololo/happy:v0.1.5}
    pull_policy: ${HAPPY_PULL_POLICY:-missing}
    user: "10001:10001"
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
    security_opt:
      - no-new-privileges:true
    pids_limit: 128
    mem_limit: 512m
    restart: unless-stopped
    stop_grace_period: 10s
    depends_on:
      happy-init:
        condition: service_completed_successfully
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

### 3. 启动并检查服务

在终端运行以下命令。通过面板部署时，可以在容器列表里查看服务状态。

```sh
cd "$HOME/happy-compose" &&
docker compose up -d &&
docker compose ps -a
```

`happy-init` 只负责初始化，显示 `Exited (0)` 表示完成。等 `happy` 显示 `healthy`，在主机上打开 **<https://localhost:16666>** [创建管理员](#首次登录)。如果还在启动，稍后重新运行 `docker compose ps -a`。

<details>
<summary>启动失败或端口被占用怎么办？</summary>

在 `~/happy-compose` 里运行 `docker compose logs --tail=80 happy-init happy` 查看启动日志。调整下列选项后，运行 `docker compose up -d` 重新启动。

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
  IMAGE="docker.io/fooololo/happy:v0.1.5"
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

在输出中看到 `healthy` 后，打开 <https://localhost:16666> [创建管理员](#首次登录)。

</details>

<a name="linux-原生快速启动"></a>
<a name="linux-原生"></a>

## 直接安装到 Linux

支持 x86-64 和 ARM64。选择一种运行方式即可。安装脚本会下载对应架构的发行包，并核对 SHA-256 校验值。

### 以当前用户身份运行

```sh
curl -fL https://raw.githubusercontent.com/huluohu/Happy/main/install.sh -o install-happy.sh &&
sh install-happy.sh &&
DATA="$HOME/.local/share/happy" &&
"$DATA/happy" -data "$DATA" -listen 127.0.0.1:16666
```

保持终端打开，在浏览器访问 **<http://127.0.0.1:16666>** [创建管理员](#首次登录)。按 `Ctrl+C` 停止。下次启动只需运行最后两行。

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

## 首次登录

在安装大喜的电脑上，用浏览器打开对应地址。如果大喜装在远程服务器上，请先按下方说明建立 SSH 隧道。

| 安装方式 | 管理台地址 |
| --- | --- |
| Docker Compose 或手动创建的容器 | **<https://localhost:16666>** |
| Linux 便携版或系统服务 | **<http://127.0.0.1:16666>** |

在「初始化设置」里输入管理员用户名和密码（默认至少 12 个字符），点击「完成设置并进入」。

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

用 Docker 安装后，管理员的文件夹库会自动关联到准备好的空目录。打开「文件 → 文件管理」就能上传文件。

## 用 Docker Compose 升级

升级前，备份账号和配置所在的 `happy_data` 数据卷，以及 `HAPPY_STORAGE_DIR` 指向的文件目录。下面的命令适用于按本文步骤创建的 Compose 项目。

在 [Docker Hub](https://hub.docker.com/r/fooololo/happy/tags) 选择目标版本，复制它的完整镜像名和标签。在 `~/happy-compose/.env` 中添加或修改 `HAPPY_IMAGE`，保留原来的 `HAPPY_STORAGE_DIR`。例如，本文配置对应的写法是 `HAPPY_IMAGE=docker.io/fooololo/happy:v0.1.5`。将标签换成目标版本后，运行以下命令。

```sh
cd "$HOME/happy-compose" &&
docker compose pull &&
docker compose up -d &&
docker compose ps
```

暂停服务用 `docker compose stop`，再次启动用 `docker compose up -d`。`docker compose down -v` 会删除账号和配置所在的数据卷。

[其他安装选项](docs/docker-hub-install.md) · [按镜像摘要升级](docs/docker-advanced.md#docker-hub-更新前核对)

<a name="openwrt"></a>

## 在 OpenWrt 路由器上安装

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

## 在 NAS 上安装

在 [GitHub Releases](https://github.com/huluohu/Happy/releases) 的 NAS 一节下载对应的安装包和校验清单。群晖使用 `SPK`，飞牛使用 `FPK`，两者均为未签名包。威联通的 QPKG 以发布页列出的附件为准。

## 使用文档

- **文件与共享**　[文件夹库](docs/files/owned-folders.md) · [SMB 共享](docs/smb-local-serve.md) · [WebDAV 只读账号](docs/webdav/read-only-accounts.md)
- **扩展功能**　[网盘支持表](docs/cloud-storage/provider-scope.md) · [外部 MCP 接入](docs/mcp/external-management.md)
- **安装与维护**　[设备兼容性](docs/platform-installation-matrix.md) · [原生版使用手册](docs/native-operator-guide.md) · [全部文档](docs/README.md)
