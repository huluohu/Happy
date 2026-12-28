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

| 你要装在哪 | 一句话 |
| --- | --- |
| 已有 Docker 的 Linux 主机 | 取 `compose.yaml`，`docker compose up -d`。 |
| 不用容器的 Linux 主机 | 跑一键安装脚本：便携安装，或 `--systemd` 装成服务。 |
| 使用 OpenWrt 的路由器 | 导入签名公钥 + 加软件源，`apk add happy` / `opkg install happy`。 |
| NAS | 正在制作，即将发布。 |

### Docker / Compose

需要 Docker Engine 和 Compose v2。选一个专用的**空目录**放用户文件（如 `/srv/happy-files`，建议单独挂载），然后：

```bash
mkdir -p /opt/happy-compose /srv/happy-files
curl -fL https://raw.githubusercontent.com/huluohu/Happy/main/compose.yaml -o /opt/happy-compose/compose.yaml
cd /opt/happy-compose
HAPPY_STORAGE_DIR=/srv/happy-files docker compose up -d
```

这条命令先做一次初始化（生成 `localhost` 证书、内置密码策略、核对文件目录），再启动服务。然后用浏览器打开 <https://localhost:16666>，填管理员用户名和密码（至少 12 位）即可进入管理台；文件目录同时登记为文件库。

浏览器首次会提示证书不受信任：`localhost` 证书由实例自己的 CA 签发（CA 在应用卷 `/var/lib/happy/management-ca.pem`），选「高级 → 继续」或导入该 CA。固定管理端口 `127.0.0.1:16666` 被占用时用 `HAPPY_PORT` 换端口。

**升级到新版本**：保留原 `HAPPY_STORAGE_DIR`，重新取一份 `compose.yaml`（其默认镜像即最新发布版），然后 `docker compose pull && docker compose up -d`。`docker compose down`（不带 `-v`）保留账号配置与用户文件；`down -v` 删除账号和配置，不删用户文件。已有实例升级前先看[更新前核对](docs/docker-advanced.md#docker-hub-更新前核对)，不要按首装流程重建账号。其余安装姿势见[安装文档](docs/docker-hub-install.md)。

### Linux 原生

**一键安装**（下载最新发布、校验 SHA256 后装好，可选装成 systemd 服务）：

```sh
curl -fL https://raw.githubusercontent.com/huluohu/Happy/main/install.sh -o install-happy.sh
sh install-happy.sh                 # 便携：装到 ~/.local/share/happy
sudo sh install-happy.sh --systemd  # systemd：装 /opt/happy/bin 并启动 happy.service
```

装完打开 <http://localhost:16666>，在页面里创建第一位管理员即可使用（默认无密码策略文件，即内置规则；可选放入核准的 [`password-policy.json`](docs/password-policy.md#format-and-provenance)）。

**手动安装**——从 [Releases](https://github.com/huluohu/Happy/releases) 取最新便携包（名字形如 `happy-<版本>-linux-<架构>.tar.gz`），核对 `SHA256SUMS.release` 后解压运行：

```sh
DATA="$HOME/.local/share/happy"
mkdir -p -m 700 "$DATA" && tar -xzf happy-<版本>-linux-<架构>.tar.gz
./happy -data "$DATA" -listen 127.0.0.1:16666
```

systemd 的完整运维边界（专用账号、密码策略导入、只支持全新安装与同版本重启）见 [systemd 文档](docs/native-linux-systemd.md)。

### OpenWrt

设备固件只支持原厂 **25.12.6（APK）** 与 **24.10.8（IPK）** 的参考目标 `x86/64`（包架构 `x86_64`）和 `armsr/armv8`（包架构 `aarch64_generic`）。先在设备上核对：

```sh
cat /etc/openwrt_release && cat /etc/apk/arch     # 25.12
opkg print-architecture                            # 24.10
```

**25.12（APK）**——从最新 Release 取两把签名公钥放到设备，再添加软件源并安装：

```sh
curl -fL https://github.com/huluohu/Happy/releases/latest/download/happy-openwrt-apk.pem -o /etc/apk/keys/happy-apk.pem
curl -fL https://github.com/huluohu/Happy/releases/latest/download/happy-openwrt-index.pem -o /etc/apk/keys/happy-index.pem
mkdir -p /etc/apk/repositories.d
printf 'https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/stable/25.12/%s/packages.adb\n' "$(cat /etc/apk/arch)" > /etc/apk/repositories.d/happy.list
apk update && apk add happy
```

**24.10（IPK）**——从最新 Release 取 usign 公钥，确认 `/etc/opkg.conf` 含 `option check_signature`，然后：

```sh
curl -fL https://github.com/huluohu/Happy/releases/latest/download/happy-openwrt-ipk.pub -o /etc/opkg/keys/happy.pub
usign -F -p /etc/opkg/keys/happy.pub   # 记下 16 位指纹并改名 /etc/opkg/keys/<指纹>
printf 'src/gz happy https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/stable/24.10/%s\n' "$(opkg print-architecture)" > /etc/opkg/happy.conf
opkg update && opkg install happy
```

升级只需要重复 `update` 与安装命令（软件源 `stable` 随发布更新）。离线核对、设备信息预检与例外见 [OpenWrt 打包文档](packaging/native/openwrt-procd/README.md#为一台设备准备软件源)。

### NAS

NAS 包尚未发布。审核流程见 [NAS 发布配置](docs/nas-release.md)。

## 当前支持范围

旧版兼容单卷部署的首装、升级和备份恢复已在隔离的 Linux Docker Engine 28.5.2 环境验证；这一结果不适用于上文的标准双挂载部署。NAS、OpenWrt 和跨设备兼容性仍待实机验收。网盘功能按平台和权限逐项验证，[网盘支持表](docs/cloud-storage/provider-scope.md) 区分自建环境与正式服务；瑞兽和 MCP 仅覆盖部分操作。
