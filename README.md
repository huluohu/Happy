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

全部安装包在 [GitHub Releases](https://github.com/huluohu/Happy/releases)，Docker 镜像在 [Docker Hub](https://hub.docker.com/r/fooololo/happy/tags)。

| 你要装在哪 | 选哪种 |
| --- | --- |
| 已有 Docker 的 Linux 主机 | [Docker / Compose](#dockercompose)——最简单，一条命令起服务。 |
| 不用容器的 Linux 主机 | [Linux 原生](#linux-原生)：便携版直接跑，或装成 systemd 服务。 |
| 使用 OpenWrt 的路由器 | [OpenWrt](#openwrt)，签名 APK 或 IPK。 |
| NAS | 尚未发布 NAS 包。 |

### Docker / Compose

需要 Docker Engine 和 Compose v2。选一个专用的**空目录**放用户文件（如 `/srv/happy-files`，建议单独挂载），项目根目录须有仓库里的 `compose.yaml`。在项目根目录执行：

```bash
HAPPY_STORAGE_DIR=/srv/happy-files docker compose up -d
```

这条命令先做一次初始化（生成 `localhost` 证书、内置密码策略、核对文件目录），再启动服务。然后用浏览器打开 <https://localhost:16666>，填管理员用户名和密码（至少 12 位）即可进入管理台；文件目录同时登记为文件库。

浏览器首次会提示证书不受信任：`localhost` 证书由实例自己的 CA 签发（CA 在应用卷 `/var/lib/happy/management-ca.pem`），选「高级 → 继续」或导入该 CA。固定管理端口 `127.0.0.1:16666` 被占用时用 `HAPPY_PORT` 换端口；默认镜像 `fooololo/happy:v0.1.4` 可用 `HAPPY_IMAGE` 换标签。

**升级到新版本**：保留原 `HAPPY_STORAGE_DIR`，两次命令用同一个镜像标签：

```bash
export HAPPY_IMAGE=fooololo/happy:v0.1.4
HAPPY_STORAGE_DIR=/srv/happy-files docker compose pull
HAPPY_STORAGE_DIR=/srv/happy-files docker compose up -d
```

`docker compose down`（不带 `-v`）保留账号配置与用户文件；`down -v` 删除账号和配置，不删用户文件。已有实例升级前先看[更新前核对](docs/docker-advanced.md#docker-hub-更新前核对)，不要按首装流程重建账号。更多安装姿势见[安装文档](docs/docker-hub-install.md)。

### Linux 原生

**便携版**——从 Release 取对应 CPU 的包，核对校验值后解压即可运行：

```sh
DATA="$HOME/.local/share/happy"
mkdir -p -m 700 "$DATA"
chmod 600 "$DATA/password-policy.json"   # 可选：先放入核准的 password-policy.json
./happy -data "$DATA" -listen 127.0.0.1:16666
```

打开 <http://127.0.0.1:16666>，在设置页创建第一位管理员。可选的 [`password-policy.json`](docs/password-policy.md#format-and-provenance) 没有就用内置规则，没有默认密码。

**systemd 版**——面向有独立装机流程的运维者：先从 Release 下载对应架构的 `happy-native-v0.1.4-linux-ARCH.tar.gz`、`SHA256SUMS.release` 和 `release.json`，并从独立可信渠道取得校验清单摘要与助手摘要；在目标机器（Python 3.11+、同版源码检出）暂存安装助手并安装：

```sh
python3 -IBS scripts/receive-native-helper.py from-release --version v0.1.4 --arch amd64 \
  --release-directory "$RELEASE_DIRECTORY" --directory "$PRIVATE_DIR" \
  --release-checksums-sha256 "$TRUSTED_RELEASE_CHECKSUMS_SHA256" --helper-sha256 "$HELPER_SHA256"

"$PRIVATE_DIR/happy-native" preflight --operation install --bundle "$BUNDLE" \
  --bundle-sha256 "$BUNDLE_SHA256" --service-user "$SERVICE_USER"
"$PRIVATE_DIR/happy-native" install --bundle "$BUNDLE" \
  --bundle-sha256 "$BUNDLE_SHA256" --service-user "$SERVICE_USER"
```

装好即为 systemd 服务（`happy.service`，管理地址 `127.0.0.1:16666`，数据在 `/var/lib/happy`），以专用服务账号运行；首次启动前由服务账号导入密码策略，再以服务账号前台启动一次，在浏览器建号：

```sh
"$ABSOLUTE_RELEASE/happy" -data /var/lib/happy \
  -password-policy /var/lib/happy/password-policy.json
```

只支持全新安装和同版本重启，不用于升级、迁移或回滚；完整的运维边界见 [systemd 文档](docs/native-linux-systemd.md)。

### OpenWrt

设备固件只支持原厂 **25.12.6（APK）** 与 **24.10.8（IPK）** 的参考目标 `x86/64`（包架构 `x86_64`）和 `armsr/armv8`（包架构 `aarch64_generic`）。先在设备上核对：

```sh
cat /etc/openwrt_release && cat /etc/apk/arch     # 25.12
opkg print-architecture                            # 24.10
```

在 Linux 工作站上从 Release 下载签名公钥（25.12 为 `happy-openwrt-apk.pem` 与 `happy-openwrt-index.pem`，24.10 为 `happy-openwrt-ipk.pub`）并从独立渠道核对摘要，然后用 Linux 便携包里自带的软件源准备工具（`packaging/native/openwrt-procd/prepare-feed-client.py`）生成设备用的公钥与源文件：

```sh
python3 -IBS prepare-feed-client.py --output "$work/client" --arch x86_64 --channel stable \
  --series 25.12 --apk "$APK_PEM" "$APK_SHA256" --index "$INDEX_PEM" "$INDEX_SHA256"
# 24.10 换用：--series 24.10 --ipk "$IPK_PUB" "$IPK_SHA256"
```

把生成文件复制到设备（25.12：`/etc/apk/keys/happy-apk.pem`、`happy-index.pem`、`/etc/apk/repositories.d/happy.list`；24.10：`/etc/opkg/keys/<指纹>`、`/etc/opkg/happy.conf`），刷新并安装：

```sh
apk update && apk add happy          # 25.12，先确认索引验签通过
opkg update && opkg install happy    # 24.10，先确认每项 Signature check passed
```

安装后按首装核对继续（服务默认不启动）。工具用法、设备信息核对与例外见 [OpenWrt 打包文档](packaging/native/openwrt-procd/README.md#为一台设备准备软件源)。

### NAS

NAS 包尚未发布。审核流程见 [NAS 发布配置](docs/nas-release.md)。

## 当前支持范围

旧版兼容单卷部署的首装、升级和备份恢复已在隔离的 Linux Docker Engine 28.5.2 环境验证；这一结果不适用于上文的标准双挂载部署。NAS、OpenWrt 和跨设备兼容性仍待实机验收。网盘功能按平台和权限逐项验证，[网盘支持表](docs/cloud-storage/provider-scope.md) 区分自建环境与正式服务；瑞兽和 MCP 仅覆盖部分操作。
