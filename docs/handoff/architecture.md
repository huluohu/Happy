# 技术方案与代码入口

| 位置 | 职责 |
| --- | --- |
| `cmd/happy/` | 产品入口、平台启动、管理监听、首设、身份和命令行。 |
| `internal/core/`、`internal/server/` | 业务状态、授权和操作边界；HTTP API、页面与会话。UI 在 `web/`。 |
| `internal/` 各协议模块 | 协议实现与运行状态；FRP、SMB、转发、存储、网盘的具体适配不耦合到 Compose。 |
| `Dockerfile`、`docker-compose.yml`、`docker/` | 镜像与启动；根目录 Compose 是唯一正式入口。兼容样例和现场工具不是安装必需的额外服务。 |
| `packaging/native/`、`scripts/` | 系统安装/升级/打包、构建验证、发行与验签工具。 |
| `.github/workflows/` | 普通推送运行 CI；正式发布按版本固化源提交和产物。OpenWrt 软件源与 GitHub Release 需从同一签名产物生成。 |

## 产品数据与部署

应用状态和用户文件各自有独立的目录与挂载。入口要验证实际路径与权限、预防错盘和重复初始化，升级先确认版本兼容及备份，再切换；没有确认的前进状态不得直接回旧版。管理面默认绑定宿主本地地址，远程接入是显式选择；首次管理员认领要证明操作者持有该实例，不能让先访问页面的人接管。可复用已有首设会话、TLS、Origin 与本地文件权限机制。

## 两个待完成的发布技术入口

- **一份 Compose 直启：** 当前版本的根 Compose 仍依赖外置安装步骤、证书、密码策略和若干环境变量。新入口要在容器首次启动时为独立应用卷完成必要初始化、保留现存配置及证书，再在浏览器完成管理员首设；应用目录与文件目录必须分别挂载。不能仅删文档或改一行环境变量。
- **OpenWrt 补发：** `packaging/native/openwrt-procd/release-feed.py` 是现有签名/软件源工具。三对独立的密钥用于 APK 包、APK 索引和 IPK 软件源。私钥只走 GitHub Actions 的 `openwrt-signing` 环境密钥；公开公钥及指纹作为变量。新项目密钥已选定，[配置脚本](../../scripts/setup-openwrt-signing.sh)负责初始化，接手前先确认是否已配置，不重建或替换。补发检查在 `scripts/plan-openwrt-first-append.py`：保持 v0.1.3 现有 Linux 下载不变，校验 OpenWrt 下载与软件源同源、同字节；它不是上传器，发布编排尚未接通。
