# Linux Compose 网盘：显式本机 HTTPS 试装配置

默认 Compose 不变。本配置只用于同一 Linux 主机的专用 Happy 项目，管理端口仍绑定 127.0.0.1。生产试装需要 Docker Engine 28 或更新且已安装安全补丁；旧引擎仅限隔离验证。不要把其他容器加入 Happy 专用管理网络，不要把管理口转发给公网或共享局域网。

1. 先按默认 Compose 完成首位管理员登记、备份、升级或恢复，再停下该默认项目（不删数据卷）。默认升级和启动恢复工具仍核对单数据卷。已切到 HTTPS 配置的项目，可用后面的冷备入口先备份。保留备份和原镜像以便回退。
2. 在数据卷和项目目录之外新建专用 HAPPY_REGIONAL_INPUT 绝对目录，提前配置成容器运行用户（默认 UID 10001）所有、权限 0700。放入仅容器用户可读的 management-tls.json（0600，[格式说明](../native-management-https.md)）及只含公开 CA 的 ca.pem。证书必须覆盖 localhost。为各网盘单独放入 0600 的官方应用密钥文件；容器侧变量只指向 /run/happy-cloud/ 下对应文件，不写密钥文本。恢复时另行准备这些私有输入，不把它们复制进 Happy 数据卷。
3. 选择不与宿主及其他容器重叠的私有 HAPPY_REGIONAL_MANAGEMENT_CIDR，用同一项目名和 HAPPY_PORT 继续。保留首装或恢复生成的固定镜像／卷配置。仅针对已获核准的旧区域配置：从根目录将 docker/compose/compat/regional-https.yml 叠加到 docker/compose/source.yml；所有 Compose 命令显式指定 --project-directory "$PWD"，先执行 docker compose config -q，再 docker compose up -d --no-build --wait。不要使用删除数据卷的参数。只在受信任本机打开 https://localhost:<端口>。切换前处理旧 Compose 网络，不能沿用与配置不匹配的子网。
4. 未配置的平台保持关闭。单独核对各平台是否允许为这套程序登记 HTTPS 回调。Google Picker、百度和 Dropbox 各需官方应用配置。此配置不启用 Dropbox 写入、OneDrive 原生配置或后台同步，也不是网盘真账号验收。

离线试装包的验收以随包《Compose-验收范围.md》为准，不能代替真实网盘账号、NAS 或 OpenWrt 的验证。


## 网盘连接期间做冷备

如果已经启用这套 HTTPS 配置，保留当前项目名和含 HTTPS 配置的完整 COMPOSE_FILE。先执行：

    sh docker/cold-backup.sh --regional-https --check

核对项目和卷后，去掉 --check 生成备份。默认让原实例保持停止；若原实例正在健康运行，显式追加 --resume-after-backup 才会复启同一实例。只允许 Happy 数据卷及这套配置的一个只读输入目录。备份实际读取停止容器的 /var/lib/happy，**不复制** HTTPS 证书、云盘应用密钥配置或运行中的网盘授权。恢复到新卷时，外部证书与应用密钥要独立配置；网盘需要重新授权。冷备本身不会在供应商端撤销授权。

镜像升级仍按默认单卷路径进行，不用此模式绕开升级核对。恢复先用现有工具校验归档并填入新卷；启用 HTTPS 之前，应核对恢复出的账号、配置和新项目身份。

## 将网盘文件导入 Compose 的本机文件库

支持带本节功能的 Linux x86-64 原生镜像封装版。默认 Compose 和现有挂载不变。首先
按前文启用 HTTPS，并核对当前项目、原管理员及数据卷。先备份，再停服务，不删容器或卷。
此操作建立独立的空文件库，不搬运已有文件。准备一个短时私密的 `folders-owner.json`，
放在当前已有的只读输入目录，0600、容器 UID 所有，JSON 只含本机管理员的 `username`
和 `password`，不要把密码写进命令行或环境变量。

用同一项目名和 `COMPOSE_FILE`，在本机终端运行 `sh docker/enroll-regional-files.sh --check`
核对实际停止实例的镜像及挂载；去掉 `--check`，人工核对并键入终端显示的计划编号。
成功后立即删除临时文件，再启动原项目。容器没有新增目录挂载，登记容器不连网络。
浏览器在 HTTPS 管理页授权后，即可把百度网盘的普通文件导入已登记本机目录；
Google 导入另需在原有配置中启用 Picker 并明确选择文件。百度同机回环授权只在 Linux
原生程序，不可用此 Compose 配置把回调转发到容器。导入只在 Happy 本机新建，不改网盘。

归档会保留已成功导入的本机文件和文件库登记，不保留网盘授权或任何输入目录的密钥。
恢复需在新卷验证账号与文件内容，网盘需主动重新授权。
