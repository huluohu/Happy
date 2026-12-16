# 从 Docker Hub 首次安装

用于 **Linux 全新项目**：只拉取已发布镜像，不构建。需要 Docker Engine 28+、Buildx、Compose 2.24.4+ 和 Python 3.11+。在对应版本的完整项目目录中运行。已有实例请看[更新前核对](docker-advanced.md#docker-hub-更新前核对)，持有两份离线 tar 请看[离线首装](docker-prebuilt.md)。

## 准备

- 从可信发布记录复制完整版本号和 **Docker Hub 双架构索引引用**，格式为 `docker.io/命名空间/仓库@sha256:64位小写十六进制`。没有已核准的索引请停止，不用版本标签、单架构摘要或本机 ID 代替。
- 选一个未使用的 Compose 项目名。应用配置和账号保存在 `<项目名>_happy_data` 卷；用户文件另挂已有的**空目录**，属主 `10001:10001`、权限 `0700`。运行安装命令的账号必须能检查该目录；不放宽权限，不复用旧数据目录。
- 在项目和文件盘以外准备自己的私有目录（`0700`），内放三个 `0600` 普通文件：[management-tls.json](native-management-https.md)（证书包含 `localhost` 和匹配私钥）、`management-ca.pem`（可信 CA）、[password-policy.json](password-policy.md#format-and-provenance)（密码策略，不是管理员密码）。
- 在本机终端选用标准本地 Docker 套接字，勿设置 `DOCKER_HOST`、`DOCKER_CONTEXT` 或 `DOCKER_CONFIG`。安装期间独占项目和挂载目录。固定管理端口是 `127.0.0.1:16666`，首装前须可用；核对不会保留该端口。

## 核对并安装

以下是 Bash 命令。先将 `IMAGE` 和 `VERSION` 设为发布记录中的实际值，替换项目名和两个目录。64 位 ARM 将 `amd64` 换成 `arm64`。

```bash
install_happy=(python3 -IB docker/install-hub.py --project happy-home
  --image "${IMAGE:?请填入完整索引引用}" --version "${VERSION:?请填入完整版本号}"
  --arch amd64 --storage-dir /srv/happy-files)
"${install_happy[@]}"
```

上一步只检查本机、项目、挂载及配置，不拉取镜像。通过后在同一终端执行：

```bash
"${install_happy[@]}" --private-dir /your/private --apply
```

安装会核对该发布索引中选定架构的清单；拉取后确认本机镜像是该清单固定的配置摘要（经典存储），或是同一已核准索引且系统与架构一致（containerd 存储），才在镜像内核对文件盘、导入配置和首次建户。核对失败时不进入这些步骤。按提示输入管理员账号、显示名、密码和完整确认编号。密码只在本机隐藏输入。成功后用信任上述 CA 的浏览器打开 <https://localhost:16666> 登录。文件盘已挂载；如需启用文件夹库，另按[文件夹库登记说明](files/owned-folders.md)办理。

此入口只用 `docker-compose.yml` 和 `docker-compose.hub.yml`，不改默认配置。保留项目名、索引引用、架构、路径和私有目录内的安装回执。如果建户和启动后终端断开或未显示完成，但私有目录保留着原安装回执，在同一台主机用原参数只读核对：

```bash
"${install_happy[@]}" --private-dir /your/private --check-owner-status
```

它只核对原安装回执、正在运行的服务、两处挂载及本地账号模式，不会登录、启动、拉取镜像或重新建户。如果没有原回执、服务未运行或核对失败，请保留已创建的卷和当前状态，检查项目和导入结果，不要删卷、重新建户或直接运行默认的 `docker compose up`。两处挂载不等于两块独立物理磁盘。
