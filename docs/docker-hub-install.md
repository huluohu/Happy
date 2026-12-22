# 从 Docker Hub 首次安装

两种方式都只拉取已发布镜像，不构建，都在对应版本的完整项目目录中运行。已有实例请看[更新前核对](docker-advanced.md#docker-hub-更新前核对)，持有两份离线 tar 请看[离线首装](docker-prebuilt.md)。

- **单文件首装（v0.1.4 起，推荐）**：只需一个专用的空文件目录和根目录的 `compose.yaml`，在浏览器里完成管理员首设和文件库登记。见下一节。
- **[按索引摘要首装（高级用法）](#按索引摘要首装高级用法)**：安装器按已核准的索引摘要拉取镜像，导入自己准备的证书和密码策略，并生成安装回执。

## 单文件首装

需要 Docker Engine 和 Compose v2（本文在 Compose v5.5.0 上验证），不需要 Python。

### 准备

- 选一个专用的**空目录**放用户文件，例如 `/srv/happy-files`。它应当单独挂载（一块盘或一个分区），不要与系统盘、应用数据或其他服务共用。目录属于谁都可以：启动前的初始化步骤会把它交给容器内的运行账号（`10001:10001`，`0700`）。目录里已经有任何文件或子目录时，服务会拒绝启动，不会覆盖。
- 固定管理端口是 `127.0.0.1:16666`，首装前须可用；被占用时设置 `HAPPY_PORT` 换一个 1024–65535 的端口。若提示管理网段 `172.30.92.0/24` 冲突，用 `HAPPY_STORAGE_SUBNET` 换一个不与其他 Docker 网络重叠的 RFC 1918 网段。
- 在项目根目录（`compose.yaml` 所在处）执行命令，选用标准本地 Docker 套接字，勿设置 `DOCKER_HOST`、`DOCKER_CONTEXT`。安装期间独占文件目录。

### 启动并完成首设

以下是 Bash 命令。默认镜像为 `fooololo/happy:v0.1.4`，可用 `HAPPY_IMAGE` 换成同一仓库的其他版本标签。

```bash
HAPPY_STORAGE_DIR=/srv/happy-files docker compose up -d
docker compose logs happy | grep "setup code"
```

第一条命令先运行一次性的初始化（生成 `localhost` 证书、密码策略和设置码，核对文件目录），再启动服务并等待它健康。此时服务处于**首设模式**，管理台尚未开放。第二条命令的输出里有一行设置码。

用浏览器打开 <https://localhost:16666>，按提示输入设置码，再填管理员用户名、显示名和密码（15 到 128 个字符）。只有能读这台主机容器日志的人才拿得到设置码，不要把它发给别人。提交后服务自行重启进入正常模式，随后用新账号登录。文件目录同时登记为文件库，可在「文件 → 浏览文件夹」里直接使用。

浏览器第一次会提示证书不受信任：`localhost` 证书由这台实例自己的 CA 签发，CA 在应用卷的 `/var/lib/happy/management-ca.pem`。可以选择「高级 → 继续」，或把这个 CA 文件导入浏览器或系统的受信任根。不要改用服务器 IP，不要把管理端口转为公网监听。

### 日常维护

- 应用配置和账号保存在 Compose 卷 `<项目名>_happy_data`，用户文件在你指定的目录。`docker compose down`（不加 `-v`）保留两者；`down -v` 删除账号和配置，不删除用户文件。
- 重启后再次 `up` 时，初始化步骤只核对目录和权限，不改已有内容，也不会重建账号或设置码。
- 升级到新版本：保留原来的 `HAPPY_STORAGE_DIR`，先导出镜像标签再拉取和启动（两次命令要用同一个标签，否则 `up` 会回到默认版本）：

  ```bash
  export HAPPY_IMAGE=fooololo/happy:v1.2.3
  HAPPY_STORAGE_DIR=/srv/happy-files docker compose pull
  HAPPY_STORAGE_DIR=/srv/happy-files docker compose up -d
  ```

  升级前先做备份。
- 文件目录里出现无关文件、或被指向含应用数据的目录时，服务拒绝启动。换回原目录后即可继续；不要删掉应用卷来“修复”。

完整验收可在隔离环境执行 `python3 -IB scripts/verify-compose-first-run.py --image <镜像>`，它会新建临时项目走完首设、登录、停止再启动和错盘拒绝，结束后清理。

## 按索引摘要首装（高级用法）

用于 **Linux 全新项目**。需要 Docker Engine 28+、Buildx、Compose 2.24.4+ 和 Python 3.11+。这一方式只用根目录的 `docker-compose.yml`；上面的单文件首装用 `compose.yaml`。两者不要混用在同一个项目上。

### 准备

- 从可信发布记录复制完整版本号和 **Docker Hub 双架构索引引用**，格式为 `docker.io/命名空间/仓库@sha256:64位小写十六进制`。没有已核准的索引请停止，不用版本标签、单架构摘要或本机 ID 代替。
- 选一个未使用的 Compose 项目名。应用配置和账号保存在 `<项目名>_happy_data` 卷；用户文件另挂已有的**空目录**，属主 `10001:10001`、权限 `0700`。运行安装命令的账号必须能检查该目录；不放宽权限，不复用旧数据目录。
- 在项目和文件盘以外准备自己的私有目录（`0700`），内放三个 `0600` 普通文件：[management-tls.json](native-management-https.md)（证书包含 `localhost` 和匹配私钥）、`management-ca.pem`（可信 CA）、[password-policy.json](password-policy.md#format-and-provenance)（密码策略，不是管理员密码）。
- 在本机终端选用标准本地 Docker 套接字，勿设置 `DOCKER_HOST`、`DOCKER_CONTEXT` 或 `DOCKER_CONFIG`。安装期间独占项目和挂载目录。固定管理端口是 `127.0.0.1:16666`，首装前须可用；核对不会保留该端口。 若安装器报告管理网段冲突，表示其他本地 Docker 网络已占用 `172.30.92.0/24` 的全部或部分地址。请先由该网络的管理员处理，或使用不冲突的 Docker 主机；不要删除其他项目的网络。

### 核对并安装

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

安装会核对该发布索引中选定架构的清单；拉取后确认本机镜像是该清单固定的配置摘要（经典存储），或是同一已核准索引且系统与架构一致（containerd 存储），才在镜像内核对文件盘、导入配置和首次建户。在创建应用卷或导入 TLS 前，安装器还会用所选镜像校验密码策略，并验证管理证书能否被指定 CA 信任且匹配 `localhost`。校验失败时先修正对应文件，不会留下 Happy 应用卷或安装回执。按提示输入管理员账号、显示名、密码和完整确认编号。密码只在本机隐藏输入。成功后用信任上述 CA 的浏览器打开 <https://localhost:16666> 登录。文件盘已挂载，但尚未登记文件夹库。如需启用，按下文操作。

标准部署只用根目录的 `docker-compose.yml`，不用叠加文件。管理员、服务与日常配置在 Happy 内管理。旧安装从两份 Compose 生成的项目可用原参数只读核对；不要为切换配置文件而重建容器。保留项目名、索引引用、架构、路径和私有目录内的安装回执。如果建户和启动后终端断开或未显示完成，但私有目录保留着原安装回执，在同一台主机用原参数只读核对：

```bash
"${install_happy[@]}" --private-dir /your/private --check-owner-status
```

它只核对原安装回执、正在运行的服务、两处挂载及本地账号模式，不会登录、启动、拉取镜像或重新建户。

普通 `--apply` 不会生成续启动回执。在支持下述限制的隔离部署上，如需准备只用于首次启动的续启动回执，首次安装时用：

```bash
"${install_happy[@]}" --private-dir /your/private --apply --prepare-first-start-resume
```

这是可选的严格核对；如果镜像或本机无法提供所需的启动前证据，就停止，不降级启动。仅当这次安装明确提示**管理员已登记、尚未尝试启动**（例如登记后管理端口被占用），且保留完整的首装与启动前回执时，释放端口后可用原参数继续：

```bash
"${install_happy[@]}" --private-dir /your/private --resume-first-start
```

这不会重新建户、导入凭据、拉取镜像、删卷或换标签。它只接受原镜像、Compose、两处原挂载、未变更的已登记状态以及没有既有启动意图的项目。核对和启动期间必须独占可信的本地 Docker 操作、项目目录和两个数据根。本入口暂不支持同一 Engine 上仍有其他使用持久挂载的容器（包括已停止的容器），因为仅凭路径无法排除挂载别名；不会替你停止或删除这些容器。续启动先只创建容器，核对并记录完整容器 ID 后，才检查端口并只启动该 ID。若缺少启动前回执、已有容器、曾尝试创建或启动、或无法确认原状态，则停止；即使看到一个停止的容器，也不会自动认领它。此时不要重试、删卷或直接运行默认的 `docker compose up`。若服务已运行，只用上面的 `--check-owner-status`。两处挂载不等于两块独立物理磁盘。

如果续启动已经尝试创建或启动容器、结果不明，可以用原安装参数运行 `--private-dir /your/private --check-first-start-record`。它只读核对回执绑定的容器和 Docker 元数据，如能确认，会报告该容器当时未运行；否则报告未知。两种结果都不是启动成功（退出码非零），不会重新验证挂载内容、TLS 或管理员登录，也不表示未曾尝试启动或现在可以重试。若服务在运行，用 `--check-owner-status` 单独核对。

#### 浏览器不在 Docker 主机上

安装命令仍在 Docker 主机执行。能通过 SSH 登录该主机时，在打开浏览器的电脑上运行下面的命令，把 `USER@DOCKER_HOST` 换成平时用于登录该主机的账号和地址：

```sh
ssh -N -o ExitOnForwardFailure=yes -L localhost:16666:127.0.0.1:16666 USER@DOCKER_HOST
```

保持连接，在浏览器设备上确认并信任本次安装使用的**公开 CA 证书**，然后打开 <https://localhost:16666> 登录。不要改用服务器 IP，不要把管理端口转为公网监听，也不要复制 TLS 私钥。若本机的 16666 端口已经占用，先释放该端口，再启动转发。

### 登记独立文件盘并验收

先用原管理员通过上面的 HTTPS 地址登录确认能看到管理台，然后退出。下面是**新安装、尚未登记文件库**才执行的一次性操作。它不会迁移已有文件。已经登记或曾中断的实例直接做只读核对，不重试建库。

1. 用上述原参数运行 `--check-owner-status`，确认安装回执、账号模式和两处原挂载。独占部署，暂停其他容器及宿主机同步对两处目录的写入。在同一个本地 Docker 上取得原项目唯一的 Happy 容器完整 ID；核对 `com.docker.compose.project`、`com.docker.compose.service=happy`、`.Config.Image` 为原仓库摘要，并确认 `docker inspect` 显示应用卷和原文件盘分别挂到 `/var/lib/happy` 和 `/var/lib/happy-storage`。不同目录不保证是不同物理盘。
2. 按[私有输入要求](files/owned-folders.md)准备一个不在两个数据根下的短期私有目录 `OWNER_DIR`：目录和其中的 `owner.json` 均归容器运行账号 `10001:10001`，权限分别为 `0700` 和 `0600`。文件只含原管理员的 `username` 与 `password`。不要把凭据放进命令行、环境变量或日志。路径必须是绝对路径，不含逗号。若 Docker 使用用户命名空间，还须按其 UID 映射保证容器仍只能由运行账号读取。
3. 停止上一步核准的完整容器 ID，确认其状态为 `exited` 且退出码为 0。保持应用卷和文件盘在线，核对仍是原挂载。然后用同一索引、同一架构和原容器挂载离线运行 Happy 自己的登记工具。下面以 `amd64` 为例：

   ```bash
   docker run --rm --interactive --tty --pull never --platform linux/amd64 \
     --network none --read-only --cap-drop ALL \
     --security-opt no-new-privileges:true --user 10001:10001 --no-healthcheck \
     --volumes-from "${SOURCE_ID:?原容器完整ID}" \
     --mount "type=bind,src=${OWNER_DIR:?短期私有目录},dst=/run/happy-owner,readonly" \
     --entrypoint /usr/local/bin/happy "${IMAGE:?原镜像完整索引引用}" \
     folders-enroll --data=/var/lib/happy --media-root=/var/lib/happy-storage \
     --owner-input=/run/happy-owner/owner.json
   ```

   只有计划明确显示 `mediaRoot=/var/lib/happy-storage`，才输入这一计划的完整确认 ID。确认输出 `{"status":"enrolled"}` 后移除临时私有输入；只启动原容器（`docker container start "$SOURCE_ID"`），不重建或换标签。退出异常或中断时先保持原容器停止，保留两处目录与回执，不重新登记。

4. 用原参数运行 `"${install_happy[@]}" --private-dir /your/private --check-owner-status --check-library-registration`。它只读核对原镜像引用、两处根、TLS 和应用盘中指向文件盘的登记，并报告登记摘要；**不登录、不读取文件，也不重启**。接着用原管理员登录，在「文件 → 浏览文件夹」里上传一个无敏感内容的测试文件并下载，与原文件比较 SHA-256。然后退出，手动重启**同一个**容器，再执行同一只读核对；登记摘要应不变。重新登录并下载同一文件，SHA-256 必须仍一致。不能只凭容器健康或登记摘要判定文件可用。
5. 原盘缺失或路径无效时不要启动、不要让 Docker 创建空目录；路径还在但底层盘已换时，原安装回执的根身份校验应拒绝。挂载只读也不能继续。不要在已有部署上拔盘来测试；只在自己的隔离副本分别验证缺盘、另一空盘和只读盘。正常恢复时接回原盘再核对，不能把替代盘或应用卷登记为文件盘。

以上是操作员验收，不是镜像已用真实账号登录或已在目标机器部署的证明。

## 可选：接入百度网盘的已授权目录

此入口只浏览和下载选定的百度网盘目录，不会开启上传或同步。需要你有权使用的百度目录授权应用，回调必须预先登记为完整的 `http://127.0.0.1:端口/路径`，且端口不能与大喜管理端口相同。没有批准的应用时，不要使用其他应用的密钥。

1. 在 Docker 主机准备两个已经核对过的文件。目录归运行接入助手的本机账号所有，权限 `0700`；两个文件权限均为 `0600`，不在 Happy 的应用卷或文件盘内。应用配置 JSON 只含 `version`（值为 `1`）、`clientId`、`folder`、`callback`。另一个文件只含应用密钥。主机上的 Python 3 接入助手需要和当前镜像同一版本的源码，不要从陌生渠道下载。
2. 用安装记录核对当前容器属于原项目、服务名为 `happy`、镜像仍为安装时选择的仓库摘要。记录完整容器 ID 及 `docker container inspect --format '{{.Image}}'` 显示的完整镜像 ID。核对两个私有文件后，记录各自的 SHA-256。如果浏览器不在 Docker 主机上，先把登记的回调端口通过 SSH 转发到 Docker 主机的 `127.0.0.1`（两端使用同一个登记端口）。不要向局域网或公网发布回调端口。准备好以下命令，但先不运行：
   ```sh
   python3 docker/baidu-directory-enroll.py \
     --container "$SOURCE_ID" --image-id "$IMAGE_ID" --project "$PROJECT" \
     --callback "$REGISTERED_CALLBACK" \
     --profile "$PRIVATE_PROFILE" --profile-sha256 "$PROFILE_SHA256" \
     --key-file "$PRIVATE_APP_KEY_FILE" --key-sha256 "$APP_KEY_SHA256"
   ```
3. 准备齐全后，在「网盘 → 百度网盘」点「接入百度网盘（只读）」，保持页面打开。立即运行上面的命令，助手提示时输入一次性接入码并保持助手运行。接入码两分钟内有效，不要发给他人或放到命令行。
4. 回到大喜在接入码过期前点「确认主机已暂存配置」，检查显示的目录和回调，再开始百度授权。官方授权页返回后，回到原来大喜页面确认连接。只在显示已连接且目录匹配时浏览或下载。若提示结果不明，先刷新查看状态，不要反复提交。

退出管理会话或重启容器后，需要重新接入。本入口不把密钥或授权写入备份，不需要更改 Compose。

### 可选：定时上传与双向同步

只在自己的目录授权应用确实允许写入、且需要同步时选择此模式。接入码不会取得百度授权，也不会把已连接的只读会话升级为写入会话。若已连接，先在百度网盘卡片中断开授权，再点「移除此接入并重选」；无需退出 Happy。仍须明确选择新的接入模式，并重新完成原目录授权。

1. 在 Docker 主机上准备应用卷和文件盘之外的私有目录，归运行助手的账号所有，权限 `0700`。只在目录确实为空时，用与当前镜像同版本、同架构的 Happy 程序运行 `happy baidu-upload-journal --init-new /绝对路径/原始写入记录`，保存输出的 `uploadJournalIdentity` 和 `uploadJournalFingerprint`。后续使用原目录和原值，不要重建标记来替代旧记录。
2. 按只读步骤准备接入命令，在末尾附加 `--sync-journal "$ORIGINAL_JOURNAL" --sync-journal-identity "$JOURNAL_IDENTITY" --sync-journal-fingerprint "$JOURNAL_FINGERPRINT"`。在 Happy 里选「接入百度网盘（同步）」生成接入码，运行助手，在接入码过期前确认暂存。随后通过百度官方页面授权，在 Happy 选择文件夹、方向和定时设置。
3. 同步期间保持助手运行。助手断开后停止新的写入；退出管理员会话或重启容器后，须重新接入和授权，不会自动重放未确认的上传。出现不确定的回执时先核对原任务，不要删除写入记录或重传。
