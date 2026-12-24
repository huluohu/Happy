# 大喜 / Happy：QNAP Container Station 3 安装候选

本指南提供可导入的 Compose 配置，不包含镜像，也未通过 QTS 或 QuTS hero 真机验收。平台路径是 Container Station，不是 QPKG。其他 NAS 的 Compose 可加载同一配置，但须在各自设备上验收。

## 生成并识别待装版本

从同一版本源码与可信交付清单取完整提交号、镜像 ID、归档 SHA-256 和架构。64 位 Intel/AMD 选择 `amd64`，64 位 ARM 选择 `arm64`；两种架构的镜像不可互换。不要把 OpenWrt 原生压缩包当 Docker 镜像。验证归档和发布来源的方法见 [Docker 指南](docker.md)。

在解压后的同版本源码目录生成单文件（本地需要 Python 3，不需要 Docker）：

```sh
python3 scripts/render-nas-compose.py --revision "$REVISION" --arch amd64 > happy-qnap.yml
```

命令成功后再使用输出。默认端口 16666；如已占用，显式加 `--port 16667` 并在访问步骤使用相同端口。文件只允许引用本地该版本镜像，不联网拉取，不在 NAS 上重建。生成器不加载镜像，也不能从标签证明镜像身份。

离线安装需要两件独立的材料：上一步生成的 YAML，以及同提交、同架构的 **标准 Docker 镜像归档**。按 [QNAP 官方导入说明](https://www.qnap.com/en-uk/how-to/faq/article/docker-oci-image-import-container-station-invalid-file-format)，选择 `docker image save` 生成的归档（或 Container Station 导出的标准 Docker 归档）；纯 OCI 布局不能直接用。若归档根目录只有 `oci-layout` 和 `index.json` 而没有 `manifest.json`，不要尝试导入。扩展名或存在 `manifest.json` 本身都不能证明归档可信，也不能替代清单校验。拿不到匹配的归档就停在此步，不能仅凭 YAML 安装。

构建方应从已经按实际目标架构验证的本地镜像导出。用同版本源码中的导出工具可一次生成候选 tar 和记录；先确认本地 `happy-private:<完整提交号>` 标签已经指向实测镜像。输出目录必须尚未存在，且父目录是自己拥有、他人不可写的真实目录：

```sh
python3 scripts/export-nas-image.py --revision "$REVISION" --arch amd64 \
  --image-id "$IMAGE_ID" --output "$HOME/happy-qnap-amd64-export"
```

工具默认指定单架构，导出前后核对本地标签和不可变 ID，随后运行归档预检；失败不保留候选目录。只接受当前主机的 Unix socket，不接受 TCP 或 SSH context；如需显式选择，使用其中一个：本机的 `DOCKER_HOST=unix:///…` 或 `DOCKER_CONTEXT`。一次导出始终访问同一 socket。`export.json` 只记录传输类型 `local-unix`，不记录 socket 路径；本机 Unix socket 不代表已核验它是否转发到其他后端。它不构建镜像、不改本地标签、不推送，也不将卷或实例数据打入镜像。旧版导出机仅在确认本地标签只含目标架构时才加 `--legacy-single-platform`。同版本的 ARM64 另导出并使用另一个目录；`export.json` 记录文件、架构、提交、镜像 ID 和归档 SHA-256，它不是签名或设备验收记录。

如需手动导出，若导出主机支持 [Docker API 1.48+ 的 `--platform`](https://docs.docker.com/reference/cli/docker/image/save/#platform)，明确指定目标架构；例如单独导出 x86-64：

```sh
docker image save --platform=linux/amd64 --output happy-image.tar "happy-private:$REVISION"
```

同一标签若在本地包含多种架构，省略 `--platform` 可能把多种架构打入同一个归档。较旧的导出端只能对已确认仅含一个目标架构的本地镜像省略该选项；仍须核对实际归档。该参数只用于导出主机，不要求 NAS 的 Docker 支持它。AMD64 与 ARM64 分开提供归档及 SHA-256，不把同一个 tar 标为两种架构。

在可信的 Linux 或 macOS 工作机，用同版本源码内的预检工具（Python 3.11+）核对归档 SHA-256、Docker 清单中的单一镜像、配置摘要、架构和提交标签，并逐层核对解压后的 SHA-256 是否等于镜像配置的层摘要。
预检支持原始和 gzip 层，不支持 Zstandard 层；单层最多 2 GiB，解压后合计最多 4 GiB，归档文件最多 8 GiB。以下以 amd64 为例，三个变量必须取自独立、可信的交付清单，不能以待校验归档自报的值代替：

```sh
python3 scripts/verify-nas-image.py --archive happy-image.tar \
  --sha256 "$ARCHIVE_SHA256" --image-id "$IMAGE_ID" --revision "$REVISION" --arch amd64
```

此预检只接受未压缩的单镜像 Docker tar，归档可不带标签，或仅带 `happy-private:<完整提交号>`；优先使用不带标签的归档。它在内存中分块读取并校验，不把镜像层解包到磁盘，不加载、不运行镜像，不预判 Docker 实机能否导入。用私有目录保管校验后的文件，不与其他可写进程共享；复制到 NAS 后、导入前再对实际文件核验 SHA-256。如果 NAS 上同名版本标签已存在，导入前先核对，只有标签不存在或已指向完全相同的 ID 才能继续。

上述核对通过后，任选一种方式导入：Container Station 的 **Images → Import**，或在获授权的 NAS 本地终端运行 `docker image load --input happy-image.tar`。导入镜像和创建应用是两个步骤。核对实际镜像 ID 与平台，再用完整提交号加标签。以下为 amd64 举例：

```sh
docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$IMAGE_ID"
docker image tag "$IMAGE_ID" "happy-private:$REVISION"
docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "happy-private:$REVISION"
```

两次均须与清单中的不可变 ID 和 `linux/amd64` 一致，否则不创建应用。ARM64 须核 `linux/arm64`。不要覆盖属于另一镜像的现有版本标签。

## 部署与验收

只在与日常局域网隔离的测试环境试装。Docker Engine 28.0.0 以前，同网段访问
可能越过为宿主回环配置的端口边界，见 [Docker 官方端口说明](https://docs.docker.com/engine/network/port-publishing/)。
本机 `python3 docker/verify-nas-engine.py` 只读核对 Docker 服务端版本，不采用
远程 Docker 环境变量。若返回旧版本、未知版本或查询失败，不在普通局域网试装；
如果厂商另有补丁，须独立核对厂商说明及实际隔离。就算检查通过，也不能当成已验证
NAS 的防火墙和管理口访问边界。以下步骤不应开放公网或附加管理端口。

1. 在 [QNAP Container Station 3 指南](https://www.qnap.com/en-us/how-to/tutorial/article/how-to-use-container-station-3) 的 **Applications → Create** 中，使用一个固定且独立的应用名，把 `happy-qnap.yml` 的内容贴入 YAML 编辑器，先 **Validate**。如版本拒绝某个安全字段，停止，不要删字段强装。不要启用附加 Web 端口。
2. 创建后在 NAS 上确认实际容器的 Compose project 和 service 标签、镜像 ID、运行用户和端口。管理口只在 NAS 的 `127.0.0.1` 发布；应只有到 `/var/lib/happy` 的命名持久卷，`/tmp` 是临时内存盘。不得添加宿主目录或 Docker socket。
3. 要用自己的[密码策略](password-policy.md#format-and-provenance)，保留同一份导入 YAML 和实际 Compose 项目名，从 NAS 终端用 `docker compose -p <项目名> -f happy-qnap.yml` 作为命令前缀，按 [首次管理员初始化](docker.md#首次管理员初始化) 先导入再启动；没有策略文件就直接启动，使用内置规则。每个命令确认针对本项目的 `happy` 服务；既有卷不要重复初始化。管理员在下一步的浏览器里创建，没有临时登录。
4. 通过已有且允许转发的 SSH 通道访问。如使用默认端口，从客户端运行 `ssh -N -L 127.0.0.1:16666:127.0.0.1:16666 user@nas`，在该客户端打开 `http://127.0.0.1:16666`。不把管理口改为公网或全网卡绑定。没有合格管理通道时不应以降低默认防护代替。
5. 记录 NAS 型号、CPU、系统与 Container Station/Compose 版本、镜像 ID、精确配置、实际发布与挂载；验证健康、正式管理员登录、配置读回、重建后保留。升级沿用原应用名和卷；先备份，再在独立测试卷实测恢复、登录和文件字节核对。不要删生产卷、覆盖原卷或强行回退不兼容的 schema。

### 容器启动后的只读检查

在已获授权且本地 Docker CLI 指向目标 NAS 的终端运行下列命令（工作机需要 Python 3）。`CONTAINER_ID` 填启动后 `docker compose ps -q happy` 对应的完整 64 位容器 ID；`PROJECT` 和 `VOLUME` 填原部署记录中确认的项目名和持久卷名，`IMAGE_ID`、`REVISION`、架构取可信交付清单，不从实际容器反填预期值：

```sh
python3 docker/verify-nas-runtime.py --container "$CONTAINER_ID" \
  --project "$PROJECT" --volume "$VOLUME" --image-id "$IMAGE_ID" \
  --revision "$REVISION" --arch amd64 --port 16666
```

本命令只运行 Docker 的容器与镜像查询，不会启动、重配或读取卷内容，也不输出环境变量和健康日志。它核对容器健康状态、镜像、运行用户、卷、默认网络、安全设置及唯一的回环端口。如退出非零，先核查目标与配置差异，不要删减保护项或把管理口开放到局域网。成功输出的 `runtime-inspection-only` 只记录这次查看，不代表实际管理员登录、数据恢复或真机整体验收已经通过；这些仍按上节独立验证。

目前验证了生成器和离线镜像预检，启动后的只读检查仅用模拟的 Docker 查询记录验证，未提供已验证的 QNAP 离线镜像，也未在 QNAP 运行上述步骤。离线导入、首次登录、重建持久性、升级和独立卷恢复须分别留下真实设备证据，不以 YAML 校验或 native Linux 测试替代。

## 从标准 Docker save 归档组装离线试装 ZIP

有通过来源核对的、带精确 Happy 版本标签的单架构标准 Docker 归档后，从该完整提交的干净 Git 检出组装 ZIP。镜像提交号必须与检出一致；旧版本请单独检出该提交，不要混用当前版本的配置和指南。

```sh
python3 -B scripts/package-nas-trial.py --archive happy-image.tar \
  --sha256 "$ARCHIVE_SHA256" --image-id "$IMAGE_ID" \
  --revision "$REVISION" --arch amd64 --output "$HOME/Happy-QNAP-x86_64-Preview.zip"
```

SHA-256、镜像 ID、架构和提交号来自独立验证的构建记录。输出需在操作者拥有且
他人不可写的目录内，不能覆盖现有文件。ZIP 内含原样归档、固定本地镜像的
YAML、中文首装指南、检查工具和逐文件 SHA-256；不会启动 Docker、不拉取镜像，
也不打入任何实际数据卷、账户或密钥。请单独保存 ZIP SHA-256，与收件方校对。
ZIP 面向新测试项目；未通过 QTS/QuTS hero 实机安装、升级或恢复验收前，不作为
生产迁移或备份恢复包。
