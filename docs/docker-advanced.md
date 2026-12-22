# Docker 升级、独立文件盘与镜像分发

全新安装：[单文件首装](docker-hub-install.md#单文件首装) · [源码单卷](docker.md) · [预构建镜像](docker-prebuilt.md) · [独立文件盘](#独立文件目录可选仍用这份-compose)。

用根目录 `compose.yaml` [单文件首装](docker-hub-install.md#单文件首装)的实例按版本标签更新：把 `HAPPY_IMAGE` 设为新版本标签并保留原来的 `HAPPY_STORAGE_DIR`，先 `docker compose pull`，再用同一个标签 `docker compose up -d`；初始化步骤只核对目录和权限，账号、证书和文件库保持不变。下文的摘要核对工具只适用于按索引摘要首装的实例。

## Docker Hub 更新前核对

[按索引摘要首装](docker-hub-install.md#按索引摘要首装高级用法)的实例用的是仓库索引引用，不是项目标签或本地镜像 ID。**不要**用下方本地升级命令、改标签或直接执行 `compose up`。旧升级器要求原容器的镜像引用与项目标签或本地 ID 一致；失联核对还需要已停机并完成成对冷备后生成的升级记录，不能用首装回执代替。

如果同一 Linux 本地 Engine 已有新旧两版镜像，且原容器仍健康运行，可在新版项目目录中核对两套证据。保留首装的私有目录、原始 TLS 和 CA 文件、安装回执，以及原项目名和文件目录。按可信发布记录分别填入同一仓库的完整 `docker.io/命名空间/仓库@sha256:…` 双架构索引、版本号（如 `v1.2.3`）和 40 位提交号。新版本必须更高。ARM64 将 `amd64` 换成 `arm64`。

```bash
python3 -IB docker/review-hub-update.py \
  --source-container "${SOURCE_ID:?原容器完整 ID}" --project happy-home \
  --storage-dir /srv/happy-files --private-dir /your/private --arch amd64 \
  --source "${OLD_IMAGE:?}" "${OLD_VERSION:?}" "${OLD_COMMIT:?}" \
  --target "${NEW_IMAGE:?}" "${NEW_VERSION:?}" "${NEW_COMMIT:?}"
```

核对期间请独占项目。工具通过 Buildx 读取 Hub 的索引和当前架构清单，在原容器内只读检查双挂载根与证书指纹，前后核对项目、网络、卷代次、本地镜像和 Compose 配置。不会拉取镜像、停机、备份或重建。传统镜像存储要求本机镜像 ID 与对应架构的配置摘要一致。使用 containerd 镜像存储时，本机镜像 ID 可以是索引摘要；工具须核对该索引、当前架构的清单及其配置描述符，并确认原容器记录的清单一致。它不会重新计算本机解包后的配置摘要。缺少这些证据，或首装后挂载身份、证书等发生变化时，请保留原实例运行，不要改镜像标签或换挂载来绕过核对。

`hub_references_match_only` **只说明两套引用与现场观测相符**。未验证这两版的配置迁移、文件库兼容及成对恢复；没有升级授权，也没有 `--apply`。

### Docker Hub 双挂载升级

仅限上述首装方式、已登记管理员及独立文件盘、两版镜像均已在本地的 Linux 实例。先暂停写入，独占项目，准备与两个挂载分离的绝对路径备份目录（本人所有、权限 `0700`，可容纳完整双备份）。保留首装私有目录和所有回执。用相同参数预检：

```sh
python3 -IB docker/upgrade-hub.py \
  --source-container "${SOURCE_ID:?}" --project happy-home \
  --storage-dir /srv/happy-files --private-dir /your/private --arch amd64 \
  --source "${OLD_IMAGE:?}" "${OLD_VERSION:?}" "${OLD_COMMIT:?}" \
  --target "${NEW_IMAGE:?}" "${NEW_VERSION:?}" "${NEW_COMMIT:?}" \
  --private-parent /your/backup
```

启用了挂载媒体目录的 V9 文件库还须按下文追加同一套 `--mounted-catalog-verifier` 和 SHA256 参数。预检不检查数据兼容。只有在隔离副本上独立验证过这两个版本之间的恢复及兼容性后，才在上面的命令末尾加 `--apply`。工具重新核对旧版和新版，确认原管理员已登记，再停机，校验应用卷与文件盘的成对冷备并打印恢复记录目录，最后用新索引原地替换容器。不构建、不拉取、不改标签。

`hub_upgrade_healthy` 表示健康检查、挂载根、登记信息、原 TLS 和管理员登记状态通过；私有目录会另存按新索引命名的下次升级回执。**还需本人用原管理员登录并打开升级前的已知文件**，确认后再恢复写入。如中断或没有成功回执，保留原始数据、两版镜像、备份和记录，不要重试或自动回滚。拿到记录目录时用 `python3 -IB docker/upgrade-storage-local.py --inspect-recovery "$RECEIPT"` 只读核对；按下文可附加 `--check-running-roots`。启动过的新版本可能已经写入，不能直接切回旧镜像。

若升级命令没有返回，在上述 `--inspect-recovery` 加 `--check-running-roots TARGET_ID IMAGE_ID`
时，可再加 `--check-hub-successor /绝对路径/原管理员私有目录 amd64`（ARM 用 `arm64`）。
仅当当前健康容器仍使用原两处挂载，管理员登记和原 TLS 均有效，且文件库登记与已校验的成对冷备一致、下一次升级回执已经保存时，结果才附有
`hubSuccessorVerified: true`。如果没有稳定可见的下一跳回执，但同一运行容器、新镜像、原双盘、原 TLS 和原文件库登记仍能核对，结果可单独附有
`hubRunningInstallationVerified: true`。它不表示已生成下一跳回执，也不是登录、下载、重试、回滚或下次升级的授权。两个字段均未出现，不说明回执是否写入。
此检查不会补写回执、登录或检查用户文件。

## 本地升级

从新目录升级时，不要直接执行 `docker compose up`，否则目录名可能被当成新项目名。用
现有容器的完整 ID 和已下载或构建的本地镜像 ID 先预检：

```sh
python3 docker/upgrade-local.py --source-container <原容器完整ID> --image sha256:<新镜像ID>
```

不指定 `--project` 时，从原容器识别项目名、管理端口和数据卷。不加 `--apply` 不会停止原容器或备份。
预检只核对部署结构，不会验证新镜像能否读取现有数据。`upgrade_plan_verified` 不代表数据兼容；
不要只凭这个输出加 `--apply`。先在独立数据卷上验证这两个确切版本之间的恢复和兼容性；
没有验证结果时，保留原容器运行。恢复或核对已启动的新容器时，按预检记录显式指定原项目名和端口。

已有可信的离线镜像？先读[本地镜像安装助手](../docker/install-local.py)的 `--help`；不要用源码构建流程替换现有部署。NAS、OpenWrt 和 Docker Desktop 不在本指南的验收范围内。[查看管理台实拍](../README.md)


## 独立文件目录（可选，仍用这份 Compose）

使用预构建镜像时，按本节准备目录和证书后，先[核对并加载归档](docker-prebuilt.md)，按下文「用已加载的本地镜像启动」完成双挂载核对后才能导入私有输入。
这是源码或已有离线镜像实例的兼容流程，不是普通 Hub 首装。要给**新文件夹库**使用独立文件盘，先准备已存在的专用目录；
目录归容器运行账号 `10001:10001` 所有，权限为 `0700`。在同一 Compose 目录的 `.env` 配置：

```dotenv
COMPOSE_FILE=docker/compose/source.yml
HAPPY_COMPOSE_MODE=happy-storage-template
HAPPY_STORAGE_DIR=/实际磁盘上的专用目录
```

配置、账号和数据库继续保存在原 `happy_data` 卷，文件只写入映射到
`/var/lib/happy-storage` 的目录。目录缺失时 Compose 不会替你创建。
默认专用网络为 `172.30.92.0/24`，只有与现有网络冲突时才用 `HAPPY_STORAGE_SUBNET`
显式选择另一段私有网段。管理端仍只发布到主机回环地址。

首次启用此模式时，保持服务停止；仅源码安装先执行 `docker compose --project-directory "$PWD" build`。将签给 `localhost` 的管理证书和私钥以 JSON
（字段 `certificatePEM`、`privateKeyPEM`，最多 96 KiB）保存为 `management-tls.json`，
将对应可信 CA 保存为 `management-ca.pem`（最多 1 MiB）。在主机的私有目录中准备两份文件，
权限均为 `0600`。**预构建镜像不要执行下面的导入循环**，请改走[离线首装](docker-prebuilt.md)。源码安装将下面的 `/your/private` 换成该目录，不要把私钥放入项目或用户文件盘：

```sh
(
  set +x
  receiver=$(cat docker/receive-private-file.sh) || exit 1
  for name in management-tls.json management-ca.pem; do
    file="/your/private/$name"
    expected=$(sha256sum < "$file") || exit 1
    docker compose --project-directory "$PWD" run --rm --no-deps -T --entrypoint /bin/sh happy \
      -c "$receiver" -- "$name" "${expected%% *}" < "$file" || exit 1
  done
)
```

每次从同一主机文件计算 SHA-256，容器核对收到的完整字节后才在应用数据卷中创建文件，
不会覆盖旧文件。两份文件分别导入，不是成对原子操作；
如有报错，保持停机，先核实已导入的文件，只单独补齐缺失项。成功导入不代表证书已通过验证。
管理端入口为
`https://localhost:16666`（或同一 `HAPPY_PORT`），先确保浏览器信任所选 CA。
详细格式见[管理端 HTTPS](native-management-https.md)。

首次管理员只执行[初始化](docker.md#首次管理员初始化)里的两条 `run` 命令，暂不启动，登记文件库前保持服务停止。把现有所有者的
`owner-input.json`（最多 4096 字节，权限 `0600`）放在主机私有目录。
下例把 64 个小写十六进制摘要字符和原文件紧接着送入标准输入，不加分隔符。
摘要只检查传输完整性，不替代账号验证。若应用卷中已存在同名输入，导入会拒绝，
请停下核实，不要切换到覆盖模式。

```sh
(
  set +x
  receiver=$(cat docker/receive-private-file.sh) || exit 1
  test -n "$receiver" || exit 1
  unset expected
  file=/your/private/owner-input.json
  expected=$(sha256sum < "$file") || exit 1
  { printf '%s' "${expected%% *}" && cat "$file"; } |
    docker compose --project-directory "$PWD" run --rm --no-deps -T --entrypoint /bin/sh happy \
      -c "$receiver" -- owner-input.json --sha256-stdin || exit 1
  docker compose --project-directory "$PWD" run --rm --no-deps -it happy folders-enroll \
    --data=/var/lib/happy --media-root=/var/lib/happy-storage \
    --owner-input=/var/lib/happy/owner-input.json
)
```

输入文件的格式和一次性确认见[文件夹库](files/owned-folders.md)，完成后清理临时输入。
重启并登录后，使用管理台的「文件」页。无需为上传、下载或后续功能另加 Compose 文件。

此方式不迁移原有文件库。已有实例切换前先备份并沿用原项目名与数据卷；
已登记的旧文件库仍留在原路径。该模式使用[两处数据成对备份与恢复](docker-cold-restore-stage.md#已经独立挂载文件库的-linux-实例)，
不要用旧的单卷离线安装或升级助手操作已启用该模式的实例。

### 已登记独立文件库的本地镜像升级

使用 Linux 主机本地 Docker、上面这份 Compose 的标准项目镜像，以及一个与两处数据目录分开的
私有备份目录（权限 `0700`）。先从 `docker compose --project-directory "$PWD" ps --quiet happy` 取得原实例，再用
`docker container inspect --format '{{.Id}}' <容器ID>` 取得完整 ID。不要先覆盖目前的
`<项目名>-happy:latest`；将新镜像预先放在另一个本地标签下。

```sh
python3 docker/upgrade-storage-local.py --source-container <原容器完整ID> \
  --image sha256:<新镜像完整ID> --private-parent <备份目录绝对路径>
```

**已登记挂载媒体（V9）**：标准镜像和预构建镜像升级都要给预检、`--apply` 和
`--inspect-recovery` 各自追加同一组参数：

```sh
--mounted-catalog-verifier "$TRUSTED_NATIVE_HAPPY" \
--mounted-catalog-verifier-sha256 "$TRUSTED_NATIVE_HAPPY_SHA256"
```

选择支持[挂载媒体目录校验](docker-cold-restore-stage.md#使用挂载媒体模式v9)的 Linux 原生 Happy，
用独立可信清单核准其 SHA-256。使用无符号链接、无硬链接别名的绝对路径，放在应用卷、文件目录和
整个私有备份目录之外。工具在停机前核对指定文件和摘要，不运行它；备份和后续核对 V9 目录时
会重新核验程序再调用它。恢复检查需要另行提供匹配原记录的摘要，不从备份选取程序。
预检只读核对正在运行的原实例的文件库登记。已登记 V9 但缺少任一参数，或无法核对登记时，工具拒绝继续，
不会为此停止原实例。普通文件库不需添加这组参数；停机后的归档仍会独立核验。

**预构建镜像双挂载**：如果首次安装使用下文的 `pin-docker-native.py`，保留原来的
`SOURCE_PIN`。用另行核准的新版清单、提交号和同架构镜像 ID，按[离线首装第 1 步](docker-prebuilt.md)在新版目录用原项目名生成另一份覆盖文件，记作
`TARGET_PIN`，只核对配置，不执行 `up`。两个文件都用绝对路径，放在两处挂载之外，
不要覆盖或改写。用原来的两个 `-f` 查原实例，再运行：

```sh
python3 docker/upgrade-storage-local.py --source-container "$SOURCE_ID" \
  --image "$NEW_IMAGE_ID" --private-parent "$PRIVATE_BACKUP_DIR" \
  --source-pin "$SOURCE_PIN" --target-pin "$TARGET_PIN"
```

该模式只接受两份标准覆盖文件和已加载的完整镜像 ID，不改任何标签。成功升级后，日常命令
改用 `--project-directory "$PWD" -f docker/compose/source.yml -f "$TARGET_PIN"`，保留旧镜像、旧覆盖文件和备份。
脚本只比对本地覆盖文件、镜像与部署，不代替两版发行清单的独立核验。

不加 `--apply` 只核对部署结构，不会停止原容器或备份。即使输出 `storage_upgrade_ready`，
也未验证新镜像能否读取原配置或文件库。不要只凭这个输出加 `--apply`。先在独立的应用数据卷和
用户文件目录中验证这两个确切版本之间的成对恢复和兼容性；没有验证结果时，保留原容器运行。

预检只信任原容器和实际挂载，不读取当前目录的 `.env`；
与当前实例冲突的 `HAPPY_*` 部署变量会被拒绝。实际升级时，`--apply` 会停止原容器、验证成对备份
并用新镜像重建服务。请先停止会写入任一挂载的其他容器，并暂停宿主机或 NAS 上写入这两处目录的同步、复制
和定时任务，直到验收结束。停止 Happy 不会停止外部写入；两处数据是依次归档的。
项目名、HTTPS 地址和两处数据目录保持不变。
操作期间不要同时修改镜像标签、目录挂载或执行其他 Compose 命令。结束后用原管理员登录，
核对已有规则和文件。若操作中断，先检查实际容器和已输出的备份位置，不要盲目重试或执行
`down -v`；可按[成对备份与恢复](docker-cold-restore-stage.md#已经独立挂载文件库的-linux-实例)
在独立目录验证恢复。

如果希望在归档开始前的只读检查明确报错时恢复原容器，可预先在升级命令中加
`--resume-on-backup-refusal`。仅在重新核对原容器和挂载均未变时才会尝试恢复；
归档、清理或校验阶段失败时不会自动启动。升级仍以失败结束，不会继续换镜像。

若已输出恢复记录，可用 `python3 docker/upgrade-storage-local.py --inspect-recovery <记录目录>`
核对备份和实际容器状态。此命令只查看，不会启动、停止或修改容器。
记录目录取自 `storage_upgrade_backup_verified` 输出的 `receipt`，不是存放两份归档的 `path`。
若缺少目标启动记录，目标状态仍是 `storage_recovery_state_unknown`。新记录如另有
`sourceObservation.status=exited_same_epoch`，表示两次检查都观察到 `sourceObservation.container`
所指的原容器仍为同一次正常停机，挂载与记录相符。旧记录缺少停机时间时不会推断。
这不证明其他容器从未启动、数据未变或可以重试、回滚。
即使核对结果显示目标尚未启动，这也不是直接覆盖原数据目录的许可。若新容器已启动过，
或无法确认它有没有启动，不要在原数据目录上直接换回旧镜像。请用该记录绑定的成对备份，
把旧版恢复到新数据卷和新文件目录，核对能登录且规则、文件都在，再决定是否切回。
回退只恢复升级前的备份，不会带回升级后的新文件或设置改动。切回前先单独保全这些变更，
不要直接覆盖旧版恢复目录。

### 升级启动后丢失结果：核对两个挂载根目录

如果启动命令中断，先用上面的 `--inspect-recovery` 查看。默认检查不在容器里执行命令。
`storage_recovery_target_has_run` 只说明目标启动过，不代表现在健康或仍在使用原数据。
`storage_recovery_target_not_started` 仅表示核对时未见启动；
`storage_recovery_state_unknown` 表示无法判断。即使退出码为 0，也要读取状态。

只有 **v2 升级记录** 同时保留了应用卷和文件目录的设备号与 inode。
若目标已在运行，先从原项目独立核准目标容器完整 ID（`TARGET_ID`）及目标镜像完整
`sha256:…` ID（`IMAGE_ID`），不要使用短 ID、标签或直接照抄待核对的记录。
将 `RECEIPT` 设为备份成功输出中的 `receipt` 绝对路径，然后运行：

```sh
python3 docker/upgrade-storage-local.py --inspect-recovery "$RECEIPT" \
  --check-running-roots "$TARGET_ID" "$IMAGE_ID"
```

V9 还须追加升级时的 `--mounted-catalog-verifier` 和 `--mounted-catalog-verifier-sha256`。
此命令核对成对备份、启动记录与目标身份，在健康的目标容器内以配置的非 root 用户
执行两次固定的 `/usr/bin/stat`，只比较 `/var/lib/happy` 和 `/var/lib/happy-storage`
的根目录身份。它不会启动、停止或重建容器，不改标签、挂载或数据。

只有退出码为 0、`container` 与目标 ID 相同、`status=storage_recovery_target_has_run`
且 `liveRoots.status=both_roots_observed`，才表示在 `liveRoots.startedAt` 所示的同一次运行中，
两次观察的两个根目录都与升级前相符。这不证明文件内容未变、账号能登录或允许回滚。
v1 记录仍可做默认检查，但不能用于此核对。缺少启动记录、摘要不符、挂载变化、
检查期间重启或超时都会使显式核对失败。此时保留记录、成对备份和两处数据，不重放启动命令。

## 按同一版本的 Linux 原生程序分发 Docker 镜像

兼容模板上的 `docker compose --project-directory "$PWD" -f docker/compose/source.yml build` 从源码编译。若需让镜像里的 Happy 与 Linux 发行包逐字一致，
请在**干净的同一份 Git 检出**中完成 `sh scripts/package.sh "$VERSION"` 后，保留
`bin/packages` 下的原生程序和构建记录。使用已配置的 Buildx，在仓库根目录运行：

```sh
python3 -B scripts/build-docker-native.py --version "$VERSION" \
  --revision "$(git rev-parse HEAD)" --repository huluohu/Happy
```

此入口分别将 Linux amd64、arm64 的原生程序封入对应的镜像，不重编 Happy，不加载镜像或推送仓库。
构建仍需取得固定版本的基础镜像和 FRP。输出目录为 `bin/packages/happy-docker-$VERSION/`，
其中的 `happy-linux-amd64.tar` 和 `happy-linux-arm64.tar` 仅在两者都核对通过并生成
`docker-pair.json` 后才可作为一对使用。已有目录不会被覆盖。清单核对的是程序字节、架构及默认启动配置，
不表示镜像已试运行或正式发布。

### 在另一台 Linux 构建机封装同一对原生程序

如果原生构建机没有 Buildx，可在**同一仓库、同一提交的干净检出**中封装。原机先完成
`sh scripts/package.sh --linux-only "$VERSION"`。只把下面四个普通文件按原相对路径复制到新构建机，
不要编辑记录里的原机路径，也不要复制覆盖目标上的现有文件：

- `bin/packages/happy-$VERSION-linux-amd64/happy` 与 `bin/packages/happy-$VERSION-linux-arm64/happy`
- `bin/packages/native-evidence/happy-$VERSION/amd64-product.json` 与同目录的 `arm64-product.json`

分别从独立核准的发布记录取得两份 **product.json** 的 SHA-256，按 amd64、arm64 排列。
这不是压缩包或程序的摘要。新机需要 Git、Buildx、对应架构的构建能力和固定基础镜像及 FRP 来源。
将 `.go-version` 指定的 Go 安装在新机并确保 `PATH` 中的 `go` 就是这一版本。
移机封装只用本机 Go 离线读取程序元数据，不自动下载工具链；这不限制 Buildx 获取基础镜像或 FRP。运行：

```sh
python3 -IB scripts/build-docker-native.py --version "$VERSION" \
  --revision "$SOURCE_COMMIT" --repository huluohu/Happy \
  --transferred-products "$AMD64_RECORD_SHA256,$ARM64_RECORD_SHA256"
```

只检查移机输入时，在上面的命令末尾加 `--preflight-only`，不要加 `--oci-layout`。
此时无需 Docker 或 Buildx，也不生成镜像、输出目录或发布清单。要同时核对 FRP，
可再加 `--frp-archives /绝对路径`，目录中应有只读的官方
`frp_0.72.0_linux_amd64.tar.gz` 和 `frp_0.72.0_linux_arm64.tar.gz`。
`transferred-inputs-only` 只表示本次输入核对通过；`frpChecked: false` 表示没有检查 FRP。
预检不确认基础镜像或构建机可用。实际封装时移除 `--preflight-only`，保留相同的输入参数；
脚本会重新核对，不接受预检结果代替原件。

两份记录必须携带相同的前端输入摘要，旧版无该字段的记录不能跨机使用。脚本只读取本机的
程序和记录，重新核对二进制内容、架构、构建元数据和源码身份，不重新编译 Happy。
核对失败不发布本次目录。生成归档后仍需按下节检查；不会自动加载、启动或推送镜像。

### 只有 Linux 便携包和原始记录时

若没有保留两份裸程序，可改用同一提交的两份 Linux 便携包。把原名
`happy-$VERSION-linux-amd64.tar.gz` 和 `happy-$VERSION-linux-arm64.tar.gz`
放在 `bin/packages/` 下；仍需上节两份未经改写的 `product.json`，不要在原路径混放裸程序。
分别取得两份归档和两份记录的独立核准摘要，不要把原生服务安装包当作便携包。

```sh
python3 -IB scripts/build-docker-native.py --version "$VERSION" \
  --revision "$SOURCE_COMMIT" --repository huluohu/Happy \
  --transferred-products "$AMD64_RECORD_SHA256,$ARM64_RECORD_SHA256" \
  --portable-archives "$AMD64_PORTABLE_SHA256,$ARM64_PORTABLE_SHA256" --preflight-only
```

核对期间只把归档中的指定程序和原始记录暂存到 `bin/packages/` 内的私有临时目录，
不执行程序，也不展开其它文件。每份压缩包上限 96 MiB，展开的 tar 上限 128 MiB，
程序上限 64 MiB。检查通过仅表示输入相符，并不验证便携包的所有附属文件。
实际封装时去掉 `--preflight-only`；也可按上节指定 `--frp-archives`。

### 加载前核对无标签归档

在同一目录放好 `docker-pair.json` 和两份原名 tar，`PAIR_DIR` 用绝对路径。用独立核准的清单 SHA-256、完整提交号和目标架构（`amd64` 或 `arm64`）离线检查：

```sh
python3 -IB scripts/pin-docker-native.py --inspect-before-load \
  --pair "$PAIR_DIR/docker-pair.json" --pair-sha256 "$APPROVED_PAIR_SHA256" \
  --revision "$SOURCE_COMMIT" --repository huluohu/Happy --arch "$ARCH"
```

两份归档都通过后，输出所选的文件名 `archive`、摘要 `archiveSHA256` 和预期镜像 ID `imageID`。
请按[首装页](docker-prebuilt.md)加载并核对完整 ID。这条命令不连接 Docker、不写覆盖文件，也不证明镜像已加载或可以运行。

**可选：同时核对 Linux 原生包里的主程序。** 如果另外收到了同版本的两份 Linux ABI1 原生包，
分别从可信发布记录取得两份原生归档的 SHA-256，使用原始文件名和规范绝对路径。不要使用便携包
或从待检查文件本身生成核准摘要。运行下面的命令代替上面的基本检查：

```sh
python3 -IB scripts/pin-docker-native.py --inspect-before-load \
  --pair "$PAIR_DIR/docker-pair.json" --pair-sha256 "$APPROVED_PAIR_SHA256" \
  --revision "$SOURCE_COMMIT" --repository huluohu/Happy --arch "$ARCH" \
  --linux-amd64 "$NATIVE_DIR/happy-native-$VERSION-linux-amd64.tar.gz" "$APPROVED_AMD64_SHA256" \
  --linux-arm64 "$NATIVE_DIR/happy-native-$VERSION-linux-arm64.tar.gz" "$APPROVED_ARM64_SHA256"
```

即使只准备加载一种架构，也会核对两份原生归档、提交、源码树、发布标识、架构，以及两包内
`happy` 和 `happy-native` 的摘要、执行权限与清单。只有两种架构的 `happy` 都与对应镜像内的
程序逐字一致，才会额外输出 `nativePrograms`。辅助程序只在原生包内核对，不要求镜像携带它。
普通检查不会输出该字段。这不证明构建过程相同、签名有效或程序已运行。

### 用已加载的本地镜像启动，不构建、不拉取

全新安装先按[预构建镜像首装](docker-prebuilt.md)核对、加载、检查完整 ID 并生成覆盖文件。
单卷就在该页完成。已登记双挂载请用[本地镜像升级](#已登记独立文件库的本地镜像升级)的双覆盖文件方式，不要直接执行 `up`。

**双挂载新装**：保持原 Bash 和首装页中的 `PROJECT`、`PIN`、`IMAGE_ID`、`ARCH`、归档及核准信息不变。
覆盖文件不会覆盖已有文件。若已生成本次核准的覆盖文件，沿用原路径，不要重复创建。
生成覆盖文件不代表本机已有镜像。若加载回执丢失，先用下方的 `happy_split_prepare` 只读核对。
它向选定的本地引擎按完整 ID 查询镜像，核对系统、
架构、用户和入口，再核对归档、配置与目录。成功只说明当前可见，无法区分原来已有还是本次导入。
未找到或读回不明确时请停止，不自动重载、拉取或换用同名标签。旧的无架构 `probe` 仅供规划；
首次导入和后续步骤请使用下方新版函数，沿用原先独立核准的镜像与架构。

在导入 TLS、密码策略、登记管理员或文件库**之前**，在 Bash 中定义下面的命令。
把 `APPROVED_ARCHIVE_SHA256` 设为加载前核准的所选架构归档摘要，`EXPECTED_STORAGE_DIR`
独立填写原定文件目录的规范绝对路径（不要从渲染结果复制）。项目名最多 59 个字符；
`HAPPY_PORT` 必须是 1024–65535 的十进制整数，不加前导零。管理网段用完整落在
`10.0.0.0/8`、`172.16.0.0/12` 或 `192.168.0.0/16` 内的规范 IPv4 网络地址和前缀长度。

**下面只定义命令并进行只读核对。请在当前 Bash 直接执行，勿在子 Shell 或管道里运行。**

```bash
_happy_split_checked() (
  set +x
  set -o pipefail
  phase=$1
  shift
  case "$phase" in
    probe) session= ;;
    first) session=${happy_split_session:?尚未核准本次新装} ;;
    reconcile) session=${proof:?缺少首次导入回执} ;;
    next) session=${happy_split_completed:?尚未完成首次导入} ;;
    *) exit 1 ;;
  esac
  verify_target() {
    python3 -IB docker/check-fresh-storage.py "$PROJECT" "$phase" "$session" \
      "$EXPECTED_STORAGE_DIR" "$IMAGE_ID" "$APPROVED_PAIR_SHA256" "$ARCH" </dev/null
  }
  checked=$(verify_target) || exit 1
  compose=(docker --host "${checked%% *}" compose -p "$PROJECT" --project-directory "$PWD" -f docker/compose/source.yml -f "$PIN")
  "${compose[@]}" config --format json </dev/null |
    python3 -IB scripts/pin-docker-native.py --pair "$PAIR_DIR/docker-pair.json" \
      --pair-sha256 "$APPROVED_PAIR_SHA256" --revision "$SOURCE_COMMIT" \
      --repository huluohu/Happy --arch "$ARCH" --image "$IMAGE_ID" \
      --archive-sha256 "$APPROVED_ARCHIVE_SHA256" --check-output "$PIN" \
      --fresh-storage-project "$PROJECT" --storage-dir "$EXPECTED_STORAGE_DIR" || exit 1
  if [[ $phase == next ]]; then
    checker=$(cat docker/inspect-initial-tls.sh) && [[ -n $checker ]] || exit 1
    check=verify-next
    for arg in "$@"; do
      case "$arg" in
        password-policy.json) check=verify-policy ;;
        initialize-interactive|*-identity-action=initialize-interactive) check=verify-owner ;;
      esac
    done
    "${compose[@]}" run --rm --no-deps -T --entrypoint /bin/sh happy -c "$checker" \
      -- "$check" "${happy_split_roots[@]}" </dev/null || exit 1
  fi
  current=$(verify_target) || exit 1
  [[ "$current" == "$checked" ]] || exit 1
  if [ "$#" -gt 0 ]; then "${compose[@]}" "$@"; else printf '%s\n' "$checked"; fi
)
happy_split_prepare() {
  unset happy_split_session happy_split_completed happy_split_roots
  happy_split_session=$(_happy_split_checked probe)
}
happy_split() {
  [[ -n ${happy_split_session:-} && ${happy_split_completed:-} == "$happy_split_session "* ]] || return 1
  _happy_split_checked next "$@"
}
happy_split_initial_tls() {
  local receiver expected proof checker app media
  unset happy_split_completed happy_split_roots
  [[ $# == 1 && -n ${happy_split_session:-} ]] || return 1
  receiver=$(cat docker/receive-private-file.sh) && [[ -n $receiver ]] || return 1
  expected=$(python3 -IB docker/initial-ca-receipt.py preflight "$1/.happy-initial-ca-$PROJECT.json" </dev/null) || return 1
  checker=$(cat docker/inspect-initial-tls.sh) && [[ -n $checker ]] || return 1
  media=${happy_split_session##* }; media=${media#*:}
  app=$(_happy_split_checked first run --rm --no-deps -T --entrypoint /bin/sh happy \
    -c "$checker"$'\n'"$receiver" -- management-tls.json "${expected%% *}" '' '' "$media" \
    < "$1/management-tls.json") || return 1
  [[ $app =~ ^[0-9]+:[0-9]+$ ]] || return 1
  proof=$(python3 -IB docker/check-fresh-storage.py "$PROJECT" record "$happy_split_session" \
    "$EXPECTED_STORAGE_DIR" "$IMAGE_ID" "$APPROVED_PAIR_SHA256" "$ARCH" </dev/null) || return 1
  _happy_split_ca save "$1" "$proof" "$expected" "$app"
}
_happy_split_ca() {
  local dir="$2" proof="$3" tls ca checker receiver state stamp saved
  local media
  unset happy_split_completed happy_split_roots
  checker=$(cat docker/inspect-initial-tls.sh) && [[ -n $checker ]] || return 1
  receiver=$(cat docker/receive-private-file.sh) && [[ -n $receiver ]] || return 1
  local path="$dir/.happy-initial-ca-$PROJECT.json" expected=${4-}
  if [[ $1 == read ]]; then
    expected=$(python3 -IB docker/initial-ca-receipt.py inputs "$path" </dev/null) || return 1
  fi
  tls=${expected%% *}; ca=${expected#* }
  local -a run=(run --rm --no-deps -T --entrypoint /bin/sh happy -c)
  local -a binding=("$PROJECT" "$IMAGE_ID" "$APPROVED_PAIR_SHA256" "$EXPECTED_STORAGE_DIR" "$tls" "$ca")
  if [[ $1 == save ]]; then
    media=${proof% *}; media=${media##* }; media=${media#*:}
    state=$(_happy_split_checked reconcile "${run[@]}" "$checker" -- inspect "$tls" "$ca" "$5" "$media" </dev/null) || return 1
    [[ $state == "missing "* ]] || return 1
    saved=$(python3 -IB docker/initial-ca-receipt.py save "$path" "$proof" "${state#* }" "${binding[@]}") || return 1
  else
    saved=$(python3 -IB docker/initial-ca-receipt.py read "$path" '' '' "${binding[@]}") || return 1
  fi
  proof=${saved% *}; stamp=${saved##* }
  media=${proof% *}; media=${media##* }; media=${media#*:}
  state=$(_happy_split_checked reconcile "${run[@]}" "$checker" -- inspect "$tls" "$ca" "" "$media" </dev/null) || return 1
  if [[ $state == "missing $stamp" ]]; then
    _happy_split_checked reconcile "${run[@]}" "$checker"$'\n'"$receiver" -- complete "$tls" "$ca" "$stamp" "$media" \
      < "$dir/management-ca.pem" || return 1
    state=$(_happy_split_checked reconcile "${run[@]}" "$checker" -- inspect "$tls" "$ca" "" "$media" </dev/null) || return 1
  fi
  [[ $state == "present $stamp" ]] || return 1
  happy_split_session=${proof% *}
  happy_split_roots=("$tls" "$ca" "$stamp" "$media")
  happy_split_completed=$proof
}
happy_split_resume_ca() {
  unset happy_split_session happy_split_completed happy_split_roots
  [[ $# == 1 ]] && _happy_split_ca read "$1" ''
}
set +x
set +a
happy_split_prepare
```

**仅当上一步成功、确认要继续新装时**，在同一 Bash 中替换下方目录并执行。此步会导入管理端证书、私钥和 CA。

```bash
happy_split_initial_tls /your/private
```

首份写入前还会检查私有目录（规范绝对路径、0700）、回执名未占用和两份当前用户的 0600 普通文件。
请勿设置 `DOCKER_HOST`
或 `DOCKER_CONTEXT`。当前 Bash 保留本次核准的本地端点、引擎标识、项目名及首次成功导入后的卷创建时间，不要导出或手动填写。
按上文顺序从 `management-tls.json` 开始，首次导入前必须没有同名应用卷或项目容器
（包括已停容器）。后续命令要求同一引擎、同一项目和首步创建的普通本地应用卷。
同一次初始化还会核对镜像、归档对、文件目录的挂载与目录身份。每次后续命令前会用同一镜像启动非特权临时容器，
只读核对两个目录、TLS 与 CA；导入密码策略、交互建号前还会核对应用卷内是否仅有前序文件。
旧版回执、缺少目录证据、改用另一目录或已有部分账号状态时请停下核实，不要删除数据重试。
这些检查不能证明两块物理盘独立。核对与执行不是原子操作；安装期间请独占该项目，不要并行创建、删除或替换容器和卷。
重开终端、部分导入或已有实例不能按新装继续。停下核对原项目和备份；不得为通过检查删卷或重新初始化。
续装会运行临时容器。卷内复核首份 TLS 的摘要、inode、大小和状态变更时间，并拒绝额外文件。
检查容器列表、挂载卷与提交文件之间没有引擎事务锁。若有其他进程可能同时启动实例、
变更或替换卷，请勿使用本流程；检查结果不能排除并发启动或删除后同名重建。
仅当首份 TLS 已成功、第二份 CA 结果不明且原私有目录（权限 0700）保有自动创建的
`.happy-initial-ca-项目名.json` 时，允许专门续装 CA。保持原项目、端点、镜像、目录及两份输入不变，
重新定义以上函数，**跳过最后一行新装命令**，单独执行 `happy_split_resume_ca /your/private`。
它先查本地回执、项目和卷占用、首份文件身份与内容；仅缺 CA 才独占补写，再读回两份摘要。
若原 CA 已一致则只核对，不重复写。返回成功仅说明输入匹配，不代表 TLS 可用或管理员已登记。
无回执、其他文件、已有关联容器、输入或挂载变化均停止。不要手改回执。
已登记实例升级请按上文的双挂载升级步骤操作。
失败请停止并检查，不能据此确认宿主机目录权限、证书、盘符身份或服务已就绪。
保持同一 Bash、项目目录、环境和文件不变。不要再执行上文的 TLS 导入循环。按上文的顺序，把后续双挂载初始化中
每条 `docker compose` 换成 `happy_split`，保留其余参数、管道和重定向。
每条命令均先核对再执行；任何一步失败都不要继续。登记文件库前保持停机。完成准备后启动：

```bash
# 双挂载
happy_split up -d --wait --no-build --pull never happy
```

### 同时导出双架构 OCI 目录

如需将两种架构交给支持 OCI Image Layout 的本地工具，在首次导出时改用下列命令。
原生输入也可来自同一提交的 `sh scripts/package.sh --linux-only "$VERSION"`。
仅此选项要求 Linux 主机、Python ctypes，以及支持 `renameat2(RENAME_NOREPLACE)`
的 libc、内核和输出文件系统。不支持时拒绝导出，不降级为可能覆盖已有目录的普通重命名。

```sh
python3 -B scripts/build-docker-native.py --version "$VERSION" \
  --revision "$(git rev-parse HEAD)" --repository huluohu/Happy --oci-layout
```

该模式使用同一次构建的两份 Docker 归档，不额外编译或推送。输出目录中除了原有归档与
`docker-pair.json`，还会出现 `oci/` 和 `oci-receipt.json`。将整个 `oci/` 目录交给支持
该格式的工具，不要把 `index.json` 当成 `docker load` 的输入。索引按 Linux amd64、arm64
列出两个镜像，保留各自的配置与原始层字节；内容相同的层只存一次。请为归档和 OCI 副本
预留空间。两种架构均核对后才发布目录，不能复用已占用的输出目录。

收据中的 `indexDigest` 是本地 `oci/index.json` 的 SHA-256，不是签名、单架构镜像 ID
或远程仓库已发布的凭据。导出不带运行中的应用配置或用户文件，不会改动 Compose 挂载。

### 不启动 Docker 引擎的原生打包

已有同一提交的 Linux amd64、arm64 原始程序及构建记录时，可在另一台 Linux
构建机离线组装双架构 OCI。准备钉住的 Debian 索引、两套清单和配置，及以裸
SHA-256 命名的对应压缩层。另准备已核对的 Go 工具链证书与许可证
（`ca-certificates.crt`、`LICENSE`、`copyright`）和官方 FRP 两架构归档。
仅使用经独立核对的输入；输入不符时不要换成未审核的基础镜像或归档。

```sh
python3 -IB scripts/build-docker-native-oci.py \
  --source "$SOURCE" --native-version "$VERSION" --revision "$REV" --tree "$TREE" \
  --amd64-product-sha256 "$AMD64_PROGRAM_SHA" --amd64-record-sha256 "$AMD64_RECORD_SHA" \
  --arm64-product-sha256 "$ARM64_PROGRAM_SHA" --arm64-record-sha256 "$ARM64_RECORD_SHA" \
  --base-metadata "$BASE_METADATA" --base-blobs "$BASE_BLOBS" \
  --toolchain-assets "$TOOLCHAIN_ASSETS" --frp-archives "$FRP_ARCHIVES" --output "$OCI"
```

`$BASE_METADATA` 需要 `debian-index.json` 和两架构的
`debian-<arch>-manifest.json`、`debian-<arch>-config.json`。原源码检出须干净，且
保有两个原始程序及构建记录。`$OCI` 和下面的 `$TRANSFER` 都须是未占用的绝对路径，
父目录私有（权限 0700）。它们分别一次发布，不能覆盖已有目录。

需要按架构加载时，先用组装后独立核对的 OCI 索引摘要及两架构运行时层 Diff ID，
导出两份无标签归档。索引参数用裸 SHA-256，Diff ID 参数保留 `sha256:` 前缀。

```sh
python3 -IB scripts/export-docker-native-oci-transfer.py \
  --layout "$OCI" --recipe "$SOURCE/Dockerfile" --base-metadata "$BASE_METADATA" \
  --revision "$REV" --tree "$TREE" --index-sha256 "$OCI_INDEX_SHA" \
  --amd64-product-sha256 "$AMD64_PROGRAM_SHA" --amd64-runtime-diff-id "$AMD64_RUNTIME_DIFF" \
  --arm64-product-sha256 "$ARM64_PROGRAM_SHA" --arm64-runtime-diff-id "$ARM64_RUNTIME_DIFF" \
  --output "$TRANSFER"
```

输出是 `happy-linux-amd64.tar`、`happy-linux-arm64.tar`、`docker-pair.json` 和
`engine-free-provenance.json`。将它们与独立获得的 pair SHA 一起交给上文的加载前检查。
只加载目标架构的归档，随后核对本地镜像 ID，再使用单独的 Compose 覆盖文件。归档不携带标签，
不用把已有标签改名；若目标引擎找不到核准的镜像 ID，先停止，不要改用同名标签。
本流程不改默认 Compose 或挂载、不调用 BuildKit，也不证明目标 Docker 引擎已接受或运行镜像。
