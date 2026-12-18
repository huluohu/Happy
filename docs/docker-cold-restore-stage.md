# 冷备份：恢复到新的私有目录

这是 Linux 上的离线恢复步骤。它不连接 Docker，不停止或替换任何现有实例，不修改现有数据卷。

把备份原件和独立保存的 SHA-256 准备好。选择一个自己的实际绝对目录（0700，不能经由符号链接）。执行：

```sh
python3 docker/stage-cold-restore.py /private/backup/happy-volume.ABC123 \
  --sha256 "$EXPECTED_SHA256" --private-parent /private/recovery
```

校验通过后，会在该目录下生成一个全新的 `happy-restore.*` 子目录，保留受支持的 GNU/USTAR 普通文件、目录和文件精确字节。工具只适用于单段 gzip、至多 1 GiB 解压数据、16384 个成员、最多 32 层的 Happy 冷备份，拒绝链接、扩展头、重复或越界路径和缺少普通 `state.json` 的归档。还原按当前操作系统用户持有、目录 0700／文件 0600；不恢复原 UID、权限特殊位或扩展属性。

只有得到 `restore_stage_ready` 才使用输出目录。先在隔离端口上用对应版本 Happy 验证首次登录、原设置、关键内容及审计；不要把它直接覆写到在线实例。运行失败会清理本次生成的临时目录，不触碰旧数据；断电或 SIGKILL 可能留下未完成目录，须视为不可信。完整 Docker Compose 还原仍需资格核验：拷入**独立新命名卷**，按容器运行 UID 10001 验证、启动并登录，再检查实际业务数据。不要把原数据卷拆掉再试。

## 写入独立 Docker 命名卷

先在 Docker 宿主机执行 `tar --version`，确认 PATH 中的 `tar` 是 GNU tar。
写入工具用它生成并校验 GNU 格式的归档；仅有 BusyBox tar 的宿主机不能执行这一流程。
这不是容器内的工具检查，也不影响本页最上方仅用 Python 的离线拆包步骤。

原项目和原卷保持不动。选择本地已有、来源已验证的 Happy 镜像，使用它的不可变 `sha256:…` 镜像 ID（不是标签）；镜像必须声明用户 `10001:10001`。先确认当前 Docker context 是你打算使用的私有测试主机。执行：

```sh
python3 docker/restore-cold-volume.py /private/backup/happy-volume.ABC123 \
  --sha256 "$EXPECTED_SHA256" --private-parent /private/recovery \
  --image "$VERIFIED_IMAGE_ID"
```

工具创建一个全新的随机命名卷。它只用已存在的镜像、无网络辅助容器写入；如果卷非空即拒绝，不以特权或 root 用户运行。随后用另一个只读辅助容器回读，逐条比较目录、文件名、字节数和 SHA-256。看到 `restore_volume_bytes_verified` 才表明这些字节已写入，不代表应用本身通过启动或验收。该步骤会保留独立的私有暂存目录，避免不明确的结果导致数据被清理。若看到 `restore_volume_unverified`，不要挂卷或直接重试；先核对输出中的候选卷和暂存目录，候选卷可能部分写入，工具不会自动删除它。

拿到已验证的新卷名后，先通过 Docker Engine 核对原 Happy 实例，记下原容器的完整 ID（`SOURCE_ID`）与挂在 `/var/lib/happy` 的命名卷（`SOURCE_VOLUME`）。新卷名来自上一步的成功输出；确认它与原卷名不同、试验项目名没被占用、回环端口空闲，再执行。任何核对失败，都不要启动试验实例。

```sh
compose_restore() {
  HAPPY_RESTORE_VOLUME="$VERIFIED_NEW_VOLUME" HAPPY_RESTORE_IMAGE="$VERIFIED_IMAGE_ID" HAPPY_PORT=26666 \
    docker compose -p happy-restore-check --project-directory "$PWD" -f docker/compose/source.yml -f docker/compose/compat/restore.yml "$@"
}
check_mount() {
  python3 docker/verify-restore-mount.py \
    --source-container "$SOURCE_ID" --source-volume "$SOURCE_VOLUME" \
    --restore-container "$RESTORE_ID" --restore-volume "$VERIFIED_NEW_VOLUME" \
    --image "$VERIFIED_IMAGE_ID" --project happy-restore-check --port 26666 --phase "$1"
}
(
  set -eu
  : "${SOURCE_ID:?}" "${SOURCE_VOLUME:?}" "${VERIFIED_NEW_VOLUME:?}" "${VERIFIED_IMAGE_ID:?}"
  [ "$SOURCE_VOLUME" != "$VERIFIED_NEW_VOLUME" ]
  compose_restore create --no-build --pull never happy
  RESTORE_ID=$(compose_restore ps --all --quiet happy)
  check_mount created
  printf 'Restore container ID: %s\n' "$RESTORE_ID"
  docker container start "$RESTORE_ID"
)
```

待健康检查通过后，把启动前打印的完整容器 ID 填入 `RESTORE_ID`，再运行 `check_mount healthy`。工具在两个阶段都只读取 Engine 状态：验证项目、镜像、原卷和新卷；启动后还核对健康及实际发布的回环端口。仅凭两个项目名不同，不能推断实际挂载卷不同。不要在原项目使用恢复覆盖文件，不要自动清理原卷或候选卷。

验收时再用原管理员登录，核对配置、文件和关键功能；重建恢复容器后用新容器 ID 再重复挂载、健康及数据检查。当前仅确认归档校验、跨目录原生恢复、真实 Compose 配置解析，以及使用合成 Engine 响应的挂载核对测试；Docker 数据卷写入、容器恢复启动和升级仍须在有运行时的授权环境验收。

## 已经独立挂载文件库的 Linux 实例

仅适用于已将配置卷挂到 `/var/lib/happy`、将专用文件目录挂到 `/var/lib/happy-storage`，
并已在后者登记文件夹库的实例。默认单卷安装仍用原流程。备份目录应在两个源挂载之外，
只允许操作账号访问（`0700`）。

先正常停止目标实例并确认没有其他容器或主机程序写入任一挂载。用该实例的完整容器 ID 执行：

```sh
python3 docker/cold-storage-pair.py backup --container <完整容器ID> --private-parent /安全备份目录
```

保留返回路径内的两份归档、清单以及输出的清单 SHA-256。请将清单摘要与归档分开保管，
不要混用不同批次的归档。文件目录只能包含该文件夹库。本流程应用归档的解压限额为 1 GiB，
文件归档为 8 GiB；超限会拒绝，不能把部分输出当成可用备份。

恢复前先暂存到新的私有目录，不覆盖原实例：

```sh
python3 docker/cold-storage-pair.py stage --pair /安全备份目录/本次备份 \
  --manifest-sha256 <备份时记录的摘要> --private-parent /安全暂存目录
```

暂存成功后，从输出的 JSON 读取 `path`，将这个绝对路径设为 `STAGED_PAIR`。
不要手工拼接其他备份批次的目录，也不要先覆盖任何现有目录。标准文件夹库在导入前执行：

```sh
python3 docker/cold-storage-pair.py verify-staged --pair /安全备份目录/本次备份 \
  --manifest-sha256 "$EXPECTED_PAIR_SHA256" \
  --app-dir "$STAGED_PAIR/app" --media-dir "$STAGED_PAIR/media"
```

`EXPECTED_PAIR_SHA256` 必须是备份时单独保存的摘要。只有命令退出码为 0，且 JSON 的
`status` 为 `restore_pair_readback_verified`、摘要和两个路径均符合预期，才继续分别导入
独立的应用卷与新文件目录。随后从独立实例登录，核对文件名和内容，再决定是否切换。
若为挂载媒体模式（V9），须按下节为上述回读添加可信验证器参数。
暂存和回读均不会创建或启动容器，不修改现有部署，也不迁移已有单卷文件库。

### 使用挂载媒体模式（V9）

如果登记时使用 `mounted-media-v1`，前面的无验证器命令不适用。备份、暂存和暂存后回读
都要加上以下两个参数。路径指向这台 Linux 宿主机上已核对来源、支持 V9 目录检查的
原生 Happy 可执行文件（不是容器内路径）；SHA-256 要从单独信任的清单核对，不能从待恢复归档取得。

参数名是 `--mounted-catalog-verifier` 和 `--mounted-catalog-verifier-sha256`。

暂存成功后，在导入前回读两份目录：

```sh
python3 docker/cold-storage-pair.py verify-staged --pair /安全备份目录/本次备份 \
--manifest-sha256 "$EXPECTED_PAIR_SHA256" \
--app-dir "$STAGED_PAIR/app" --media-dir "$STAGED_PAIR/media" \
--mounted-catalog-verifier "$TRUSTED_NATIVE_HAPPY" \
--mounted-catalog-verifier-sha256 "$TRUSTED_NATIVE_HAPPY_SHA256"
```

V9 目录校验最多接受 64 个媒体项、单个 32 MiB、合计 124 MiB，仍须满足前述归档限额。
这里核对的是成对备份中的已登记内容，不是网页上传、下载接口的单文件上限。
不要对 V9 使用 `--verify-legacy-v8-media-content`，也不要修改登记文件来绕过验证。

尽管暂存和回读可在 Linux 上离线执行，这套成对工具只接受登记文件中媒体路径为
`/var/lib/happy-storage` 的备份。原生 Linux 实例如果登记了不同的实际媒体路径，
这里不能用来迁移它；不要把该路径改成 Docker 路径强行导入。
收到 `restore_pair_readback_verified` 也只说明两个暂存目录与备份一致，
不代表已写入 Docker 命名卷或启动了服务。

### 从 Hub 的 V9 冷备中查找原始文件

原 Hub 升级回执记录了原生检查器摘要、源/目标镜像架构时，可对独立批准的 `intent.json` 和两份归档做离线核对：

```sh
python3 -IB docker/paired-restore-hub.py list-known-files \
  --upgrade-receipt /your/upgrade-receipt --intent-sha256 "$REVIEWED_INTENT_SHA256" \
  --mounted-catalog-verifier "$TRUSTED_NATIVE_HAPPY" \
  --mounted-catalog-verifier-sha256 "$TRUSTED_NATIVE_HAPPY_SHA256" \
  --name '原来的文件名'
```

使用原升级固定的同一架构、同一摘要的 Linux 原生检查器，放在备份和数据根之外；旧回执如果没有架构记录，则不会猜测或按 V8 读取。只列出已验证、未删除的文件名、文件 ID 和内容摘要，不访问 Docker、不解包或输出文件内容。此查询不导入或启动实例。

### V9：恢复到新的 Docker Hub 实例

以下步骤只适用于**同时具备这些 V9 恢复命令的已核准版本**。在宿主机使用与目标原生程序、目标镜像同一提交的源码目录运行脚本；仅拉取镜像不会提供宿主机操作脚本。确认原升级回执包含 V9 和同架构的镜像证据；`--mounted-catalog-verifier` 使用**原回执**固定的原生检查器，`--native-verifier` 则使用已核准**目标提交**的同架构原生程序和独立摘要，二者不能混用。镜像须是原回执选定、已在本地核验过的 Docker Hub 摘要。

使用全新的项目、未使用的管理端口和网段。应用命名卷与空的文件目录必须落在**两个不同的 ext4 或 XFS 文件系统设备**；文件目录属主为 `10001:10001`、权限为 `0700`，两处数据根不得重叠或包含子挂载。须能在宿主机核对本地 rootful Docker 的实际卷、挂载和容器；不要用 rootless、远程 Docker 或转发套接字代替。执行时独占所选项目与数据根；原项目之外不要有使用持久挂载的其他容器。在独立的 `0700` 私有目录准备新的 `management-tls.json`、`management-ca.pem` 和 `password-policy.json`。保留原实例及原挂载，不覆盖或转换旧备份。

先按上节获取要验收的原文件 ID 和 SHA-256。填写原升级批准摘要、镜像和两把检查器的实际值。在 Bash 中只建立参数，不会启动服务：

```bash
v9_args=(
  --upgrade-receipt /your/upgrade-receipt --intent-sha256 "$REVIEWED_INTENT_SHA256"
  --image "$REVIEWED_NEW_IMAGE" --version "$REVIEWED_NEW_VERSION" --commit "$REVIEWED_NEW_COMMIT" --arch amd64
  --project happy-restored --storage-dir /srv/happy-restored-files --private-dir /your/restore-private
  --native-verifier /trusted/target/happy --native-verifier-sha256 "$REVIEWED_NATIVE_SHA256"
  --mounted-catalog-verifier "$TRUSTED_NATIVE_HAPPY" --mounted-catalog-verifier-sha256 "$TRUSTED_NATIVE_HAPPY_SHA256"
  --port 18666 --subnet 172.30.93.0/24 --file-id "$KNOWN_FILE_ID" --file-sha256 "$KNOWN_FILE_SHA256"
)
v9_restore() { python3 -IBS docker/paired-restore-hub.py "${v9_args[@]}" "$@"; }
```

ARM64 改用 `--arch arm64`。以下命令**逐条执行**，把上一步确认返回的摘要分别填入 `IMPORT_SHA`、`READY_SHA`、`ACTIVATION_SHA`。不要把未确认的阶段记录当成凭据。

| 阶段 | 命令 | 成功后的状态 |
| --- | --- | --- |
| 导入 | `v9_restore --apply-mounted-import-only` | 私有终端核对原管理员；写入新双盘并读回，返回 `importCompletionSHA256`；Happy 未启动。 |
| 原生校验 | `v9_restore --prepare-mounted-readiness --import-completion-sha256 "$IMPORT_SHA"` | 只运行隔离校验助手，确认新状态锁和原文件库；返回 `readyCompletionSHA256`；Happy 未启动。 |
| 激活准备 | `v9_restore --prepare-mounted-activation --ready-completion-sha256 "$READY_SHA"` | 只移除已确认退出的校验助手，不移除卷；返回 `activationCompletionSHA256`；Happy 未启动。 |
| 显式启动 | `v9_restore --start-mounted-activation --ready-completion-sha256 "$READY_SHA" --activation-completion-sha256 "$ACTIVATION_SHA"` | 只启动已核对的原恢复容器一次，核对健康、挂载及登记；尚未用原管理员登录。 |
| 登录验收 | `v9_restore --verify-mounted-activation-login --ready-completion-sha256 "$READY_SHA" --activation-completion-sha256 "$ACTIVATION_SHA"` | 在私有终端输入原管理员密码；使用新 CA 连接本机 HTTPS，经 Happy API 下载原文件并核对摘要，随后注销这次验收会话。 |

如果只丢了**已经完成的导入**的输出，可用 `v9_restore --check-mounted-import-completion` 只读找回摘要；它不会补写缺失记录、重新导入或启动。其他阶段中断或未确认时，保留两套数据及全部私有回执，**不要重试、手工启动或删除卷**。

## 从 Hub 升级冷备恢复到新实例（V8）

仅支持有原升级 `intent.json`、标准 V8 文件夹库及一项已知文件的受限恢复，不是原地回滚。保留原项目及原挂载，程序不会停止或替换原实例。存在已设置的业务服务、未结束任务或未知应用文件时会拒绝，不会带着未核验的设置启动副本。

选用升级记录中的已核准目标镜像。镜像必须支持成对恢复，且已在同一受信的 Linux Engine 本地可用。另从可信发布清单核对同一提交、同一架构的 Linux 原生 Happy 可执行文件及独立 SHA-256。程序先用它离线核对新密码策略、TLS 和原管理员，再创建容器并写入两处新数据目录。选择从未使用的新项目、空的独立文件目录（`10001:10001`、`0700`）、另一个回环管理端口及不重叠的私有网段。在独立的 `0700` 私有目录准备新的 localhost TLS 证书及私钥、新 CA 和密码策略。执行期间须独占 Docker 与所选路径；除原项目外，不得有其他使用持久挂载的容器。恢复命令须能从宿主机核对实际卷路径；新的文件目录须位于 ext4 或 XFS，不能使用 tmpfs。其他路径的隔离检查仍可识别 tmpfs 的挂载坐标。两处数据根内不支持再挂载子卷。不应为通过核对而放宽目录权限。

从独立可信记录取得事先核对的原升级意图 SHA-256，勿对待恢复目录临时算一个摘要就当成批准。若不知道原文件 ID，可以在私有终端按原文件名从**已核验的原冷备**查询：

```sh
python3 -IB docker/paired-restore-hub.py list-known-files \
  --upgrade-receipt /your/upgrade-receipt --intent-sha256 "$REVIEWED_INTENT_SHA256" \
  --name '升级前确认过的文件名'
```

省略 `--name` 可列出全部受支持的未删除文件。这里只输出文件名、`fileId` 和 `sha256`，不会解包文件、访问 Docker 或读取账号密码。选中确实认识的原文件，把 `fileId` 和 `sha256` 填入下面的 `KNOWN_FILE_ID` 和 `KNOWN_FILE_SHA256`；不要随意选一条来代替原文件。若另有原文件的独立摘要，也核对它是否一致。再运行只读预检：

```sh
python3 -IB docker/paired-restore-hub.py \
  --upgrade-receipt /your/upgrade-receipt --intent-sha256 "$REVIEWED_INTENT_SHA256" \
  --image "$REVIEWED_NEW_IMAGE" --version "$REVIEWED_NEW_VERSION" --commit "$REVIEWED_NEW_COMMIT" --arch amd64 \
  --project happy-restored --storage-dir /srv/happy-restored-files --private-dir /your/restore-private \
  --native-verifier /trusted/happy --native-verifier-sha256 "$REVIEWED_NATIVE_SHA256" \
  --port 18666 --subnet 172.30.93.0/24 --file-id "$KNOWN_FILE_ID" --file-sha256 "$KNOWN_FILE_SHA256" \
  --check-new-restore
```

预检只核对已批准的备份、恢复范围、新 TLS 与密码策略、目标镜像、空目录、端口以及其他容器是否占用持久挂载，不创建卷、不导入文件、不启动服务或写入回执。收到 `isolated_restore_preflight_checked` 后，如果决定恢复，在私有终端使用**相同参数**，仅把 `--check-new-restore` 换成 `--apply-new-restore`。这是一次新的授权，程序会重新核对，不凭预检输出继续。预检没有验证原管理员密码，也不保证后续容器能启动。

ARM64 使用 `--arch arm64`。程序会提示输入原管理员账号密码；旧 TLS、会话、API 及设备授权不随实例启用；恢复后的本地账号仍使用各自原有密码。收到 `isolated_restore_healthy` 后，用独立浏览器配置访问输出的回环地址，信任**新 CA**，以原管理员登录并下载已知文件核对 SHA-256。只有本次命令成功退出并输出该状态，才表示通过了最后一次核对。磁盘上的观察回执仅保留核对记录、阻止重试，不代表恢复成功。程序核对了账号模式和独立文件盘中的原文件字节，并未代替网页登录及下载。中断或报错后保留所有回执及两套数据，**不要重试、手工启动或删除卷**。
