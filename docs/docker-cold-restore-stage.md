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
