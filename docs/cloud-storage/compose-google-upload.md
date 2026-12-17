# Linux Docker Compose：按需开启 Google Drive 手动上传

默认 Compose 和区域 HTTPS 只读配置不获得 Google 上传权限。此页仅说明显式增加的手动上传：管理员选择固定 Picker 文件夹、预览单个文件再确认，Happy 不覆盖可见同名文件，不自动上传、同步或重投状态未知的文件。应用只看得到授权的文件子集，不能证明 Google Drive 全局没有同名文件。

## 只在本机开启

先用已有管理员完成区域 HTTPS 配置，确认使用已修补的 Docker Engine（至少 28.0.0）及其 Compose 插件、Linux 宿主、无其他应用加入专用桥接子网，管理端口只发布到 `127.0.0.1`。勿加入外部代理或公开管理口。Google 应用 ID、固定 Picker 文件夹、浏览器密钥限制及 OAuth 回调仍按区域配置指南，客户端密钥文件仍放在只读私有输入目录。管理员每次新授权须在浏览器中重新确认。

除默认数据卷外，另准备一个仅供本实例使用的目录（本机 ext4、XFS 或 Btrfs，非网络盘），属主 UID 10001、权限 0700。目录不能位于当前项目、Happy 数据目录或密钥输入目录内。用 UID 10001 运行：

```sh
python3 docker/enroll-google-upload-journal.py /private/happy-google-journal YOUR_ID.apps.googleusercontent.com YOUR_FOLDER_ID
```

保存输出绑定值，与原目录一起记录。值不是 Google 凭据，不可用其他目录重新生成该值作为恢复手段。设置 `HAPPY_GOOGLE_DRIVE_COMPOSE_JOURNAL` 为原目录、`HAPPY_GOOGLE_DRIVE_COMPOSE_UPLOAD_BINDING` 为原绑定值。按顺序合并三个 Compose 文件，沿用原项目名：

```sh
export COMPOSE_FILE=docker/compose/source.yml:docker/compose/compat/regional-https.yml:docker/compose/compat/google-upload.yml
docker compose --project-directory "$PWD" config -q
docker compose --project-directory "$PWD" up -d --wait
```

每次只允许一个进程持有原日志。丢失、另建、复制替换、改成只读、改文件夹或换应用 ID 时，不得强行开启写入。先退回区域只读配置。替换、手动编辑或删除记录会丢失判断历史；不要对记录目录做普通文件级回滚或拷贝恢复。宿主或文件系统迁移改变原目录身份时，写入会停用，不能把另一份目录视为等价。修改只读配置和上传配置前先停止原实例，不要并行运行。

## 冷备份与回执

配置仍使用原上传项目的 Compose 文件时，执行 `docker/cold-backup.sh --regional-google-upload`（或先加 `--check`）。只备份 Happy 数据卷，不打包密钥目录、临时 OAuth 授权或上传记录，也不会把日志挂载到备份工具容器。原宿主上的上传记录是额外保留项，不应删除。仅在原项目已经停用并移除容器、已确认原记录仍在时，将原记录接到用已核验新数据卷启动的恢复项目。普通恢复流程可以只用区域只读配置。

如果上传显示结果未知，不要重投，也不要通过改名绕开。先在 Happy 用新授权重新选择同一个文件夹，在上传视图用同一个本地文件选择「核对回执」。Happy 按已保留的文件 ID 读回内容，比对大小和 SHA-256；不再发上传请求。无法验证时继续保留未知状态，或在 Google Drive 自行核对。容量及支持范围以页面为准；上传不等于完成网盘同步。
