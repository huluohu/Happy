# 阿里云盘：独立原生隔离写入配置

正常运行不启用。该配置仅在原生 IPv4 环回 HTTPS 上对本机自建测试服务开放。用 `--alipan-write-profile=/absolute/private/alipan-write.json` 单独启用，不能和 `--alipan-read-profile` 一起传入，也不能用只读文件自动取得写权限。Happy 不含正式账号、应用凭据或可用的正式写入地址。

基于[只读配置字段](alipan-native-read.md)另建文件，把 `mode` 指定为 `owned-write-reference`，再加这四项：

- `uploadOrigin`：独立的、只用于片段测试的同机 HTTPS 服务，和 API、二维码、文件服务、管理端使用不同的端口及同一自建根证书。
- `journalDirectory`：独立的原始上传记录目录，权限 0700，放在 Happy 数据目录及配置文件目录之外；不要替换或重新生成已有日志。
- `journalIdentity`：原目录内 `alipan-journal.identity` 文件的 64 位小写十六进制标识。首次演练可生成新的随机标识，以一行保存（权限 0600），不要把实际上传中的记录目录当成新目录。
- `journalFingerprint`：用 `happy alipan-upload-journal --fingerprint <原目录绝对路径>` 产生。该命令不写文件、不启动服务。此值必须固定为原目录计算的值，不能换成备份目录的指纹以恢复写入。

经管理界面登录并由选定的测试账号完成二维码确认后，才能选择文件预览和确认。两向补齐须另外选目录并确认，只新增缺件，不覆盖或删除；原目录、盘和当前账号在各次操作前后核验。独立文件和分片服务不收到管理 Cookie 或网盘访问令牌。结果不明的上传保留记录，重启后核对原文件而非重投，备份副本不重新授予写权限。重新授权不会自动运行旧任务。

### 提交前核对分片

全部分片通过独立上传来源接收后，Happy 用原 `drive_id`、`file_id`、`upload_id` 向隔离 API 分页查询 `listUploadedParts`。每个分片的编号、长度和 ETag 必须与本次 PUT 的回执一一匹配，最后一页明确结束后才发送完成请求。ETag 不是文件内容校验；完成后仍按原文件 ID 下载，对照本地 SHA-256。回执错配、缺页或查询异常时，保留“结果不明”，不提交、不重传；核对只读原文件，不由分片清单重新启用写入。

现有自建测试服务若没有实现这个查询，升级后不会继续提交分片。更新自建服务的测试接口，不要清除原上传日志。复验：`scripts/interop/alipan/owned-part-roster.sh /absolute/path/to/chromium`。

定时双向补齐遇到结果不明的上传会停止，回执列明本轮已核对、不明与未执行的文件，保留之前轮次的累计数量。若要核对，回到原配对目录使用“核对阿里云盘上传结果”；自动任务不代替核对或重传。使用 `scripts/interop/alipan/owned-pair-receipt.sh /absolute/path/to/chromium` 复验停轮、分项回执和已成功文件保留。

隔离复验：`scripts/interop/alipan/owned-write-profile.sh /absolute/path/to/chromium`。原生进程验证：`go test ./cmd/happy -run TestAlipanNativeProfilesActualProcess -count=1`。这只证明 Happy 的隔离流程，未证明正式阿里云盘的创建、分片和发布合同，也未使用真实账号。

## 升级和独立冷恢复

按便携 Linux 的部署方式，停止旧进程，再用新可执行文件启动原数据目录。首次创建管理员走[本机终端](../local-identity.md)，正常升级与恢复不能重新初始化管理员。保持只读和写入配置分开：换可执行文件或恢复数据目录不会自动启用写入模式。

备份停止后的数据目录，配置文件、测试 CA、管理私钥和原上传记录目录保持在数据目录外，分别保管，不合并进数据归档。使用项目的 `docker/stage-cold-restore.py` 在新建私有目录内校验 SHA256 并解包，生成独立数据目录。这一步只校验并解包，不需要 Docker，也不是 Compose 部署。用原管理员登录并检查原目录配对仍在但处于暂停；恢复后不自动授权、不启动旧任务。先在默认或只读模式检查，需要重新进行隔离写入时，使用原上传记录、重新扫码，并明确确认操作。若原记录不可用，不把克隆记录当作替代开通写入。

可用两个分别构建的 Linux 便携版验证首装、升级和目录恢复：
`HAPPY_TEST_ALIPAN_PREVIOUS_EXECUTABLE=/abs/happy-old HAPPY_TEST_ALIPAN_NATIVE_EXECUTABLE=/abs/happy-new go test ./cmd/happy -run '^TestAlipanNativeProfilesActualProcess$' -count=1 -v`。
此验证不覆盖 root/systemd 安装、Docker Compose 或正式云盘。

### 默认间隔验收

`scripts/interop/alipan/owned-default-cadence.sh /abs/chromium` 使用独立自建 HTTPS 服务、临时测试账号和真实 Chromium，按五分钟间隔执行三轮指定子目录同步。第二轮核对双向补齐和文件内容，第三轮验证无变化时不写入；隔离授权到期后再次试读，应在本机被拒，独立冷恢复也不再运行旧任务。通常约 15 分钟；此测试不意味着正式账户可长期、不间断同步。

同步回执显示本次授权窗口的最晚截止时间。若剩余时间不足以开始下一轮，界面保留本次执行结果并提示不会自动续跑。需要继续时，确认当前授权有效、重新选择或使用原已保存配对，再明确启动，不会因浏览目录或后台刷新复活旧任务。

授权结束时，原网页会复查本机状态并显示扫码入口，不需要重开页面；保存的配对保留暂停。重新扫码只更新授权。须浏览到原子目录、选择已保存配对并确认启动才会创建下一次同步。账号不符、同路径替代目录或仅刷新页面都不会启动。已提交但未收到回执的上传先核对原文件，不发起重复写入。

同一真实 Chromium 页面跨两次隔离授权：`scripts/interop/alipan/owned-consecutive-grants.sh /abs/chromium`。该验证使用真实到期事件、缩短的测试授权和本地计时，不代表正式阿里云盘或全天自动同步。

原生隔离运行还会在连接前按用途核对目的地：授权与文件 API、下载、上传分片互不替代，浏览器显示二维码的地址也不能作为 Happy 后端数据地址。服务发来的新地址或跳转不会自动放行。若要评估正式接入，按[正式接入验收表](alipan-official-qualification.md)单独核对，不复用隔离配置。

### 定时上传（只上行）

阿里云盘测试目录另有独立的定时上传任务：只把选定本机目录（或子目录）这一层的文件补到测试目录，每轮最多 4 个、合计 16 MiB。不导入、不覆盖、不删除，远端多出来的文件不参与。立即检查，随后至少间隔 5 分钟，到本次授权窗口到期为止；断开或重启即停止。启动方式与定时双向补齐相同：先选择目录或使用已保存配对，再明确确认。上传结果不明时同样先停轮，再用原回执只读核对，不重传。它与其它定时任务共用一个名额。

验收：与 115 的 `TestRegionalOneWayUploadSchedules` 相同（见 [115-owned-reference.md](115-owned-reference.md)）。
