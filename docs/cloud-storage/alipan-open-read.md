# 阿里云盘个人版：指定目录只读

此入口默认关闭，独立于 Happy 的阿里云盘自建测试入口。只支持已获准的自有应用和本地管理员 HTTPS；不使用网页私有接口、公共授权中转、云 PDS 或其他应用凭据。

## 在 Happy 内配置官方扫码

使用已获准且支持扫码的自有应用。登录 Happy 的本地管理员 HTTPS 管理台，在「网盘 → 阿里云盘个人版（官方接口）」打开「配置阿里云盘扫码接入」。填写应用 ID、账号 ID、网盘 ID、非根目录的文件夹 ID，以及已核准的 HTTPS 下载来源。核对后保存，再点「扫码授权阿里云盘」，在阿里云盘里确认。保存不请求授权，无需应用密钥、公开回调或修改 Compose。

配置会保留，授权不会保留。要改已连接的目录，先断开，再配置并重新扫码。Happy 只读所选目录；服务商发放的授权范围可能更广。已通过启动环境配置的实例继续优先使用原模式，不会被页面覆盖。

## 保留已有的启动环境配置

1. 在[个人版开放平台](https://www.alipan.com/developer/f)确认应用获准，登记精确 HTTPS 回调：`<Happy 管理地址>/api/cloud-storage/alipan-open/oauth/callback`。管理页和回调须在操作者浏览器可达；若获准部署方式不允许本机地址，不要为了回调对外暴露管理端口。
2. 在私有启动环境里设置下表。Linux 原生版密钥文件权限为 0600，放在 Happy 数据和备份之外；Compose 使用[本机 HTTPS 配置](compose-regional-https.md)，密钥位于私有只读输入挂载内。
3. 登录 Happy 的本地管理员，打开文件管理 → 网盘 → 阿里云盘个人版（官方接口），明确授权后浏览配置目录。可以下载并保存到 Happy；本地同名文件不覆盖。单次下载或导入上限 16 MiB。

| 启动环境变量 | 值 |
| --- | --- |
| `HAPPY_ALIPAN_OPEN_CLIENT_ID` | 获准的自有 AppID |
| `HAPPY_ALIPAN_OPEN_CLIENT_SECRET_FILE` | 应用密钥文件的绝对路径 |
| `HAPPY_ALIPAN_OPEN_ACCOUNT` | 授权必须匹配的账号 ID |
| `HAPPY_ALIPAN_OPEN_DRIVE` | 固定网盘 ID |
| `HAPPY_ALIPAN_OPEN_FOLDER` | 固定文件夹 ID；不允许整个网盘根目录 |
| `HAPPY_ALIPAN_OPEN_DOWNLOAD_ORIGIN` | 已核准的单一 HTTPS 签名下载来源，只填来源，不含路径或查询 |

应用请求 `user:base,file:all:read`，授权并非服务商限定的单文件夹权限。Happy 另查实际授权权限、账号、网盘和文件夹身份；只列该目录当前一层。依次取完各页后复验，发现不同或异常时不显示部分结果。下载只连接已配置的精确来源且不带网盘授权，核对服务商摘要与长度；成功后再生成本地 SHA-256 供浏览器和导入核对。没有稳定快照时，重复核对不能证明两次观察之间没有短暂变动。

授权仅在当前管理会话内有效，最长 30 分钟，不保存或使用刷新令牌。已断开、重启或恢复备份时，必须重新授权才会访问网盘。本模块未开放远端写入、双向同步或后台续期。参见[正式运行验收边界](alipan-official-qualification.md)；自建隔离验收不代表实际服务商审批、签名下载来源或联通通过。

接口依据：[官方 SDK（授权与文件接口）](https://github.com/alibaba/aliyunpan-ios-sdk/tree/main/Sources/AliyunpanSDK/AliyunpanScope)。

浏览目录时，Happy 页面在 `GET /api/cloud-storage/alipan-open/list` 同时附上原目录 `X-Happy-Alipan-Folder` 和原授权标识 `X-Happy-Alipan-Read-Revision`。标识已更换时拒绝该请求，不用新授权查询；不带这两个请求头的旧接口客户端仍是读取当前授权。

断开连接时，向 `/api/cloud-storage/alipan-open/disconnect` 提交原连接状态中的 `folder` 和 `revision`（取自 `officialAlipanReadRevision`）。旧页面缺少标识、目录或授权已变、仍在等待授权时均返回 HTTP 412，不会中断另一个页面的新授权。未收到回执时只查询 Happy 的连接状态，不要重发；若显示等待授权，请回到原授权页面完成操作，或等请求过期后重新检查。

**保存到 Happy：** 旧接口 `POST /api/cloud-storage/alipan-open/import` 无法核对原授权及目标文件库，现返回 HTTP 412（`alipan_import_review_changed`）。请刷新页面，重新选择文件和目录，再确认保存。接口客户端须先以原文件 `selected`、原授权 `review`（`folder` 和 `revision`）和目标目录 `parent` 请求 `import-target`，再把原 `selected`、`review`、返回的 `target` 和对应的 `destination` 连同 `confirm: true` 提交到 `import-reviewed`。若未收到回执，使用原参数（不含 `confirm`）请求 `import-observe`，只读复核原请求已确认保存的本地文件 ID 和实际内容摘要，不访问网盘，也不要重发保存请求。仅保留本次进程最近 32 次成功保存的核对依据，要求原管理会话、授权和目标库仍有效；缺少记录、重启或有其他更改时不认定找到了原件。同名同内容的普通本地上传也不能代替原件。

**定时导入到 Happy：** 在官方个人版网盘卡片内重新确认当前授权，选择本机文件夹，再点「确认启动定时导入」。只读取已配置的官方网盘目录当前一层，每轮最多补齐 8 个可核验文件、合计 32 MiB（单文件 16 MiB），同名原件不变。立刻检查，后续两轮之间至少 5 分钟，最长到当前授权失效或 30 分钟，以较早时间为准。挂载、目录或版本已变则停下核对；断开、到期或重启后不会续期或自动开新任务。重启后先重新授权，再重新选择目录和明确启动。没收到启动回执时先读任务状态，不要重发；停止只适用于显示的那次任务。若定时导入尝试在本机存档但未能确认结果，可从原任务点「只读核对本机文件」。这个动作只核对原授权、原目标文件库和原文件标识，不下载、不重传，不会把候选文件补记为已完成。定时导入不会向阿里云盘写入文件，也不提供双向同步。
