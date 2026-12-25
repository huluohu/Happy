# 新控制台第四期（文件组）实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 设计文档第 8 节分期的第四期——文件组六个页面迁入新控制台：文件管理、WebDAV、FTP、SMB、Rclone、存储；含访客分享页；旧控制台在 `/legacy/` 照常可用；每页六语言、真浏览器核对。

**Architecture:** 沿用第二、三期的共享地基（通用预览—确认—执行、`useServices`、可排序表格、`AppDialog`/`AppTextarea`/`ChangeReviewDialog`、会话双戳）。页面放 `features/files/`。文件管理的传输（上传/下载）按接口梳理结论处理编码与大小。

**Tech Stack:** 同第三期。

**Spec:** `docs/superpowers/specs/2026-12-23-frontend-redesign-design.md` 第 6 节信息架构（文件组）、第 8 节分期。

## Global Constraints

- 与第三期相同：真浏览器核对每页；六语言键集合一致；每个提交单独可构建、测试通过；提交到 `handoff-execution`，不推送（发布另在收尾任务统一处理）。
- 服务类页面（WebDAV/FTP/SMB/Rclone）的增改走各自的预览—确认—执行或通用合同；payload 保留本页不编辑的 stored 字段。
- 布局三规则继续适用；每页 390 与 900–1300 宽度核对。

## Tasks

**接口梳理结论（2026-12-25，代理核对）**：
- 鉴权两级：`/api/files`、`/api/ftp`、`/api/rclone` 只要会话戳；DAV 写/registry/catalog/sync 族与 `/api/webdav`、`/api/smb-local` 还要所有者戳——控制台的 `request()` 已统一携带双戳，全覆盖。
- 传输全是裸 `application/octet-stream`（无 multipart）：上传的元数据走 base64url 头（`X-Happy-Folder-Upload`/`X-Happy-Folder-Resume`/`X-Happy-DAV-Create`），下载是 POST-JSON → 附件流。`api.ts` 需要补 raw 上传帮手。
- **访客分享页不存在后端**（全库 grep 无 share/guest 端点，旧前端也无此页）——本期不做，如实记录。
- 容量字节是十进制字符串；配额键是大写 `MaxFileBytes/MaxTotalBytes/MaxEntries`；webdav 资源键是大写 `resourceID/subjectID`；FTP config 无 json tag（Go 字段名原样上线）。
- 文件管理 = 三块：私有文件库（`/api/files` 快照 + stage/preview/execute/download）、文件夹库（`/api/files/folders*` 含断点续传与大文件 media-intake）、WebDAV 来源浏览/写入（dav-source 族，含 registry/catalog/write/recovery/sync）。本期先做库与浏览/下载，DAV 写入与同步族按保留并标注推进。

### Task 1: 存储页

`/files/storage`（路由名 `storage`）。`GET /api/storage/capacity`：目标、状态、总/空闲/可用字节（十进制字符串）、只读标记、不支持/不可用的原因；刷新与本地文件对照（旧页的 preflight）。

### Task 2: 文件管理页（私有文件库）

`/files/files`（路由名 `files`）。快照表（active/trash 过滤、搜索、排序）、上传（stage → body → preview publish → execute）、重命名/进纸篓/恢复/发布（通用 preview→execute→receipt）、下载（POST→附件流）、配额限制展示。

**实现说明（2026-12-25，已完成）**：
- 模型 `features/files/vault/model.ts`：快照逐字段解析；暂存=预约（JSON）→裸体上传（`X-Happy-File-Stage` 头）；publish/trash/restore/rename 四种 mutation 走 preview→execute（key 为一次性 `k-` 串）；下载 POST-JSON → octet-stream（`downloadBytes`）。
- **真浏览器发现：全新实例的 `GET /api/files` 答 409 `files_conflict`——库本身还不存在**，必须先走 `/api/files/initialize/{preview,execute}`（version=配置版本）。页面补初始化卡（库标识+摘要→应用），与上传/改名共用复核文案。
- 真浏览器验证：建库（fs-…+摘要复核）→ 上传 212 B 文件经复核 → 列表（名称/大小/指纹/限制行）如实。
- 测试：模型 6（快照解析、暂存裸体与头、mutation 请求体、拒绝码）+ 页面 4（清单与指纹缩短、改名经复核、纸篓、只读）。

### Task 3: 文件夹库

`/files/files` 页内的文件夹库区：树导航（parent=root|d-…）、建目录、改名/移动、文件进/出/恢复、上传与下载、断点续传起步。

**实现说明（2026-12-25，已完成）**：
- 模型 `features/files/folders/model.ts`：清单（version/generation/current/children/items/trash）逐字段解析；建/改名/换位/进纸篓都带乐观并发（version+generation+各 revision）；上传 = base64url 头 + 裸体；下载 POST-JSON → 附件流。
- 页面 `folders/FoldersSection.vue`：面包屑树导航、文件夹与文件同表（文件夹行进目录/改名，文件行下载/改名/进纸篓）、上传对话框（元数据先行，拒绝空文件）。
- **真浏览器确认**：普通 HTTP 实例上文件夹库答 `tls_required`，区块如实显示「文件夹库只在 HTTPS 下开放」——这是服务端既有规则（serveEnrolledFolders 强制 TLS），完整 CRUD 由单测对假服务器核对。
- 测试随 Task 2 的文件组测试一起跑（语言键 3 项一致）。

### Task 4: WebDAV 页

`/files/webdav`（路由名 `webdav`）。资源清单（resources）、初始化（preview→execute）、读者授权。

### Task 5: SMB 页

`/files/smb`（路由名 `smb`）。status/setup（review→confirm 四形态）/retire（preview→execute→receipt，202 状态机）/revoke-data-access。

### Task 6: FTP 页

`/files/ftp`（路由名 `ftp`）。status、凭据/TLS 暂存、preview→execute、账户挂起族。

### Task 7: Rclone 页

`/files/rclone`（路由名 `rclone`）。capability 卡、复制作业（preview→execute→progress 轮询→receipt→reconcile→下载）。

### Task 8: 收尾

文档核对、重建本地容器、按前几期的方式记录验收。（访客分享无后端，设计文档该条以「后端未提供」如实记录；发布任务在全局收尾统一处理。）

---




**实现说明（2026-12-25，第四期代码全部完成）**：
- Task 4 WebDAV（6c0d94a2）：资源清单（resourceID/subjectID 大写键、Max* 限制键）、初始化 preview→复核→execute；读者授权留旧控制台（缺快照历史数据）。
- Task 5 SMB（9e85c2c3）：status/setup（review→confirm）/retire+revoke-data-access（60 秒 HMAC 复核、202 异步直至 settled）；普通 HTTP 实例答 smb_native_forbidden，页面如实提示。
- Task 6 FTP（39822b1a）：status 的 config 无 json tag（Go 字段名原样）；凭据先 stage-credentials → preview（authStageId）→ execute；停用是独立的 stop-preview→execute。
- Task 7 Rclone（2c1e69ae）：capability 卡（版本/远端/加密后端）、库文件 preview→execute→progress 轮询→reconcile→下载验证结果。
- Task 8 收尾（2026-12-25，已完成）：
  - 访客分享无后端（如实记录，设计文档该条以「后端未提供」移交）。
  - **验收记录（镜像 `happy:local-1fb05947`，一次性容器 `happy-accept4`，16698，真实浏览器）**：全新容器首设→总览；六页全部渲染、无原始键名；各页真实流程已在任务实现时逐页核对（建库→上传经复核、文件夹库 HTTPS 拒绝如实、WAF detect 规则真实绑定、rclone 组件未安装如实）。前端 251 测试全绿；容器内 server 208s+identity 5s 全绿；镜像构建成功。
  - 本地容器 `happy-local` 重建为 `happy:local-1fb05947`（数据卷沿用，password-policy.json 保留；从首设开始等所有者；healthcheck 带 -listen）。