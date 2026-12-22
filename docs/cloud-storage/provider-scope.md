# Happy 网盘接入范围：国际与中国区

范围由用户明确要求。当前先收百度网盘、115、阿里云盘个人版，国内外其他平台仍在原范围。下表区分自建环境验收、正式服务资格和真实部署，不是已上线平台清单。OneDrive 在隔离环境验证了浏览、下载、只新建上传和手动单向补齐；现有自建服务验证也覆盖限时定时双向补齐。微软个人真账号与真实同步行为另验。不得用 OneDrive 单盘完成代替全范围。

## 中国区三平台能力矩阵（E1/E2 六项验收）

每个单元三项：**代码**＝仓库内实现（附 `路径:行号`，相对仓库根）；**自建验证**＝自托管/样例服务测试；**正式服务**＝只有文档记录过真实账号或正式联通验收才填写，否则「未验证」。实现分「是／部分／否」。定时任务共用边界：最小间隔 5 分钟（internal/server/storage_schedule.go:21）、窗口 30 分钟（internal/server/storage_schedule_window.go:10）、断开授权、管理员退出、服务重启或来源变化都会停轮，不自动续跑。

### 通道划分

- 百度网盘：单一官方通道。同机目录 OAuth（`authorization_type=directory`），可选同机中转，全部走 XPan 官方接口。
- 115：`115-open` 官方只读通道（OAuth 回调或设备扫码）；`115-reference` 是 Happy 自建回环样例读写合同，仅隔离验收，运行时不启用（internal/cloudstorage/reference115.go:17-19）。
- 阿里云盘：`alipan-open` 官方只读通道；另有原生自建二维码只读、独立写入与恢复通道，仅隔离验收，正式连接关闭。

### 百度网盘

| 验收项 | 代码 | 自建/样例服务验证 | 正式服务 |
| --- | --- | --- | --- |
| 授权范围 | 是：目录授权回执必须携带与配置一致的唯一 `authorized_paths`（internal/cloudstorage/baidu_directory_oauth.go:306），请求 `scope=basic,netdisk` 且 `authorization_type=directory`（同文件:161），只认目录型嵌套令牌（同文件:279-293） | internal/cloudstorage/baidu_directory_oauth_test.go:263（拒绝缺失、错误或过宽授权） | 未验证 |
| 目录浏览 | 是：start/limit 分页，只接受授权目录直接子层，越界或不完整即拒绝（internal/cloudstorage/baidu.go:57-126） | internal/cloudstorage/baidu_same_origin_directory_https_test.go:20；浏览器脚本 scripts/interop/baidu/first-use.sh | 未验证 |
| 精确下载/导入 | 是：下载前后各核一次 filemetas、全量 MD5、本地 SHA-256，首跳仅限登记来源（internal/cloudstorage/baidu_download.go:138-200）；导入前重列目录、交付前再核对、单次受检本地写入（internal/cloudstorage/baidu_import.go:37-125） | internal/cloudstorage/baidu_download_test.go:17；internal/server/regional_baidu_cold_http_test.go:174,178 | 未验证（真实 CDN 跳转未验，见文末「百度下载边界」） |
| 定时上传 | 是：internal/cloudstorage/baidu_scheduled_upload.go:34-290（每轮 4 个/16 MiB，防重记录先于传输核对）；服务端 internal/server/storage_schedule_baidu_upload.go:12-80 | internal/server/regional_baidu_cold_http_test.go:82,104,119；浏览器脚本 scripts/interop/baidu/scheduled-upload.sh | 未验证 |
| 双向同步 | 部分：有界定时配对，每轮上行 4 个/16 MiB、下行 8 个/32 MiB，无删除方向，不是持续同步（internal/cloudstorage/baidu_pair.go:60-72；internal/cloudstorage/baidu_pair_plan.go:60-83） | internal/cloudstorage/baidu_pair_settlement_test.go:24；internal/server/regional_baidu_cold_http_test.go:45,67,200；脚本 scripts/interop/baidu/two-way-fill.sh、scheduled-pair.sh | 未验证 |
| 超时丢回执核对 | 是：结果不明标记（internal/cloudstorage/baidu_upload.go:28）、timed-attempt/timed-settled 记录与分类（internal/cloudstorage/baidu_timed_upload_history.go:31-91）、只读核对（internal/cloudstorage/baidu_verify_file.go:45-160）、停轮置 check-remote（internal/server/storage_schedule.go:1150,1197） | internal/cloudstorage/baidu_timed_upload_history_test.go:13,50；internal/server/regional_baidu_receipt_grant_test.go、regional_baidu_receipt_revision_test.go:14；internal/server/regional_baidu_cold_http_test.go:57,67,104 | 未验证 |

### 115 网盘

| 验收项 | 代码 | 自建/样例服务验证 | 正式服务 |
| --- | --- | --- | --- |
| 授权范围 | 部分：官方通道的固定目录是 Happy 本地约束，不是上游 OAuth scope，授权参数不含目录（internal/cloudstorage/official115_browser.go:15-16,32-33）；设备扫码与回调两种模式（internal/cloudstorage/official115_device.go:22-23）。自建样例合同带显式 scope（internal/cloudstorage/reference115.go:104-111） | internal/server/regional_official115_settings_test.go:11；internal/cloudstorage/official115_callback_test.go | 未验证 |
| 目录浏览 | 是（官方通道）：两遍扫描一致才交付，强制父目录等于固定目录，页数与计数交叉核对（internal/cloudstorage/official115_catalog.go:83-177）；自建样例通道同样分页核对（internal/cloudstorage/reference115.go:183-230） | internal/cloudstorage/official115_catalog_test.go:17 | 未验证 |
| 精确下载/导入 | 是（官方通道）：链接获取前后各扫描一次、供应商 SHA-1 加本地 SHA-256（internal/cloudstorage/official115_download.go:38-107）；导入绑定精确版本（internal/cloudstorage/official115_browser.go:103-165）；自建样例通道 internal/cloudstorage/reference115.go:231-297,361-376 | internal/cloudstorage/official115_reviewed_read_test.go:27,234 | 未验证 |
| 定时上传 | 官方通道否：按设计不启用远端写入（docs/cloud-storage/115-open-read.md）。自建样例通道是：独立定时上传任务 `115-upload`（HTTP `upload-schedule/status、start、stop`，internal/server/regional_storage.go；轮次只规划上行 internal/server/storage_schedule.go `runStorageScheduleRound` → internal/cloudstorage/reference115_pair.go `RunUpload`，规划前去掉远端独有行 internal/cloudstorage/baidu_pair_plan.go `uploadOnlyCatalog`）。沿用配对任务的保存选择、回执和停止；每轮最多 4 个、合计 16 MiB，只补缺失，不覆盖、不删除、不下载。单次上传与定时双向仍各自独立 | internal/server/regional_one_way_upload_browser_test.go（真实 Chromium 对样例服务：上传一次、两个远端独有文件不导入、下一轮空转、停止）；internal/server/storage_schedule_upload_only_test.go；internal/cloudstorage/baidu_pair_plan_test.go `TestUploadOnlyCatalogPlansNoImport` | 未验证 |
| 双向同步 | 部分：仅自建样例通道的有界定时配对（internal/cloudstorage/reference115_pair.go:61-212）；官方通道无写入 | internal/server/storage_schedule_pair_receipt_test.go:17；internal/cloudstorage/reference115_write_transaction_test.go:114 | 未验证 |
| 超时丢回执核对 | 自建样例通道是：持久尝试记录（internal/cloudstorage/reference115_journal.go:44-105）、发布后读回核对与只读 reconcile（internal/cloudstorage/reference115_write_transaction.go:74-113）。官方通道无远端写入，不适用；其定时导入的本地落盘核对入口见 internal/server/regional_official115_schedule_check.go:73 | internal/cloudstorage/reference115_journal_test.go:13；internal/server/regional_official115_cold_https_test.go:26；internal/server/storage_schedule_official115_inbound_test.go:12 | 未验证 |

### 阿里云盘个人版

| 验收项 | 代码 | 自建/样例服务验证 | 正式服务 |
| --- | --- | --- | --- |
| 授权范围 | 是（官方通道；scope 账号级，由 Happy 收窄）：请求 `user:base,file:all:read` 并校验回执 scope、账号与 drive 绑定（internal/cloudstorage/alipan_open_browser.go:11-16；internal/cloudstorage/alipan_read_contract.go:89-126） | internal/server/regional_alipan_open_browser_test.go:459；internal/cloudstorage/alipan_open_review_test.go | 未验证 |
| 目录浏览 | 是：marker 分页，两遍扫描一致才交付，越界行拒绝（internal/cloudstorage/alipan_read_contract.go:191-273） | internal/cloudstorage/alipan_read_contract_test.go:17 | 未验证 |
| 精确下载/导入 | 是：签名下载地址仅限登记来源、供应商 SHA-1 加本地 SHA-256、下载前后各核一次（internal/cloudstorage/alipan_read_contract.go:288-410）；导入绑定原授权与目标库 | internal/server/regional_alipan_import_http_test.go:26；internal/server/regional_alipan_inbound_https_test.go:32 | 未验证 |
| 定时上传 | 官方通道否（只读）。自建写入通道是：独立定时上传任务 `alipan-upload`（HTTP `upload-schedule/status、start、stop、check`，internal/server/regional_storage.go；轮次 internal/cloudstorage/alipan_pair.go `RunUpload`、internal/cloudstorage/alipan_pair_receipt.go `RunUploadWithProof`，规划前去掉远端独有行 `uploadOnlyCatalog`）。沿用配对任务的保存选择、未决上传屏障、回执与停轮后的只读核对入口（internal/server/regional_alipan_schedule_check.go）；每轮最多 4 个、合计 16 MiB，只补缺失，不下载。单次手动上传见 internal/server/regional_alipan_upload.go:19-72 | internal/server/regional_one_way_upload_browser_test.go（真实 Chromium 对样例服务）；internal/cloudstorage/alipan_pair_prior_test.go `TestOwnedAlipanScheduledUploadOnly`（干净、有未决上传、创建回执丢失三种）；internal/server/storage_schedule_upload_only_test.go | 未验证 |
| 双向同步 | 部分：仅自建二维码写入通道的有界定时配对，绑定当前进程租约，重启即丢（internal/cloudstorage/alipan_pair.go:23-26；internal/cloudstorage/alipan_pair_receipt.go:64-91）；官方通道无写入 | internal/cloudstorage/alipan_pair_prior_test.go:27,31；internal/server/regional_alipan_child_schedule_test.go:27；脚本 scripts/interop/alipan/owned-default-cadence.sh | 未验证 |
| 超时丢回执核对 | 是（自建写入通道）：attempt/bound/settled 持久回执（internal/cloudstorage/alipan_upload_journal.go:119-218）、只读核对（internal/cloudstorage/alipan_upload_reconcile.go:92-144）、停轮后的凭据核对入口（internal/server/regional_alipan_schedule_check.go:49-97；internal/cloudstorage/alipan_pair_receipt.go:94）。另有独立恢复档案只读核对（internal/cloudstorage/alipan_upload_reconcile.go:61-88） | internal/cloudstorage/alipan_upload_journal_test.go:12,71；internal/cloudstorage/alipan_upload_create_test.go:142；internal/server/regional_alipan_held_proof_test.go:27；internal/server/regional_alipan_native_recovery_test.go:25 | 未验证 |

### 国际次列（同一验收项，仅列证据）

OneDrive：授权与浏览 internal/onedrive/oauth.go、internal/onedrive/client.go；定时上传/定时配对 internal/onedrive/scheduled_pair.go:42 与持久上传记录 internal/onedrive/upload_journal.go:58；回执核对 internal/onedrive/pair_journal_anchor.go；测试 internal/onedrive/upload_journal_test.go、internal/onedrive/scheduled_pair_test.go。Google：只新建上传记录 internal/cloudstorage/google_create_journal.go:19-66，测试 internal/cloudstorage/google_create_journal_test.go；无定时任务。Dropbox：手动补齐 internal/cloudstorage/dropbox_fill_run.go:58-82，防重 internal/cloudstorage/dropbox_create_fence.go，测试 internal/cloudstorage/dropbox_fill_run_test.go。三家真账号均未验证（见各平台行与 regional-readonly.md）。

## 代码缺口（补齐「部分／否」单元所需）

1. 115 官方通道写入缺位（双向同步、定时上传两格为否）：`115-open` 只有列表、下载与定时导入（internal/cloudstorage/official115_scheduled.go）。补齐需新增官方上传事务，并先取得官方「不存在才创建」并发原子性与创建回执丢失恢复的证据；docs/cloud-storage/115-open-read.md 已记录公开文档未证实这几点。
2. 115 官方授权范围非目录级（授权范围＝部分）：目录约束只在 Happy 本地（internal/cloudstorage/official115_browser.go:15-16）。若官方开放目录 scope，应改为服务端回执比对（对标 internal/cloudstorage/baidu_directory_oauth.go:306）。
3. ~~115 与阿里云盘均无独立定时上传任务~~ 已补（2026-12-22）：调度类型增加 `115-upload`、`alipan-upload`（internal/server/storage_schedule.go），各走配对任务的轮次入口但不规划下行；阿里云盘的停轮核对入口同样适用。只在自建样例通道上验证，官方通道的定时上传仍为否（见第 1、4 项）。
4. 阿里云盘官方写入缺位（官方双向同步＝否）：事务与回执模型已在自建 peer 上实现（internal/cloudstorage/alipan_upload_create.go:103-192、internal/cloudstorage/alipan_upload_journal.go），但没有面向 openapi.alipan.com 的官方 write peer；启用前提是 docs/cloud-storage/alipan-official-qualification.md 写入阶段的证据（并发覆盖语义、分片回执、完成回执丢失恢复）。
5. 阿里云盘配对任务不跨重启（双向同步＝部分）：来源只绑定当前二维码租约（internal/cloudstorage/alipan_pair.go:23-26），重启后只能经恢复档案只读核对（internal/cloudstorage/alipan_upload_reconcile.go:61-88）。若要续跑，需要持久任务状态加重新授权后的显式续跑入口；现设计有意不做自动续跑。
6. 百度真实下载 CDN 未开放（精确下载＝部分）：首跳仅接受 SDK 文档示例来源 d.pcs.baidu.com（internal/cloudstorage/baidu.go:14；internal/cloudstorage/baidu_download.go:101-106），不跟重定向。开放其他跳转须另有官方依据与真账号验收。
7. 三家「正式服务」列全部未验：真账号、应用资格、实际 CDN/下载来源与后台调用限额须按 docs/cloud-storage/alipan-official-qualification.md 分阶段表与各平台文档逐项验收；取得证据前不得改判该列。

## 第一批原生连接

| 区域 | 平台 | 接入方式与边界 | Happy 状态 |
| --- | --- | --- | --- |
| 国际 | OneDrive | Microsoft Graph + Microsoft OAuth。读写分开、固定文件夹范围，只新建不覆盖。 | 只读、新建上传、手动单向补齐及[导入 Happy](onedrive-local-import.md) 已跑通隔离浏览器。另有[受限定时导入](onedrive-scheduled-import.md)和[指定目录定时双向补齐](onedrive-scheduled-pair.md)；不等于全盘持久在线同步。微软真账号未验。 |
| 国际 | Google Drive | [Drive API v3](https://developers.google.com/workspace/drive/api/reference/rest/v3) + [文件授权范围](https://developers.google.com/workspace/drive/api/guides/api-specific-auth)。默认以 Google Picker 与最小 drive.file 授权为起点，不假设可看到整盘或文件夹所有未获批条目。普通文件下载与 Google 文档导出分开。增量用 [changes](https://developers.google.com/workspace/drive/api/guides/manage-changes) 单独验证。 | Happy 界面已通过隔离浏览器授权、Picker 目录选择与下载验证；所选 Docs、Sheets、Slides 的 [Office 文件导出](google-native-export.md) 也通过隔离浏览器。另有原生试装的[显式单文件上传](google-manual-upload.md)，并非同步。真实 Google 账号和正式应用配置待验。 |
| 国际 | Dropbox | [Dropbox API v2](https://www.dropbox.com/developers/documentation/http/documentation)；[授权指南](https://www.dropbox.com/developers/reference/oauth-guide)区分 App Folder 与 Full Dropbox。先明确默认应用目录与用户指定目录的可行授权，再接读写和游标。 | App Folder 只读、[导入 Happy](dropbox-manual-import.md) 与手动单向补齐通过隔离浏览器验收；真账号、正式应用资格、后台与双向同步待验。 |
| 中国区 | 百度网盘 | [升级后的开放平台](https://yun.baidu.com/open/platform)公开账号授权、文件管理、上传下载。应用资格、权限和指定目录范围按实际审核结果；不把任意用户分享链接下载当作能力。 | 已在实际浏览器与自建服务中验证：固定目录授权、浏览、[下载和导入 Happy](regional-readonly.md)；[单文件与本机批量上传](baidu-manual-upload.md)——浏览器批量补齐最多 4 个、合计 16 MiB（internal/cloudstorage/baidu_fill.go:43-55），设备中转批量最多 4 个、合计 32 MiB（internal/cloudstorage/baidu_device_batch.go:15-16）——不覆盖、不另存，结果不明时停止并可只读核对；[只读目录对比](baidu-directory-compare.md)、[手动单向补齐](baidu-one-way-fill.md)、[定时导入](baidu-scheduled-import.md)和[定时双向补齐及保存配对](baidu-two-way-fill.md)。六项能力矩阵见上文；定时任务只处理指定目录，不会在断开或重启后自动续跑。真账号、正式应用资格及实际 CDN 跳转待验。 |
| 中国区 | 阿里云盘个人版 | [开放平台开发者协议](https://terms.alicdn.com/legal-agreement/terms/c_end_product_protocol/20230417091441833/20230417091441833.html)第四、五节列出个人与企业入驻，经审核后按开放权限集成应用或硬件。当前受理状态和 Happy 具体浏览／下载权限未确认；阿里云 PDS 或企业版不是个人版。 | 自建服务已验[原生只读](alipan-native-read.md)与[独立写入、定时双向补齐和恢复](alipan-native-write.md)，包含按实际 5 分钟间隔、到期停止、换账号不能接管、同页手动续接。运行时拒绝未登记地址和跨用途请求。官方接口只读配置见 [alipan-open-read.md](alipan-open-read.md)；[正式接入验收表](alipan-official-qualification.md)区分应用与实际部署资格；正式连接关闭。六项能力矩阵见上文。 |
| 中国区 | 夸克网盘 | [官方网盘 Skill](https://www.quark.cn/documents/help/quark-drive-skill)公开搜索、存储、下载和授权。需要区分授权 Skill 接入与原生服务端 API；核实是否适合后台同步，不能用 Skill 打勾替代原生同步。 | [隔离的完整浏览器流程](../quark-drive-interoperability.md)支持指定目录浏览、按字节核对下载、手动和定时导入、单文件防覆盖上传，以及隔离目录的定时单向和双向补齐。只使用自建测试目录，未运行厂商客户端、未连接正式服务；正式应用连接及真实服务的同步行为均未交付。官方 [授权说明](https://github.com/quark-clouddrive/quarkclouddrive_offical/blob/main/skills/quarkclouddrive/references/auth.md) 的 Skill 首次授权可默认覆盖全部文件，再在夸克 App 限制；这不是 Happy 自托管应用已获指定目录的正式授权。独立只读进程及 [受限描述符方案](../quark-drive-interoperability.md#owned-read-only-subprocess-entry-point) 已在隔离 Linux 样本中验证，正式入口仍不启用。 |
| 中国区 | 115 网盘 | [开发者平台](https://open.115.com/)公开个人云存储上传、下载、重命名等能力；[入驻流程](https://115.com/115115/T853224.html)有审核。 | 仍列入首批。[客服曾公告暂停申请审核](https://115.com/115/T963421.html)，未找到恢复受理的确认。官方接口只读（[115-open](115-open-read.md)，含设备扫码与定时导入）；[固定目录只读、下载和本机导入](115-owned-reference.md)使用自建服务隔离验收；自建测试目录的单文件上传、只读核对及手动与限时双向补齐同样通过隔离验收。六项能力矩阵见上文；正式 115 接入和长期后台同步仍未开放。 |

## 第二批与兼容入口

- 中国区：天翼云盘有[官方开放平台](https://cloud.189.cn/web/open)面向合作方。123 云盘[官网](https://www.123pan.com/)公开 OpenAPI，开发者权益与调用范围另核实。腾讯微云与中国移动云盘列入候选，官方个人文件接口可用性待核。
- 国际：Box 有[官方 API](https://developer.box.com/reference)，作为第二批办公网盘候选；iCloud Drive 优先评估 [Apple 原生文件选择](https://developer.apple.com/documentation/uikit/providing-access-to-directories)等正式入口，不把 CloudKit 应用容器当作通用 iCloud Drive 服务器网关。地域连接性单独测，不擅自借用代理或改变区域配置。
- WebDAV／S3 等标准入口保留用于有意授权的自建或兼容存储，不计入上述各品牌的原生完成数。纯分享链接也不等于账号网盘接入。

## 首轮只读验收：Google Drive 与百度网盘

- 管理员用官方授权页面完成浏览器授权。Happy 会话失效、回调状态错误、授权取消或重复回调时，不建立连接。连接断开后，重启 Happy 不再访问供应商。
- 管理员选定授权目录；浏览端能跟随分页，但不能进入同级或上级目录。目录移动、对象不再属于该目录、权限撤销时拒绝读取，不能把未获授权的条目算作缺失。
- 下载普通文件时与独立源文件内容或摘要比对；Google 原生文档另验导出，百度下载仅使用授权账户和官方返回的下载凭据。授权参数不得显示在 URL 日志和页面提示中。
- 按平台分别记录隔离测试与真实账号验收。只读流程通过不代表已支持上传、后台同步或双向同步。

## 共用验收，不复制 OneDrive 专用假设

1. 每个连接声明真实能力：授权、目录枚举与分页、普通文件下载、原生文档导出、新建上传、无覆盖保证、变更游标、后台同步、权限撤回，以及账号／应用资格限制。某项没有官方能力就明确标缺。
2. Happy 保存自己的授权目录和对象绑定，不能用提供商的全盘令牌、公开分享链或旧路径当访问授权。仅采用官方授权接入；不使用抓 Cookie、模拟官方客户端、绕会员限速或未许可的接口。
3. 单向补齐统一沿用：上传前可预览，已存在且内容相同就跳过，异内容同名保留原件，重复运行零多余写入，失败／断开不自动补传未知操作；具体文件路径、大小、哈希和并发由连接器独立实现。
4. 入驻、授权、地区网络、下载或 API 限额分别验收；隔离 fixture、真账号或真实部署测试、安装包范围分开记录。至少一个国际、一个中国区用一组相同的验收用例通过后，才称为跨区域网盘接入，而不是仅凭加入列表。

### 百度下载边界

[百度官方 SDK](https://github.com/baidu-netdisk/baidu-drive-sdk-go/tree/main/baidudriver/api)区分按文件 ID 获得当前文件信息和下载链接、再从 CDN 取数据两步。Happy 只接受所选目录的直接文件，前后核对 ID、路径、大小及供应商摘要。浏览器点击「下载」时，读取后再核对授权目录列表；条目不可见或与所选不一致，就不交付文件，并提示重新浏览。成功时浏览器在保存前核对 Happy 计算的 SHA-256。文档所示的首跳可携带授权令牌；Happy 仅向明确允许的首跳发送令牌，不跟随重定向，不把链接或令牌返回给界面。当前通过的是自有 TLS 样例，不是实际 CDN 路由；其他合法跳转须另有官方依据和真账号验收才开放。公开分享链接不在此流程范围内。
