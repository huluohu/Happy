# Happy 网盘接入范围：国际与中国区

范围由用户明确要求。当前先收百度网盘、115、阿里云盘个人版，国内外其他平台仍在原范围。下表区分自建环境验收、正式服务资格和真实部署，不是已上线平台清单。OneDrive 在隔离环境验证了浏览、下载、只新建上传和手动单向补齐；现有自建服务验证也覆盖限时定时双向补齐。微软个人真账号与真实同步行为另验。不得用 OneDrive 单盘完成代替全范围。

## 第一批原生连接

| 区域 | 平台 | 接入方式与边界 | Happy 状态 |
| --- | --- | --- | --- |
| 国际 | OneDrive | Microsoft Graph + Microsoft OAuth。读写分开、固定文件夹范围，只新建不覆盖。 | 只读、新建上传、手动单向补齐及[导入 Happy](onedrive-local-import.md) 已跑通隔离浏览器。另有[受限定时导入](onedrive-scheduled-import.md)和[指定目录定时双向补齐](onedrive-scheduled-pair.md)；不等于全盘持久在线同步。微软真账号未验。 |
| 国际 | Google Drive | [Drive API v3](https://developers.google.com/workspace/drive/api/reference/rest/v3) + [文件授权范围](https://developers.google.com/workspace/drive/api/guides/api-specific-auth)。默认以 Google Picker 与最小 drive.file 授权为起点，不假设可看到整盘或文件夹所有未获批条目。普通文件下载与 Google 文档导出分开。增量用 [changes](https://developers.google.com/workspace/drive/api/guides/manage-changes) 单独验证。 | Happy 界面已通过隔离浏览器授权、Picker 目录选择与下载验证；所选 Docs、Sheets、Slides 的 [Office 文件导出](google-native-export.md) 也通过隔离浏览器。另有原生试装的[显式单文件上传](google-manual-upload.md)，并非同步。真实 Google 账号和正式应用配置待验。 |
| 国际 | Dropbox | [Dropbox API v2](https://www.dropbox.com/developers/documentation/http/documentation)；[授权指南](https://www.dropbox.com/developers/reference/oauth-guide)区分 App Folder 与 Full Dropbox。先明确默认应用目录与用户指定目录的可行授权，再接读写和游标。 | App Folder 只读、[导入 Happy](dropbox-manual-import.md) 与手动单向补齐通过隔离浏览器验收；真账号、正式应用资格、后台与双向同步待验。 |
| 中国区 | 百度网盘 | [升级后的开放平台](https://yun.baidu.com/open/platform)公开账号授权、文件管理、上传下载。应用资格、权限和指定目录范围按实际审核结果；不把任意用户分享链接下载当作能力。 | 已在实际浏览器与自建服务中验证：固定目录授权、浏览、[下载和导入 Happy](regional-readonly.md)；[单文件与本机批量上传](baidu-manual-upload.md)，批量最多 4 个、合计 32 MiB，不覆盖、不另存，结果不明时停止并可只读核对；[只读目录对比](baidu-directory-compare.md)、[手动单向补齐](baidu-one-way-fill.md)、[定时导入](baidu-scheduled-import.md)和[定时双向补齐及保存配对](baidu-two-way-fill.md)。定时任务只处理指定目录，不会在断开或重启后自动续跑。真账号、正式应用资格及实际 CDN 跳转待验。 |
| 中国区 | 阿里云盘个人版 | [开放平台开发者协议](https://terms.alicdn.com/legal-agreement/terms/c_end_product_protocol/20230417091441833/20230417091441833.html)第四、五节列出个人与企业入驻，经审核后按开放权限集成应用或硬件。当前受理状态和 Happy 具体浏览／下载权限未确认；阿里云 PDS 或企业版不是个人版。 | 自建服务已验[原生只读](alipan-native-read.md)与[独立写入、定时双向补齐和恢复](alipan-native-write.md)，包含按实际 5 分钟间隔、到期停止、换账号不能接管、同页手动续接。运行时拒绝未登记地址和跨用途请求。[正式接入验收表](alipan-official-qualification.md)区分应用与实际部署资格；正式连接关闭。 |
| 中国区 | 夸克网盘 | [官方网盘 Skill](https://www.quark.cn/documents/help/quark-drive-skill)公开搜索、存储、下载和授权。需要区分授权 Skill 接入与原生服务端 API；核实是否适合后台同步，不能用 Skill 打勾替代原生同步。 | [隔离的完整浏览器流程](../quark-drive-interoperability.md)支持指定目录浏览、按字节核对下载、手动和定时导入、单文件防覆盖上传，以及隔离目录的定时单向和双向补齐。只使用自建测试目录，未运行厂商客户端、未连接正式服务；正式应用连接及真实服务的同步行为均未交付。官方 [授权说明](https://github.com/quark-clouddrive/quarkclouddrive_offical/blob/main/skills/quarkclouddrive/references/auth.md) 的 Skill 首次授权可默认覆盖全部文件，再在夸克 App 限制；这不是 Happy 自托管应用已获指定目录的正式授权。独立只读进程及 [受限描述符方案](../quark-drive-interoperability.md#owned-read-only-subprocess-entry-point) 已在隔离 Linux 样本中验证，正式入口仍不启用。 |
| 中国区 | 115 网盘 | [开发者平台](https://open.115.com/)公开个人云存储上传、下载、重命名等能力；[入驻流程](https://115.com/115115/T853224.html)有审核。 | 仍列入首批。[客服曾公告暂停申请审核](https://115.com/115/T963421.html)，未找到恢复受理的确认。[固定目录只读、下载和本机导入](115-owned-reference.md)使用自建服务隔离验收；自建测试目录的单文件上传、只读核对及手动与限时双向补齐同样通过隔离验收；正式 115 接入和长期后台同步仍未开放。 |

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
