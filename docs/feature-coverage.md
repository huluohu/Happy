# 功能覆盖清单（对照 Lucky 工作流）

依据 docs/handoff/plan.md F5 编写，截至 2026-12-22，基于 v0.1.3 之后的交接源码。

## 范围与口径

- 对照范围取自 [product.md](handoff/product.md) 的五类用户工作流及交接中点名的模块（DDNS、端口转发、反向代理、静态站点、证书/ACME、FRP/STUN、网络唤醒、SMB/WebDAV/FTP(FTPS)/DLNA、文件浏览、云盘、计划任务、MCP/AI、访问日志、WAF、终端、Docker、备份恢复、部署分发）。
- 仓库中「Lucky」只在 [product.md](handoff/product.md)（功能参照）与 [ddns/tencent-describe-codec.md](ddns/tencent-describe-codec.md)（引用其 DDNS 服务商矩阵）出现。除 DDNS 外，交接文档未逐项定义 Lucky 的功能集合，本清单不自行增补未点名的 Lucky 功能；仓库已实现但交接未定义 Lucky 对应关系的能力见文末「对照范围外」。
- 状态三种：**已实现**（仓库内有实现与测试证据，不等于已发布或实机验收，口径同 [progress.md](handoff/progress.md) 首行）、**部分**（写明缺口）、**未做**（交接文档明确说缺失或无实现入口）。
- 与 [progress.md](handoff/progress.md) 的两处差异按 [plan.md](handoff/plan.md) 摸底结论（2026-12-21 只读核查）取值：FRP 单项停止已有实现与默认跳过的验收测试；115、阿里云盘已有授权/目录/下载/上传/对账代码，缺的是官方验收。

## 部署与分发（初次部署）

| 工作流 | 状态 | 缺口 / 边界 | 证据 |
| --- | --- | --- | --- |
| Docker 一份 Compose 直启并在浏览器完成首设 | 已实现 | 根目录 `compose.yaml`、一次性 `happy-init`（自签 CA 与管理端证书、内置密码策略文档、目录核对）、首设模式与设置页；页面建号时把文件目录登记为文件夹库。本机 Docker Engine（linux/arm64）与真实浏览器已验证；尚未发布为镜像，amd64 主机未实跑；按索引摘要首装保留为高级用法 | [docker-hub-install.md](docker-hub-install.md)、`compose.yaml`、`internal/server/setup.go`、`internal/core/identity_setup.go`、`scripts/check-compose-file-library.py` |
| Linux 原生全新安装 | 已实现 | v0.1.3 已发布 amd64/arm64 便携版与 systemd 版；仅支持全新安装和同版重启 | [progress.md](handoff/progress.md)（Linux 行）、[native-linux-systemd.md](native-linux-systemd.md) |
| Linux 跨版本升级与故障恢复 | 部分 | 候选实现与单测齐全，但全部基于 FakeHost/临时目录，无实走切换与恢复证据；升级演练的前置已在实验虚拟机打通（候选版构建、试验前进包、7 例执行器），真实主机上验证了旧版重开、候选版预检和升级的几种结局 | 7 例 `native-forward-v2` 证据未产出（卡在真实未决任务的铺垫），升级与恢复没有实走 | [progress.md](handoff/progress.md)（Linux 行）、[plan.md](handoff/plan.md) D1–D4、[evidence/2026-12-22/linux-native-d2-groundwork.txt](handoff/evidence/2026-12-22/linux-native-d2-groundwork.txt)、`packaging/native/linux-systemd/internal/native/upgrade.go`、`scripts/native-forward-evidence.py` |
| OpenWrt 正式发布与验签安装 | 部分 | 签名密钥已生成并写入 `openwrt-signing`；向 v0.1.3 追加的编排已在 GitHub 上实跑，4 个安装包、3 个公钥和清单已追加到 v0.1.3 Release，软件源分支 `openwrt-feed` 已发布；25.12 的两个 APK 用官方 rootfs 自带的 apk 从已发布的源验签安装通过（两个架构） | 24.10 的两个 IPK 已发布但有缺陷：`data.tar.gz` 缺目录条目，OpenWrt 自带的 opkg 安装时漏掉 53 个文件。修复已写好并验证，未合入 `main`、未发布；已发布的包在替换或撤回之前不能用于安装。实机（路由器）安装、升级、卸载未做 | [progress.md](handoff/progress.md)（OpenWrt 行）、[plan.md](handoff/plan.md) B1–B4、[evidence/2026-12-22/openwrt-first-append-publish.txt](handoff/evidence/2026-12-22/openwrt-first-append-publish.txt)、`packaging/native/openwrt-procd/build-signed-ipk-feed.py`、`.github/workflows/openwrt-first-append.yml` |
| NAS 三平台（群晖/威联通/飞牛） | 部分 | 打包源与部分实验验证在；正式下载与部署生命周期验收未完成 | [progress.md](handoff/progress.md)（NAS 行）、[nas-release.md](nas-release.md)、[nas-qnap-compose.md](nas-qnap-compose.md) |

## 网络与访问

| 工作流 | 状态 | 缺口 / 边界 | 证据 |
| --- | --- | --- | --- |
| DDNS 多服务商 | 部分 | Cloudflare DNS 已接实际 core/HTTP/CLI，但真实账号与外网更新未验收；腾讯云仅有编解码候选、未启用；通用 DDNS 规格仅接受 fixture-v1 测试服务；自动 DDNS 模型无 provider 调用/持久化；只读核对（read-check）已实现 | [ddns/cloudflare-native.md](ddns/cloudflare-native.md)、[ddns/tencent-describe-codec.md](ddns/tencent-describe-codec.md)、[ddns/auto-model-slice.md](ddns/auto-model-slice.md)、`internal/core/ddns.go`、`internal/server/ddns.go` |
| 端口转发（TCP/UDP） | 已实现 | 含 IPv6、转发诊断、空闲超时与实时字节统计 | [forwarding-ipv6.md](forwarding-ipv6.md)、[forwarding-diagnostics.md](forwarding-diagnostics.md)、[tcp-live-bytes.md](tcp-live-bytes.md)、`internal/server/server.go`（/api/preview、/api/execute） |
| FRP 内网穿透 | 部分 | 普通 TCP/受管 STCP/配对/访客/对端状态/本机管理有实现；普通 TCP 模式的单项停止已用 frp v0.72.0（固定摘要）在开发容器通过真实中继验收；物理机与更广组合待验收 | [frp-local-tcp.md](frp-local-tcp.md)、[frp/compose-private-stcp.md](frp/compose-private-stcp.md)、[frp/peer-status.md](frp/peer-status.md)、`cmd/happy/frp_ordinary_tcp_linux.go`、[plan.md](handoff/plan.md) C1/C3、[progress.md](handoff/progress.md)（FRP/SMB 行） |
| STUN | 部分 | 仅探测/诊断（预览-确认探测、CLI 本机诊断）；仓库内未发现映射保活/打洞发布服务的实现（推断自代码覆盖面，交接未定义该缺口） | `internal/server/stun.go`、`internal/core/stun_config.go`、[stun-tcp-local.md](stun-tcp-local.md) |
| 网络唤醒（WOL） | 已实现 | 设备、分组、接口选择、逐台预览-确认发送；无批量唤醒、SSH 控制或在线状态检测（文档明示） | `internal/server/wol.go`、[wol-device-groups.md](wol-device-groups.md) |

## Web 与安全

| 工作流 | 状态 | 缺口 / 边界 | 证据 |
| --- | --- | --- | --- |
| 反向代理 / HTTP 服务 | 部分 | 单上游有界流程真实可用（回环/显式私网）；文档自述 M02 仍为部分实现 | [proxy-workflow.md](proxy-workflow.md)、`internal/core/proxy.go`、`internal/server/frontend_tls.go` |
| 静态站点 / 静态文本 | 已实现 | 静态文本响应与静态站点策略，预览-确认生效 | `internal/core/static_policy.go`、`internal/core/static_site_test.go`、`web/src/components/HTTPTextEditor.vue`、`web/src/components/StaticSitePolicyEditor.vue` |
| gRPC 反向代理 | 已实现 | 本机监听→上游 TLS 强制验证，gzip 协商，上游健康检查 | [grpc-operator.md](grpc-operator.md)、`internal/core/grpc_policy.go`、`internal/server/grpc_health.go` |
| 证书管理 | 已实现 | 检查、清单读取、导出、恢复预览 | `internal/server/certificate.go`、`web/src/components/CertificateView.vue` |
| ACME 自动签发与续期 | 已实现 | 原生保险库、DNS-01、续期日志/预检/恢复、HTTP 预览 | `internal/server/acme.go`、`internal/core/acme_vault.go`、[acme/NATIVE-VAULT.md](acme/NATIVE-VAULT.md)、[native-site-acme.md](native-site-acme.md) |
| 站点 HTTPS/TLS 接入 | 已实现 | 设备门禁、成对续期、手动保管、文件来源、管理端 TLS 重载 | `internal/server/frontend_tls.go`、[linux-https-pair.md](linux-https-pair.md)、[management-tls-reload.md](management-tls-reload.md) |
| 访问认证（业务 HTTP 认证） | 已实现 | 分级用户/访客、返回页、静态守卫、用户管理 | `internal/core/business_auth_model.go`、`internal/server/business_auth.go`、`web/src/components/BusinessAuthEditor.vue` |
| WAF | 部分 | 类型化 Coraza 边界（阶段 1–4、libinjection、例外规则）；README 自述「不是完整 M19」：不接受 SecLang 上传，multipart/压缩体/gRPC/upgrade 失败关闭，无审计输出 | `internal/waf/README.md`、`internal/server/waf.go`、`web/src/components/WAFManagement.vue` |

## 文件与存储

| 工作流 | 状态 | 缺口 / 边界 | 证据 |
| --- | --- | --- | --- |
| 文件浏览 / 文件管理 | 已实现 | 浏览、上传（含断点续传）、下载、目录移动、媒体摄取 | `internal/server/file_browser.go`、[files/owned-folders.md](files/owned-folders.md)、[owned-folder-resumable-uploads.md](owned-folder-resumable-uploads.md) |
| 独立文件库与权限、应用/文件分盘 | 已实现 | 本地所有者登记、独立目录库；应用状态与用户文件分目录观测与容量读取 | [files/owned-folders.md](files/owned-folders.md)、`internal/server/storage_capacity.go`、[architecture.md](handoff/architecture.md)（数据分目录） |
| SMB | 部分 | 受管设置/迁移/强制注销与 A/B 隔离已实现，强制注销已用 smbprotocol 1.17.0（固定摘要）在开发容器通过真实客户端验收，并补测了 3.0.0、3.0.2、3.1.1 方言和多种账号组合下的隔离（plan C3）；默认共用连接的模式只能暂停单个账号的数据访问（文档已写明）；samba、Windows、macOS 原生客户端未测；CLI 回环只读快照为早期受限模式 | [progress.md](handoff/progress.md)（FRP/SMB 行）、[plan.md](handoff/plan.md) C2/C3、`third_party/smb/retire_local.go`、`internal/server/smb_setup.go`、[smb-local-serve.md](smb-local-serve.md) |
| WebDAV | 已实现 | 服务端独立只读/写入账号、IF 令牌与 ETag、原生恢复、WebDAV 来源登记（≤16 源，只读浏览） | [webdav/read-only-accounts.md](webdav/read-only-accounts.md)、[webdav/if-token-etag-and-design.md](webdav/if-token-etag-and-design.md)、[webdav/native-files-source.md](webdav/native-files-source.md)、`internal/server/webdav.go` |
| FTP / FTPS | 部分 | 仅 FTPS（显式/隐式）、仅回环监听、数据通道强制加密；明文 FTP、主动模式、公网/局域网服务不支持（文档明示） | [ftp-management.md](ftp-management.md)、`internal/server/ftp.go`、`internal/ftpservice` |
| DLNA | 部分 | Linux 隔离网络验证组播、媒体读取与管理页；实体播放器、Docker 组播、生产网络未验收 | [dlna-management.md](dlna-management.md)、`internal/server/dlna.go` |

## 云盘

| 工作流 | 状态 | 缺口 / 边界 | 证据 |
| --- | --- | --- | --- |
| 百度网盘 | 部分 | 固定目录授权/浏览/下载导入/手动批量上传/只读对比/单向补齐/定时导入/限时双向补齐在隔离环境验证；真账号、正式应用资格、CDN 跳转、定时上传与双向同步官方验收未完成 | [cloud-storage/provider-scope.md](cloud-storage/provider-scope.md)、[cloud-storage/baidu-two-way-fill.md](cloud-storage/baidu-two-way-fill.md)、`internal/server/regional_baidu_upload.go`、[plan.md](handoff/plan.md) E3、[progress.md](handoff/progress.md)（网盘行） |
| 115 网盘 | 部分 | 自建服务隔离验收（只读/下载/导入/上传/限时补齐/定时上传）通过；官方审核入口暂停，正式接入未开放 | [cloud-storage/115-owned-reference.md](cloud-storage/115-owned-reference.md)、`internal/server/regional_official115.go`、[plan.md](handoff/plan.md) E4 |
| 阿里云盘 | 部分 | 原生只读/独立写入/限时双向补齐/定时上传/恢复在自建服务验证；正式连接默认关闭，官方资格未确认 | [cloud-storage/alipan-native-write.md](cloud-storage/alipan-native-write.md)、[cloud-storage/alipan-official-qualification.md](cloud-storage/alipan-official-qualification.md)、`internal/server/regional_alipan_upload.go`、[plan.md](handoff/plan.md) E4 |
| 夸克网盘 | 部分 | 隔离浏览器全流程（浏览/按字节核对下载/导入/防覆盖上传/定时补齐）；正式应用连接与真实服务同步未交付 | [quark-drive-interoperability.md](quark-drive-interoperability.md)、`internal/server/regional_quark_upload.go` |
| OneDrive | 部分 | 隔离浏览器验证浏览/下载/只新建上传/手动与限时定时补齐；微软真账号与真实同步另验 | [cloud-storage/provider-scope.md](cloud-storage/provider-scope.md)、[onedrive-personal-readonly.md](onedrive-personal-readonly.md)、`internal/server/onedrive.go` |
| Google Drive | 部分 | 隔离浏览器授权/Picker/下载/文档导出/显式单文件上传；真账号与正式应用配置待验 | [cloud-storage/google-manual-upload.md](cloud-storage/google-manual-upload.md)、`internal/server/regional_storage.go` |
| Dropbox | 部分 | App Folder 只读/导入/手动单向补齐通过隔离验收；真账号、正式资格、双向同步待验 | [cloud-storage/dropbox-manual-import.md](cloud-storage/dropbox-manual-import.md)、[cloud-storage/provider-scope.md](cloud-storage/provider-scope.md) |
| 网盘定时任务与同步 | 部分 | 定时导入/限时双向补齐按平台实现；仅处理指定目录，断开或重启后不自动续跑；百度定时上传、双向同步与真实凭据边界缺官方验收 | [cloud-storage/baidu-scheduled-import.md](cloud-storage/baidu-scheduled-import.md)、[cloud-storage/onedrive-scheduled-pair.md](cloud-storage/onedrive-scheduled-pair.md)、`internal/server/storage_schedule.go`、[progress.md](handoff/progress.md)（网盘行） |
| rclone 兼容入口 | 部分 | owner-only 本地复制与已验证下载已集成（非完整 M26）；外部 AI/MCP 写入、定时操作、provider 凭据未启用 | [rclone/BOUNDARY.md](rclone/BOUNDARY.md)、`internal/server/rclone.go` |

## 自动化与 AI

| 工作流 | 状态 | 缺口 / 边界 | 证据 |
| --- | --- | --- | --- |
| 计划任务（cron） | 已实现 | 列表、预览/执行/回执/移除闭环，cron 解析与恢复 | `internal/server/schedules.go`、`internal/schedulecron`、`web/src/components/ScheduleView.vue` |
| 本地 AI 助手 | 部分 | Linux/amd64 原生进程、正式账户、本地推理链已验证，瑞兽浮窗过前端门禁；真实浏览器、Docker、完整验收未完成；仅固定白名单模型 | [localai/native-start.md](localai/native-start.md)、`internal/server/local_ai.go`、`internal/localai` |
| 云端 AI 推理 | 部分 | 默认关闭；owner 经启动参数显式配置单一 provider，预览+披露+确认流已实现；处于「inactive development boundary」 | [localai/cloud-inference-wire.md](localai/cloud-inference-wire.md)、`internal/server/cloud_ai.go`、`web/src/components/CloudAIConsent.vue` |
| MCP 授权与外部 MCP | 已实现 | 授权/撤销/回执、外部 MCP 连接管理（默认不启用）、受保护原生 stdio、浏览器 OAuth、MCP 只读 | `internal/server/mcp_grants.go`、`internal/server/mcp_external.go`、[mcp/external-management.md](mcp/external-management.md)、[mcp/protected-native.md](mcp/protected-native.md) |

## 系统管理

| 工作流 | 状态 | 缺口 / 边界 | 证据 |
| --- | --- | --- | --- |
| 账户与权限 | 已实现 | 多账户、范围授权、会话选择/注销、凭据修改、内置密码策略（可用私有文件替换）、设置页创建第一位管理员、本机重置密码 | `internal/server/accounts.go`、`internal/core/account_access.go`、`internal/core/identity_setup.go`、`cmd/happy/account.go`、[password-policy.md](password-policy.md)、[local-identity.md](local-identity.md) |
| 审计日志 | 已实现 | 查询、按页导出、全量导出（六语言 CSV/Markdown） | `internal/server/audit_export.go`、[audit-full-export.md](audit-full-export.md) |
| 访问日志 | 已实现 | 策略管理与查询 | `internal/server/access_log.go`、`web/src/components/AccessLogView.vue` |
| 服务批量停用与配置导出 | 已实现 | 批量停用预览-回执、服务配置导出 | `internal/server/service_bulk_stop.go`、`internal/server/service_config_export.go` |
| 备份与恢复 | 部分 | 服务配置导出、证书导出、审计导出、DAV 恢复在；平台跨版本升级/恢复实机验收未完成 | `internal/server/service_config_export.go`、[rollback.md](rollback.md)、[recovery-inspection.md](recovery-inspection.md)、[plan.md](handoff/plan.md) D2/D3 |
| Web 终端 | 部分 | Linux 固定档 PTY、管理 API 与页面已接；Darwin/ConPTY/Docker 与真实浏览器验收未完成；仅操作员选定的固定程序档，非任意 shell | [terminal/README.md](terminal/README.md)、[terminal/app-integration.md](terminal/app-integration.md)、`internal/server/terminal.go` |
| Docker 管理 | 部分 | 受控状态/检查/统计/启停（start/stop，预览-确认，六条固定路径）；无重启、日志、镜像、网络等操作（推断自代码动词覆盖面） | [docker/APP-INTEGRATION.md](docker/APP-INTEGRATION.md)、`internal/dockermanager/client.go`、`internal/server/docker.go` |
| 总览、界面设置独立页面 | 未做 | 导航模型标记 unimplemented；AI 助手以浮窗提供，无独立页面；交接 plan F2/F3 未安排这两个页面 | `web/src/navigation-model.ts`（overview/settings/ai status:"unimplemented"）、`web/src/App.vue`（占位分支）、[plan.md](handoff/plan.md) F2/F3 |

## 汇总

共 45 项：已实现 19，部分 25，未做 1。

## 待办（部分与未做项，可直接当 backlog）

1. Docker 单 Compose 首设：发布含首设的镜像，并在 amd64 主机上用发布镜像实跑一遍（plan A1–A8 已实现并验收，发布见 G2）。
2. Linux 跨版本升级与故障恢复实机验收（plan D1–D4）。
3. OpenWrt：处理已发布的 24.10 IPK 缺陷（替换、撤回或在 Release 说明里标注暂停），把修复合入 `main`；然后在实机上做安装、升级、卸载（plan B3 的 24.10 部分与 B4）。
4. 群晖/威联通/飞牛正式下载与部署生命周期验收。
5. DDNS：真实 Cloudflare 账号与外网更新验收；启用腾讯云编解码；通用 DDNS 从 fixture 扩展到真实服务商；自动 DDNS 模型补 provider 调用与持久化。
6. FRP：普通 TCP 模式单项停止在物理机上复验（C1 已在开发容器通过）。SMB 更多客户端与账号组合已用同一客户端补测方言与账号排列（C3）；其它客户端实现见第 10 项。
7. STUN：如需「打洞发布服务」形态需立项（仓库现仅有探测/诊断，交接未定义该工作流）。
8. 反向代理：补齐 M02 单上游流程之外的形态（文档自述部分实现）。
9. WAF：按 `internal/waf/README.md` 边界补齐 multipart/压缩体、SecLang 上传、审计输出等。
10. SMB：samba、Windows、macOS 原生客户端等更广组合（C2 已在开发容器通过，边界已写入文档）。
11. FTP：如需局域网/公网 FTP 服务需立项（现仅回环 FTPS，文档明示不支持）。
12. DLNA：实体播放器、Docker 组播、生产网络验收。
13. 云盘官方验收：百度定时上传/双向同步/真实凭据边界（E3）；115、阿里云盘官方资格（E4）；夸克正式应用连接；OneDrive/Google/Dropbox 真账号与正式应用配置。
14. 云盘定时任务持续化：断开/重启不自动续跑；按平台补双向同步。
15. rclone：外部 AI/MCP 写入、定时操作、provider 凭据（BOUNDARY 未启用项）。
16. 本地 AI：真实浏览器、Docker 与完整验收。
17. 云端 AI：按 cloud-inference-wire 边界推进验收（当前 inactive）。
18. Web 终端：Darwin/ConPTY/Docker 平台与真实浏览器验收。
19. Docker 管理：扩展受控操作（现仅 start/stop/status/stats）。
20. 备份恢复：随第 2 项完成平台升级链路实机验收。
21. 总览与界面设置独立页面（导航已占位、交接未安排）。

## 对照范围外

以下能力仓库已实现或部分实现，但交接文档未定义其与 Lucky 的对应关系，未计入上表：Cloudflare Tunnel（`internal/server/cloudflared.go`）、OIDC 第三方登录（`internal/server/oidc.go`）、Passkey 与跨设备身份（`docs/passkey/INTEGRATION.md`、`docs/device-identity-http.md`，后者注明非 Lucky 兼容）、图标库、离线 IP 库、DSM 读回、存储容量观测、瑞兽主题与六语言、审计全量导出、gRPC 上游健康。
