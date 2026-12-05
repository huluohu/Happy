> 历史计划（2026-11-10）：以下 SSD/Mac 路径与执行顺序是当时上下文，不是当前云端任务指令。2026-11-16 当前功能与资格以 [当前完整清单](current-state-20261116.md) 为准；保留历史约束和未完成项，不把旧结果挪用为新版本验证。

# 当前自主开发计划 · 2026-11-10

以 SSD 独立工作区中的最新受审源码为准，自主评估并顺序推进，不重复提出已决定的设计／组织问题。当前27项为0完整／11部分／15计划／1 STUN冻结。先完成M25导航状态与如实文档收口、独立定向复审，再由协调者安排最终源一次完整门禁；**该新源门禁尚未运行，SSD祖先目录／私有存储保管前置条件受阻；不得回退内部盘或绕过安全检查**。原ENOSPC失败、原生段恢复与所有原始证据保留，不把组合结果说成单次全绿。

之后下一项是**隔离、仅测试的 HTTP/2 生命周期可行性研究**：先研究既有生命周期／撤权／取消／超时／流与连接所有权能否在合成、受控回环夹具中成立。只产出测试与可行性结论，不启用生产HTTP/2、不改产品协议路由，也不将其记为HTTP/2或gRPC已实现。M02仍部分，M20 gRPC仍计划中；后续产品实现必须有独立边界、审查与资格证据。

任务临时目录、缓存和测试产物必须实际位于 `/Volumes/ssd`，不改全局设置；如安全权限测试必须使用其他盘，应停止该动作并报告，不绕过验证。继续禁止推送／部署、真实文件／账号／公网／LAN／设备／安装服务／系统信任或权限变更。其他模块现有范围及剩余项持续保留，不再受下方2026-11-02的M02-only排程限制。

## 以下为历史排程（已被顶部当前自主计划取代，原文保留）

# 唯一主线：M02 受控IPv6收尾后顺序推进

## 最新串行检查点：M02 受控 IPv6 后端与 DNS · 2026-11-02

运行源码 aafa1f2；本轮仅 M02，其他模块暂停。旧乱序 CNAME Minor 已由真实乱序内联/跨报文唯一链专项闭合。原生 ::1 / 显式 fd00::/8 私网目标、IPv6解析器、纯AAAA与显式双栈、完整地址集绑定、确定性所选地址及原Host验证TLS贯通GUI预览/审批/启用/失败说明/停用恢复/重启锁定。连接失败不自动换族；集合或别名变化撤销，映射/作用域/链路本地/特殊及未批准地址拒绝。IPv6仅本轮后端，前端监听/来源管理面仍IPv4；更广IPv6配置仍在完整M02范围，未假称完成。

一轮独审发现 pending DNS/TCP/TLS 预检可在取消后继续网络活动，已用有界可取消上下文及关闭等待修复；退出/身份配置/TLS版本撤权均取消未提交预检，既有已提交业务不回滚。完整配置或历史含IPv6需Schema11，旧4..10兼容；旧73136f4读取器实测拒绝11，必须兼容备份回滚，不能删字段降级。

最终运行源码的真实浏览器IPv6+IPv4两流程、24主题语言组合/窄屏、干净源码ARM64镜像 `6f3c649957f8a690fe3ac0c42b378881b492090ff25970400b747abfb211e821` 的ULA IPv6专项、IPv4 DNS及旧M02容器全流程通过，自有资源已清理。离线18+2编译仅编译资格；Go公告0可达/0导入包、另1未导入模块公告。npm外部依赖元数据提交因自动审批拒绝，本轮未执行，不冒称新扫描通过；历史OS43High未重扫。151前端测试与构建通过，664.02kB单块警告保留。最终完整格式/静态检查/race通过：core375.220s、server22.207s；strictUI自动审计0问题。详见本轮证据。

M02/M05仍部分；全27模块仍0完整/9部分/18计划。NAS/软路由等原生设备、其他OS真实运行、远端CI、独立语言/视觉/辅助技术及生产私钥托管/真实证书/公网均未资格验证。M04 stash和3旧peer、MySQL/Redis未动；不上传交付、不推送发布。下一步仅M02多目标/健康检查/显式故障策略完整流程，不跳模块。[本轮证据](evidence/m02-dns-ipv6/README.md)。

以下为历史记录，已闭合IPv6后端不重复开发；剩余前端IPv6/更广网络配置仍需独立闭环。

# Current serial priority after72f1fbe

## 当前唯一主线：M02 DNS下一顺序项（91bf248之后）

本轮受控CNAME/TCP用户流程完成，其他模块暂停；完整M02未完成。先闭合受控IPv6解析与目标链路：定义原生IPv6/映射/混合回答的批准集合、CIDR与管理隔离、地址选择与TLS原身份，核自有隔离IPv6可用性，再真实GUI/API/连接停用恢复/重启。不得把IPv4成功当IPv6或NAS资格。之后按M02清单多目标/健康/故障/默认路由、剩余跳转/业务认证；不能转新模块回避缺口。生产真实凭据/系统信任/公网及设备操作仍需具体授权。无对外交付物料。

历史顺序记录如下，旧CNAME/TCP待办已由本轮受限实现替代，不作为再次重做指令。

Only M02. The approved IPv4 backend-DNS flow closes through raw/canonical GUI review, A/AAAA/SOA TTL, exact pin authorization, original-name verifying TLS/literal dialing, cache/fence/unknown/stop/reapproval/restart, actual frontend HTTPS/WSS and clean-source container. Final146frontend/core351.507s/server20.448s race, actual24preferences/narrow,18+2compile/scans/design and DNS+fulloldM02 Docker/owncleanup pass. [Evidence](evidence/m02-backend-dns/README.md).

Next ONE remaining DNS compatibility workflow: controlled CNAME chains +TCP truncated-answer fallback and explicit address-family/negative-proof boundaries, without OS/external fallback or unapproved destination expansion. Preserve original hostname TLS identity, approval-set binding, every-connection checks, lifecycle fences and management isolation. Then multi-target/health/failover/default routing, remaining redirects and business authentication/full m02-completion.md. IPv6/mapped/dual-stack/public/DoH/DoT/DNSSEC remain explicit gaps until implemented and qualified, never silently filtered. No new module/materials/upload/push/release or real credentials/trust/network/device/old-service changes. All historical queues below superseded.

## Superseded wildcard checkpoint

# Current serial priority after f0504cd

Only M02. Single-label wildcard bounded GUI/SNI/Host/redirect/Schema8/lifecycle closes with final143frontend/core343.092s/server22.066s race, actual GUI24preferences/narrow/legacy, exact clean ARM64 source container and own cleanup. [Evidence](evidence/m02-wildcard/README.md). Next ONE complete fixed approved backend-domain resolution workflow: explicit name/port/scheme and CIDR constraints, controlled resolver/pinning/rebinding/TTL/cache-expiry/failure, GUI/API approval/diagnostics/stop/restart and isolated DNS/upstream tests without external DNS changes. Then multi-target/health/failover/default rules, remaining redirect/expert fields, business authentication and rest of m02-completion.md. No deeper/multi-domain/full-IDNA or native-device qualification inferred. Other modules paused; no delivery/upload/push/release/real credentials/trust/network/device/old-service operations. Historical queues below superseded.

## Superseded exact-IDNA checkpoint

# Current serial priority after cb35619

Only M02. Exact IDNA under the documented restricted profile is qualified through actual GUI/API/SNI/route/redirect/legacy restart. [Evidence](evidence/m02-domain/README.md). Next ONE complete single-label wildcard workflow: suffix/profile/management boundaries; exact-over-wildcard and longest-segment/stopped reservation; apex/deep-label rejection; certificate/SNI coverage; concrete matched-host redirect safety; group authorization/cancel/unknown/expiry/stop/restart; actual UI and clean container. Wildcard inputs remain rejected until that flow is implemented and verified, never an implicit catch-all. Then safe backend DNS/rebinding/multi-target/failure/default routing, remaining redirect methods/expert fields and business authentication, per m02-completion.md. No other module or delivery/upload work. Real credentials/trust/network/device operations still require exact authorization; current fixtures remain synthetic only. Historical next-step suggestions below are superseded.

## Superseded serial checkpoint after e599474

Only M02. The exact-domain/path HTTPS-upgrade bounded workflow is closed; see [qualification](evidence/m02-upgrade/README.md). Next close remaining domain/target/routing fields in order: canonical domain/IDNA and wildcard safety design first, then safe target resolution/multi-target/failure/default semantics as required by m02-completion.md, before business authentication. No new module or packaging/upload work. Production credentials/trust/network/device changes require exact authorization. All historical conflicting cross-module suggestions below are superseded.

# Current serial execution order

Only M02 remains active, with M05 as its necessary dependency. Other-module implementation is paused. Complete the actual protected-source HTTPS/WSS GUI workflow and exact-source container qualification first; then remain in M02 for multi-domain/SNI certificates and explicit mixed HTTP/HTTPS listening/redirects, business authentication and the remaining full matrix. Persistent custody stays an explicit dependency; real credentials/factors/trust/public-network configuration require specific authorization before actual use, never a reason to silently skip product implementation. No new packages/uploads/push/release. The historical queue below is superseded. See m02-completion.md.

## Historical queue

# Subsequent executable work packages

## M06 类型化内置调度 · 首个真实用户流程

默认关闭，实际可用类型仅 `service_status`：读取Happy已知服务运行态，不网络探活、不执行Shell/通用命令。支持UTC固定间隔10–86400秒、显式IANA每日HH:MM及内嵌时区数据；DST缺失时间跳过当天、重时仅最早一次。迟到超5秒/重叠/并发4满均跳过，不补跑、不重试；任务上限32，保留128运行及64配置回执。现有数据卷内独立0600有界原子快照，保留在途意图，提交运行意图后才派发。

持久授权只限已登记完整管理员、明确服务、只读类型及最多7天；配置审批绑定会话/身份/配置/调度版本和2分钟到期，执行时再次原子核对当前身份/权限/任务版本。撤销或到期暂停且需重批，停用/改版取消旧运行；5秒超时和关闭等待已测，重启在途记unknown、过去触发跳过，不恢复审批或重放。损坏/外部变更/不确定存储阻断派发及配置写入，保留证据。Windows私有文件ACL未资格验证，调度与日志均保持fail-closed。

实际GUI含任务创建/复制/编辑、预览/取消/启用、下次时间与有界运行记录、停用、原回执核对；访客只见所辖服务，无编辑。四主题六语、窄屏/键盘/焦点/错态与同账户重新登录后的RAM只读核对已验；未改授权截止保留原UTC精度（含秒/小数/DST重时），真实浏览器也验小数秒保持。API可跨重启核对持久回执；UI不跨服务器进程恢复执行权或旧审批。

已验：113前端、完整Go race（core265.271s/server22.974s）、日志/调度定向race、调度10轮（core115.542s/server7.542s）、实际10秒调度及无上游HTTP请求、每日IANA预览、丢响应不重放/重新登录只读核对、停用/重启/访客/24偏好；六目标18编译加WinAMD64/LinuxARM64核心测试编译、固定actionlint/modverify/Go0可达0导入包（保留1未导入模块公告）/npm0均通过。干净源码容器与最终设计审计结果见[evidence/scheduler](evidence/scheduler/README.md)，未完成项不推定通过。

M06仍部分：cron/事件、重试/补偿、其他类型化任务与写动作逐次批准、删除/归档/规模和多平台资格保留，未被删除。全27现为0完整/9部分/18计划；M08/M02/M05仍部分、OS43High/远端CI/原生NAS与人工资格仍未消除。下一建议进入M04STUN隔离协议链路，避免单一基础模块无限细分；M06剩余与账号/生产TLS依赖仍在台账。

## M08 Web 访问元数据与有界保留（默认关闭）

已实现真正的 HTTP/静态站/重定向处理链采集及日志中心 API/界面：先由完整管理员预览并批准策略，之后仅保存事件编号、服务、方法枚举、状态、UTC 时间及耗时。URL/路径/查询/主机/IP/请求与响应头/正文/用户身份在采集边界即被省略，不是事后启发式遮盖。无所选服务归属的共享监听请求不乱归属；未新增日志导入/网络采集入口。

同一现有数据目录下独立0600快照，128项非阻塞队列、250ms批次、1–168小时/16–4096条保留与物理压缩轮转，默认关闭、24小时/1024条；不生成归档、不清理既有审计日志。满队列丢弃及进程内计数、批次落盘前崩溃可能丢失均在六语界面说明；配置/回执/策略审计同快照原子持久化，保留最近64条策略记录。文件损坏/不安全权限/外部替换/不确定写入阻断采集与策略写入，保留证据，不自动重置。Windows日志文件ACL未资格验证，保持不可写，不冒充Windows可用。

对象范围实时鉴权，服务/方法/状态类/时间过滤与10分钟加密快照游标；新追加不混入旧页，策略变化或轮转要求刷新。策略审批绑定主体、会话、身份/配置/策略版本及到期，单次执行、取消、重复键与未知回执；重启只读核对持久结果，不恢复执行审批。相同账户会话更新保留有限RAM核对证据，其他账户不可见、不落浏览器持久存储。

已验：102前端测试、核心/服务日志定向race及10轮重复、真实HTTP流式/WS101与重启；实际浏览器创建服务→启用采集→25+11分页/过滤空态→保留16→停采，以及丢响应不重放/重新登录只读核对/取消和核对焦点、24主题语言窄屏/物理文件无敏感标记均通过。独审提出的重启回执、运行中损坏覆盖、会话更新丢核对证据均已RED→GREEN修复。最终完整门禁与干净容器证据见[evidence/access-log](evidence/access-log/README.md)，其尚未执行项不得推定通过。

M08仍部分：归档/索引与容量扩展、第三方原始日志与细分选择性授权字段、更多导出格式、完整账号/作业列表、原生平台/远端CI等保留。M02/M05仍停生产TLS接入边界；全27仍0完整/8部分/19计划。下一建议M06类型化内置调度的完整用户流程，避免继续无限合成TLS；不运行任意shell、真实凭据或真实定时服务。

## 现有M02综合用户流程验收 · 检查点b3693bd

已将现有能力作为一条真实流程验收：共享根/路径/独立域名规则、固定头与CORS实际读取、从代理草稿复制重定向、取消与提交成功但回执丢失、三轮跨规则编辑重载、范围只读/越权写/管理隔离、上游断开后停用并修复为验证HTTPS、24偏好/窄屏键盘，以及真正停止子进程→同一隔离状态重启→旧会话401→重新登录→配置恢复，逐规则停用不回落、最后端口ECONNREFUSED均通过。

本轮无产品代码缺陷或新功能修改；修正的是测试夹具的归属判断、私有临时目录边界、异常清理与测试误把只读管理GET当Origin写拒绝。完整Go回归/vet（产品未变、有效缓存）、95前端测试/门禁、明确fixture race、占端口负测、矩阵/actionlint/禁导入检查均通过。b3693bd干净源码ARM64构建及完整隔离Docker回归exit0，自有资源清理，产品镜像仍f6a05fb1…；Go0可达/0导入包+1未导入模块公告、npm0，OS历史43High保留。证据evidence/m02-journey。

M02仍部分、全27仍0完整/8部分/19计划。本轮随后仅完成M05→M02TLS私钥链路现代码盘点及A/B/C可执行计划，未启用生产提供方/前端TLS或真实签发。下一安全任务：证书/签名器引用配对契约与合成数据RED，先解决暂存/审批/锁定/所有受影响共享规则权限，再推进隔离TLS；账号恢复/人工凭据步骤和M08/M06等不丢。其他平台/远端CI/原生下拉/AX等仍待，无新物料或真实服务权限变更。


当前排期以本节及m02-completion.md优先级表为准；后续旧阶段文字保留为历史检查点，不是要求重复实现。

## 显式公开响应头读取 · 核心c11e966／完整源码86a4a11

已实现审批绑定的额外公开响应头读取名单：明确非通配、大小写去重/原始ASCII/资源限制、敏感名称组件与保留头保护，最终获准Origin单值输出，预检/无Origin/错误与尾部不放宽。固定公开头值不变，可读动态公开元数据；浏览器内建可读头仍可读。关闭CORS保留上游Expose，动态值需操作者确认公开，已交付/缓存数据不能追撤。共享规则/审批复制/停用更新/未知/重启边界保持。

已验证95前端测试与格式/lint/typecheck/build，真实浏览器读取固定/动态/ETag、隐藏未列/Auth/Cookie、内建Content-Type、停用更新新增Content-Disposition及关闭后恢复上游；原CORS回归/24偏好/窄屏Tab均通过。完整Go race184.770s/server18.598s和更强新字段定向测试通过，最终86a4a11整套race/vet/actionlint均exit0（core186.314s），见evidence/cors-expose/results.md。86a4a11干净源码ARM64镜像f6a05fb1…完整构建/隔离容器烟测exit0，HTTP80/验证HTTPS443/预检与拒绝/公开读取名单/关闭恢复/尾部/gzip/101/重启及宿主127通路均验，自有临时资源清理确认。独审修复敏感别名并复核无阻断，设计审计0；Go0可达/0导入包+1未导入模块公告，npm0，OS历史43High不清零。

当前M02仍部分，全27仍0完整/8部分/19计划，IDNA/凭据/专家字段/平台等未验项保留，无外发物料或真实账户网络操作。下一步按m02-completion.md整块优先级：现有M02合并用户流程验收→M05/TLS私钥安全链路→账号剩余恢复与人工资格；并继续M08/M06等全量台账，停止无限拆CORS小开关。


## 精确 Origin 跨域策略 · 核心bd460b0／完整源码60357fc

已实现逐规则、审批绑定的可选公开响应共享：精确规范源、方法/请求头白名单、凭据拒绝、本地预检、Vary/Max-Age0/no-store，以及上游跨域头/尾部覆盖保护。默认关闭明确保留上游策略；启用后由Happy接管，不反射任意源。无Origin普通请求仍可用且受原ACL，跨域不等于认证或CSRF防护；WebSocket仍守原同源策略。草稿/审批深复制、启用变更先停用、共享规则/未知/重启保护均保持。

已验证：94前端测试及格式/lint/typecheck/build，真实不同回环Origin浏览器GET/JSONPOST/预检/凭据与方法拒绝、24偏好/窄屏Tab，原固定头浏览器回归；完整Go race185.690s/server18.937s、更强无Origin/预检TCP计数定向测试及最终60357fc整套race复测均exit0（core186.867s），证据见evidence/cors。60357fc干净源码ARM64镜像a77e3d9b…完整构建/容器烟测exit0，HTTP80/验证HTTPS443/零上游业务请求的预检与拒绝/尾部/gzip/重启和既有宿主127通路均通过，自有资源清理确认；独审与最终设计审计0阻断。应用Go0可达/0导入包+1未导入模块公告、npm0；OS43High未消除。

未完成：IDN A-label、映射IPv6、完整跨域凭据/Expose高级字段及其余M02；远端CI/其他原生平台/原生下拉弹出人工验收仍待。全部27模块仍0完整/8部分/19计划，无物料外发/发布/真实账户网络变更。下一有界候选：向已批准Origin明确开放选定的公开响应头读取，禁止通配与Cookie/认证/管理字段暴露；保持完整CORS与认证/TLS/路由/协议平台清单。


## 反代固定响应头 · 核心ba9dce1／完整源码3e0d77c

已实现代理独有的审批绑定固定公开响应头：8项、名称/值/总量限制、ASCII与重名校验、保留Cookie/认证/连接/压缩/CORS等；最终上游非101响应单值替换，尾部不能覆盖，其他多值/普通Cookie/正文保持。审批与界面数组深复制、启用变更先停用、共享规则隔离、保存未知保护和重启恢复均纳入测试。工具摘要只返回名称与指纹，不返回值；四主题六语原生行编辑、错误定位、未知锁定和取消/复制/重载可用。

已验证完整Go race（core184.537s/server19.301s）和最终提交缓存复核、92前端测试/格式/lint/typecheck/build、真实配置与共享UI浏览器/24偏好/390pxTab、vet/6目标18编译产物/actionlint/独审/严格设计审计。3e0d77c干净源码ARM64镜像be110eec…完整构建及隔离Docker烟测exit0：HTTP80/验证HTTPS443单值、gzip字节/长度、尾部过滤、配置固定头的101/WS、停用更新/重启和宿主127既有流程均通过，自有临时资源清理确认。详见evidence/response-headers。npm当前0，Go0可达/0导入包、1未导入模块公告保留；OS43High不宣称消除。

未完成：完整请求/响应头、跨域、业务认证、其余M02字段与平台资格；原生下拉人工验收/远端CI/其他OS运行仍待。全部27模块仍0完整/8部分/19计划，其他平台与原范围不缩水，无新外发物料/发布/真实身份网络变化。下一有界任务建议为精确Origin跨域业务策略，保持凭据禁用默认与预检/管理隔离，独立设计与验收。


## After controlled redirect paths — source6385e4b

Terminal path-only variables, exact origin, one-pass escaping/bounds, derived editor, actual Unicode client-follow/valid-source badencoding400/source/stop/restart and original-mode regressions are qualified in evidence/redirect-path. Do not reimplement this slice or claim full template/HTML/domain parity. Native select popup/manual, remoteCI/platform/OS risks retained; no materials.

Next bounded business task: approved fixed proxy response headers. Inspect reference/current rewrite/reserved-cookie/hop-by-hop behavior first; define typed allowlisted names/values, reject CRLF/controls/size/collision/Host/Content-Length/Connection/Set-Cookie/management/auth overrides, preserve original upstream-secret filtering and per-rule target/source/approval/stop/shared/unknown semantics. Test real upstream response transformation, failure/WS/HEAD/status cases and readable GUI review with4themes/6languages; independent review and clean isolated qualification. CORS/credentials/auth/header variables are separate remaining packages, not silently enabled. No new real credentials, public networking or publications.

## After fixed redirect — sourceaa33f7a

Fixed literal-target Location/status/drop-or-preserve query, no-dial, manager cookie-host/credential/body guards, actual GUI/automatic client/private Docker follow and lifecycle are implemented/verified in evidence/http-redirect. Do not reimplement or claim full redirect/URL-jump parity. Default127 manager deliberately prohibits127 targets; native positive fixtures use real separate synthetic realms, not production bypasses. Native select popup arrow qualification remains manual.

Next bounded package: approved fixed-origin path variables. Read reference target templates and define exact allowlisted path-only placeholders/segment and query escaping/normalization; permanently fixed scheme/authority/Target, no {host}/{port}/arbitrary destination expansion. Keep method/body/credential/cache/reach/management/known-loop/scope fences and clear review of possible request-path data transfer. TDD with injection/double-decoding/empty/non-ASCII/query/relative paths and source-boundary cases, actual two-rule UI/API, independent review and exact-source isolated qualification. All remaining arbitrary-domain/HTML-jump/template forms stay required backlog; no new credentials/public network or materials authorization.

## After shared HTTP rules — core50b94c9 / UI939746b

The same-listener package is implemented: exact Host then longest segment-prefix, duplicate/root-equivalent conflicts, stopped reservations/no fallback, per-rule approvals/streams/source checks, shared binding scope, saved publication, safe new/copy/load UI and unknown-receipt identity locking. Native/full frontend/actual browser and initial cleanARM64 Docker host127 validation passed; final committed-source mirror qualification is recorded in evidence/shared-http. Do not redo or endlessly extend network foundations.

Next bounded business package: fixed-target HTTP URL redirects. Before implementing, inspect exact maintained reference fields and define supported redirect status/target origin/path/query semantics, conflicts with proxy rules, loop and encoded-input constraints. Keep approved fixed target and manager isolation; no request-selected arbitrary targets or secret propagation. Use owned synthetic loopback fixtures, same gateway/UI/4themes/6locales, TDD/independent review and finite completion evidence. FrontendTLS/ACME production keys remain unavailable; do not make missing credentials block unrelated work. Multi-domain/wildcards/multi-target/HTTP2/3/IPv6 and native-platform qualification remain in m02-completion.md. No ZIP/Library publication under current instruction.

## After exact business Host — sourceeaba06e

The current exact domain/port/path/header user flow and legacy compatibility are now verified, including clean-source ARM64 Docker host127 qualification. Do not reimplement this slice or expand general network foundations. Next close the routing package's same-listener multiple subrules: define immutable ordered matches, conflict/overlap/default-deny semantics and fixed approved targets, preserve source/management/header/secret/approval boundaries, and give a complete two-business-domain GUI→actual requests→disable workflow. Consult m02-completion.md for the remaining finite M02 packages/platform matrix. Latest instruction removes routine user ZIP/Library deliveries; keep code/evidence/checkpoints and necessary clean builds, preserve historical artifacts. No real DNS/TLS identity/public setup/global Docker/oldpeer operation is authorized.

## After M02 source84c38b8 / Docker sourcev4

The standard HTTP80/verified HTTPS443 target, single path-prefix/strip and passive diagnostic flow is delivered with clean package build/smoke and real UI evidence. Next bounded business task: explicit domain Host matching and clear operator-configured entry presentation while keeping fixed literal approved upstreams. Use synthetic Host/isolated fixtures, no real DNS changes/ACME/credentials/public listeners. Define one canonical rule/diagnostic owner and retain approval/management/source/target/secret/expiry/restart boundaries; do not broaden target resolution by accepting arbitrary names. Complete domain→rule→actual request→stop evidence before expanding multi-upstream/advanced rules. Full27-module, platform and production-recovery gaps remain in the ledger; no feature deletion. Old3peer maintenance and main OS43High remain independent open risks, not a reason to restart Docker or claim production release.

Final coverage is the acceptance ledger; these packages change order, not scope. Each starts with a focused implementation plan and tests, preserving the shared gateway.

1. **Toolchain and foundation hardening**: Isolated SDK patching is authorized and Go1.27.3 now passes actual tests/govulncheck; preserve that gate. The Windows lock adapter is implemented/cross-compiled; finish credential ACL and durable-store adapters, state fault injection, bounded global resources, snapshot archive/restore, API schema validation and automated browser/AX suite. Exit: safe compiler scan, actual Windows/macOS/Linux runtime tests, no false apply/unknown state.
2. **Complete reference baseline**: freeze product version/build/OS and enumerate fields/variants/errors for all M01–M27 from public documentation and authorized reference runtime. Define acceptance IDs; record unavailable proprietary behavior as gaps. Exit: no untracked unknown field; no Lucky source dependence.
3. **Network entry vertical slice**: A real loopback HTTP/TCP slice plus verified HTTPS upstream and bounded opt-in WebSocket is delivered; managed static-site snapshots now also delivered; bounded loopback UDP forwarding with per-client associations and restore/failure tests is now delivered; M08 scoped paged audit filtering and current-page Markdown export are now delivered; M09 format/source research and synthetic XDB import/versioned lookup are now delivered; M09 family priority/empty-result fallback and approved version restoration are delivered; M05 public-certificate inspection, approval-bound inventory/import/restore, snapshot-bound public export and pre-import file inspection with actual UI are delivered; strict single-public-DER→PEM inspection/import/export with actual GUI/restart is now delivered; an isolated synthetic DDNS provider/configuration chain now has core/API/GUI race/browser evidence (review corrections/full regressions/local unsigned candidate gate passed, no real provider credentials or public DNS mutation); next define secure credential-vault/provider dry-run boundaries before authorized real-provider integration, while retaining controlled path/PKCS7/PFX handling and secure private-key provisioning contracts before frontend TLS/ACME; retain approved-policy log/Web/rule consumers, while source updates/other format rights remain tracked, while frontend TLS/ACME waits for secure certificate provisioning, then expand M01/M02/M03/M05 into the domain→certificate→proxy chain, then complete forwarding variants, access policy, diagnostics and rollback. Integrate fixed-version mature engine with dependency/license inventory. Exit: actual IPv4/6/WebSocket/TLS/error/renewal tests, fields traceable to baseline.
4. **Identity and guarded execution**: M07/M16/M17/M18 plus user/roles/object ACL, vault adapter and strong approval. Implement MCP 2026-07-28 per-request metadata/discover/transport/auth separately from Host/Client, then real model adapters with explicit local/cloud consent and budgets. Exit: external read conformance; no write tool appears before its own closed-loop tests.
5. **Connectivity and protection**: M04/M19/M20/M22/M23. Isolated workers, Coraza fail behavior, gRPC streams and connector accounts/quotas. Exit: real NAT/streaming/reconnect/fault/resource tests; no invented account interoperability.
6. **Storage and media**: M12/M13/M14/M15/M21/M24/M25/M26. Secure shared paths, filesystem boundaries and restore contracts; client interoperability and network discovery. Exit: uploads/cancellation/locks/recovery verified on actual clients.
7. **Container and automation**: M06/M27 plus production M08/M09/M10. Docker proxy validates mounts/privilege effects, tasks use typed actions, audit/diagnostics rotate and redact. Exit: no unrestricted socket/shell, existing volumes preserved, truthful job/compensation results.
8. **Release/platform qualification**: actual NAS/router/Windows/Linux/macOS targets, performance budgets, 72h soak, signed updates/backups, full six-language/four-theme state/accessibility regressions and task UX comparison. Exit: acceptance ledger passes and explicit platform gaps closed or separately accepted; approved publishing workflow/signing/registries configured.

No published timeline or token budget is inferred from module counts. Prototype resources, throughput and compatibility remain unmeasured until fixed-hardware tests exist.


## Current user priority: complete account lifecycle

Entry/menu05f203e and private persistence/live authority3f9d4be are verified. The enrolled-login slice now has actual synthetic owner/viewer GUI, shared-tab isolation and reviewed transport; see docs/evidence/account-login.md and current progress.md for final gates. This still cannot enroll or administer the user's real accounts. Next bounded plan: reauthenticated short-lived secret handoff and typed identity preview/execute/receipt/audit transaction, then actual account/profile/session administration and explicit local first initialization/recovery. Preserve last-active-unscoped-owner protection, auth-version invalidation, atomic state/version/unknown recovery and existing object ACL; no private install/apply helper may become an unapproved write bypass. Password blocklist provisioning and management HTTPS/credential transport are prerequisites for real initialization, not implicit defaults. Use isolated synthetic material; no real enrollment/credential changes without authorization. Preserve original navigation/soft pilot and stable baseline until their integration boundary is met.

Account continuation after service scope: profile/access/create/password/scope typed core/API/form stages are in the account worktree; protected credential GUI submission remains manual. Next implement a safe RAM-session list with no token/digest/client-network disclosure and typed reauthenticated revocation, retaining absolute30minute/restart-login semantics. Initial administrator creation and recovery remain local explicitly authorized procedures: prove private-directory/local capability custody, single-use random capability with absolute expiry and exact state binding, preserve exclusive lock and durable enrolled marker, reject pending/unknown migration, invalidate bootstrap/old epochs, never expose an unauthenticated remote reset path. Finalize these contracts/tests before enabling their APIs; do not call internal installIdentity a production enrollment/recovery path.

After session checkpoint: safe RAM session list and explicitly account-wide revoke-all are delivered; single-session/other-only controls remain tracked. Continue first local initialization and recovery. Before exposing a write path, settle and test physical/private-directory custody, one-use random expiring capability bound to exact store state, exclusive lock, durable enrolled marker/epoch, migration with no pending/unknown jobs, ambiguous-save recovery and bootstrap invalidation. Prefer a local-only entry until protected transport is provisioned; no unauthenticated remote setup/reset endpoint. No user real administrator/backup/password procedure is executed by development fixtures.

Current continuation after local lifecycle: bounded local first initialization/intact-owner recovery and exact interrupted completion are implemented and awaiting final stage closure in the account branch; historical pending lists above describe earlier checkpoints. Next user-authorized priority is single-session and only-other-session revocation, retaining last-admin/authority/unknown safety, then full combined account workflow verification. General corrupted identity/qualified backups, schema1 migration, actual Linux/Windows, self password, deletion, full RBAC/Passkey/transport remain tracked. Protected browser new-credential entry/confirmation/submission stays pending human handoff; continued development is not that handoff or permission to change real identities. Stable/vault/navigation pilot remain separate.

Current after selective-session qualification: single/other-only/ALL native/API/actualGUI slice is implemented and independently reviewed with two verified fixes. New explicit user priority is the isolated reference-layout pilot, now produced at Happy-layout-reference102e658 and waiting screenshot review; this does not authorize global visual promotion. Next functional account work remains qualified corrupt/missing identity/backup and schema1 migration policy/design before any write, combined account workflows, self-password/deletion and scoped roles. No unauthenticated remote reset, real identity or new browser-credential permission is inferred. Old stable/vault/soft-nav stay independent.


## After read-only recovery inspection

Read-only local -recovery-inspect is implemented; it is not an application authority. Next small security stage must settle independently provisioned recovery proof and authenticated backup-origin/identity policy, then harden the old OS/TTY-only recover/resume path before enabling corrupt/missing-store restore or reversible schema1 apply. Do not authorize from a verifier/checksum supplied by the same untrusted backup, nor add a remote reset endpoint. Existing trusted-current-password proof can qualify an intact-store path only; it cannot solve total credential loss/corrupt identity. Forgotten-password recovery remains required in final scope, with explicit provisioning/backup lifecycle and testable fail-closed migration. Preserve synthetic fixtures, protected new-browser-credential handoff and independent stable/visual branches.


## Recovery authorization correction and containment

Correction:4521cb3 local recover required a valid active unrestricted administrator ACCOUNT, not verification of its existing password. Resume also used OS/TTY and unsigned journal checks only. The relevant source remained unchanged through772fca6; earlier “valid administrator credentials” wording was overbroad, not a new code regression. New synthetic tests reproduced actual credential-free reset/unsigned continuation RED. CLI plus public core Preview/PreviewFile/Execute now refuse these writes (local_recovery_authorization_required); old reachable planner recovery branches are removed. First initialization remains only for non-enrolled valid state without marker/pending/unresolved jobs. Interrupted evidence is preserved and ordinary startup remains fenced. Fully authorized forgotten-password/corrupt backup recovery remains required but unavailable until independent proof and authenticated provenance are provisioned; do not delete files or treat checksum/TTY as credentials. Existing authenticated account/password APIs are distinct. See evidence/recovery-containment.md for final tests/review; no real identity or new GUI credential action.


## 独立恢复证明契约阶段

安全默认已明确：预先登记的独立Happy恢复证明必需，OS管理员身份不能单独接管；这不是生成/登记真实因子的授权。新增隔离`internal/recoveryauth`使用Go标准库Ed25519、严格有界规范JSON和原子一次性账本契约，生产仅不可用构造器，不接CLI/HTTP/MCP或账户文件写入；所有安全结果均为validation-only且无应用授权。合成提供方只在测试文件中。实际恢复、受保护登记和持久账本、认证备份来源、schema1迁移应用仍未完成；不能以签名验证代替完整恢复。四主题/Logo独立等用户评审，不合并。最终验证与限制见[evidence/recovery-proof-contract.md](evidence/recovery-proof-contract.md)，27模块完整验收数保持0。

最终本阶段门禁：314原生Test函数/5fuzz种子目标/61前端，完整race及format/lint/typecheck/build/vet通过；新证明层10轮race与591517次有界fuzz、六目标编译通过。独审发现的Binding诊断泄漏已RED→GREEN修复。Go扫描0可达/0导入包，未导入模块级OpenPGP公告保留；真实生产恢复仍关闭。


## 当前交付点 · 2026-11-01 Docker优先预览

只恢复Happy；Docker独立工作树基于整合预览4b1580a。已实现本地构建Dockerfile/Compose、显式容器绑定、无授权副作用的就绪检查、非root私有卷、首次管理员终端确认和私有输入/冷备份脚本。已验证arm64原生容器、amd64构建及模拟运行、初始化/登录/重建持久化/旧会话失效/停止启动；319原生Test函数、5fuzz种子目标、73前端完整门禁通过。未完成：原生x86/NAS/长期断电资格、完整27模块、生产恢复及OS镜像CVE扫描。下一步先交可构建源码包，再按完整台账推进跨容器业务网络与其他实质模块。其他平台与既有六目标CI不取消。证据见[evidence/docker/README.md](evidence/docker/README.md)。


## 2026-11-01 受控业务网络阶段（独立分支，候选资格仍有缺口）

工程 `Happy-business-network` / `feat/business-network`；原生策略提交 d178ede、管理面隔离修复12cd617、六语配置与交互8d846a5。实现 private-v1：明确 RFC1918 IPv4 监听、来源 CIDR、目标网段、可选 HTTP Host、已初始化非受限管理员、无私网预览连接、批准单次消费、先停用再更策略、管理端口及转发链保护、复制隔离和持久化未知结果保护。容器通配管理绑定若未显式隔离管理网，则禁用私网能力；受保护模式按实际 socket 的本地目的和远端来源在 HTTP 前拒绝业务网，不能用 Host/Origin 伪造绕过。

实际通过：完整 Go vet/race、新管理/重启故障定向 race；当前331个原生 Test 函数、5个既有 fuzz 种子目标；76前端测试、格式/lint/typecheck及支持的Vite config runner构建；六目标交叉编译；本机真实浏览器24偏好组合、字段错误焦点、取消焦点、窄屏/Tab；arm64原生隔离 Docker 的 TCP/HTTP/UDP、源拒绝、停用、重启、管理 API 直接访问拒绝。Docker 本轮候选通过已验证本地运行层＋新交叉编译二进制构建，不冒称最新完整源码镜像已重建。原生下拉菜单 popup 选项键盘操作仍须人工验收。

安全扫描：Go0可达/0导入包，未导入OpenPGP模块公告保留；npm生产依赖0，开发链13项moderate（minimatch新公告，未强制破坏性降级）；OS镜像实扫223项（Critical1/High48/Medium89/Low83/Unknown2），不等于安全清零。Critical的MiniZip组件在Debian该版本不构建，其他项与tzdata修复仍待逐项处理。

准确阻碍：完整 Dockerfile 源码构建在官方镜像元数据解析停留超过十分钟，已只中断本项目该构建；早期 macOS bind-exec/mmap 测试遗留3个内部peer与1个扫描器容器，Docker未确认退出/清理，未重启守护进程或修改其他服务。最新 image-local 测试运行正常并已清理其自有资源。旧4份交付物/v0保持不变；本轮尚不替换用户下载包，待干净源码镜像资格和环境收尾后版本化更新。详见[evidence/business-network/README.md](evidence/business-network/README.md)、[业务网络说明](business-network.md)。27模块仍0完整/8部分/19未实现；其他平台与CI保留。


## 当前下一有界网络阶段

私网HTTPS上游/受限WebSocket的真实组合已验证；见evidence/private-secure/README.md。宿主127显式映射已实测但未形成可用业务通路，须下一阶段设计独立受限入口适配或明确入口profile，证明管理隔离、NAT来源、正/负/停用/重启，不能放宽旧管理prefix约束或把ports声明当功能完成。AMD64子manifest跨构建/模拟执行与原生x86/NAS分开；其OS包扫描未做。不要继续操作3旧D-statepeer或重启OrbStack，等待独立维护窗口。完整27模块与平台CI范围保留。


## 受限回环入口阶段后的下一可用业务模块

当前固定HAProxy入口的ARM64宿主127→已批准私网TCP/HTTP→HTTPS/WS已实测，不再将直接ports的失败当当前唯一状态。下一阶段转回M02可用反代业务闭环：优先标准80/443目标支持、可用的域名/路径规则及诊断/停用恢复，而不是继续扩通用安全底层。下游TLS/ACME先满足私钥/生产凭据契约，未授权真实接入前继续隔离测试；全部27模块及其他平台完整范围保留。通用UDP入口、IPv6、更大UDP与原生NAS仍为明确后续验收项。3个旧peer维护仍单列，勿重启引擎或碰其他服务。

## 合成证书/签名器配对契约（内部只读）

新增默认未配置的内部签名器引用/租约契约，合成测试覆盖Ed25519/P-256/RSA-PSS真实随机挑战、精确证书材料指纹、身份/会话/对象/配置版本绑定、锁定轮换停用、取消/并发/清理与错误恢复。无HTTP/UI/MCP入口、私钥输入持久化、真实凭据或前端TLS；报告不构成审批/授权，信任和吊销未验证。独审修复旧元数据指纹信任缺口并明确点时观察、回调协作和内存清理边界。证据[evidence/signer-pair](evidence/signer-pair/README.md)。

M02/M05仍部分、全27仍0完整/8部分/19计划。下一安全范围为合成暂存/审批/未知回执事务及共享监听全部受影响规则权限，不自动接入真实提供方或启用TLS。原OS43High、平台/远端CI/人工资格缺口保持。

## 合成签名器引用事务（内部，非生产托管）

已实现受限RAM暂存→独立审批→单次提交/取消及元数据回执查询；主体/会话/身份与配置版本、证书/签名器版本、源代次/发布头和同监听全部HTTP规则绑定。实际配对证明不替代审批；未知结果保守保留、同键不重放、监听隔离、锁定轮换/过期/撤销/并发均有合成测试。生产提供方仍nil，无新增HTTP/UI/MCP/私钥持久化或TLS激活；confirmed仅指历史合成元数据发布。证据[evidence/signer-reference](evidence/signer-reference/README.md)。

跨重启的事务持久恢复尚未实现；RAM丢失后不推断授权。下一安全阶段是非秘密合成事务日志与故障重启核对，然后再进入受限合成TLS监听；实际凭据登记、生产托管/审计/备份反回滚仍需独立闭环。M02/M05仍部分、全27仍0完整/8部分/19计划，OS43High及平台/远端CI/人工资格未消除。

## 合成事务日志与崩溃后历史核对（非生产恢复授权）

新增可选私有、独立认证的非秘密事务日志；意图必须先经文件同步/原子替换/目录同步才可发布，结果持久化不确定时返回unknown并阻断继续。七个真实SIGKILL子进程窗口、18个网关写故障窗口、并发/损坏/权限/回滚/会话撤销与脱敏已测试；恢复后仅当前同主体/身份纪元的已认证管理员查询可信提供方历史，不能重放、接管旧会话审批或开启TLS。证据[evidence/signer-journal](evidence/signer-journal/README.md)。

生产日志认证方与签名器仍未配置；无真实私钥/凭据/ACME、额外挂载或对外入口。未配置独立反回滚锚点，因此重开日志永久只读核对，不允许恢复发布；有效旧备份可能遮蔽后续历史，缺失记录不等于未执行。实际进程崩溃证据为Mac ARM64，不代表物理断电、远端provider或其他原生平台。M02/M05仍部分，全27仍0完整/8部分/19计划，OS43High/模块公告/其他资格缺口保留。

下一安全小阶段按既定M05→M02计划进入合成共享监听TLS绑定与失败保旧契约；真实提供方持久性/托管/审计/反回滚及生产接入继续单列，不以日志替代真实授权。

## 合成共享监听TLS绑定模型（不是实际前端TLS）

已实现独立用途封印、同监听全部规则/域名覆盖、当前模型版本及源版本校验、单次审批与核心一次性原子替换。模型租约可并发借用，替换后旧租约保留不可变旧版本至释放；已知准备/验证失败保留旧绑定，替换后未知结果阻断新获取，回滚必须新审批/新版本。源撤销/过期、规则变更/删除、晚到/重复回调、日志失败与重启不恢复绑定已测。独审清理失败跨监听传播缺陷已RED→GREEN修复；见[evidence/shared-tls-model](evidence/shared-tls-model/README.md)。

本轮无TLS套接字/cryptoTLS配置/真实私钥/提供方/ACME/UI/API/MCP/额外挂载；模型声明actualTLS:false和activationAvailable:false，不能认为既有HTTP已被加密。实际TLS握手/信任/WS方案仍未实现。下一安全阶段：进程内合成材料与内存传输的协议适配测试；真实前端开放/生产托管另验。M02/M05仍部分，全27仍0完整/8部分/19计划，历史OS43High/模块公告/平台/远端CI/人工资格保留。

## 实际TLS协议的内存传输验证（生产接入边界已明确）

已以进程内短期合成材料/net.Pipe完成真实TLS1.2/1.3 × Ed25519/P256/RSA2048握手及二进制加密往返；显式独立测试CA、标准链/主机/时间校验、库存DER/SPKI/key pin、错误信任/身份/算法版本/提供方拒绝、取消/超时/关闭、轮换新旧连接和撤销均有实际协议测试。排队取消与签名尚未退出提前释放租约问题已RED→GREEN修复，握手join后才移交/释放。证据[evidence/memory-tls](evidence/memory-tls/README.md)。

actualTLS:true仅指synthetic-memory-tls，externalListener:false/productionReady:false/testRootsOnly:true；无实际前端监听/用户私钥/生产提供方/ACME/系统信任/API/UI。生产接入需用户选择真实托管/解锁/备份反回滚与实际前端/信任部署配置，不能用测试根或合成因子代替。当前已达该边界，不继续无限合成TLS层；下一优先M08+M02 Web访问日志及保留轮转，备用M06类型化内置调度，均沿已定全量台账且只用隔离数据。M02/M05仍部分，全27仍0完整/8部分/19计划；OS43High/模块公告/平台/远端CI/人工资格保留。

M08最终验证补记：bb421b7运行时代码完整门禁通过（core race253.314s/server22.168s，102前端）；六目标18编译加WinAMD64/LinuxARM64核心测试编译、10轮日志race、actionlint/扫描/设计审计通过。干净源码ARM64镜像17d94a05…完整构建及真实隔离Compose访问日志持久化/过滤/0600/保留16/停采与原网络入口全回归通过，自有临时资源清理确认。记录[evidence/access-log/results.md](evidence/access-log/results.md)。无上传物料、真实日志/账户/生产配置或旧服务变更；M08仍部分，OS/平台与容量性能资格保留。

M06最终补记：运行时代码1b0e74e干净源码ARM64镜像6bb67214…完整构建与真实隔离Compose通过，包括实际10秒内置快照、默认关闭/批准幂等、私有投影/0600同卷、停用/重启不重放/旧会话拒绝；原网络与日志全回归通过，自有临时资源已清理。官方严格设计审计对精确干净源码0问题。证据[evidence/scheduler/results.md](evidence/scheduler/results.md)。全27当前0完整/9部分/18计划，无交付上传或真实服务/凭据更动，OS/平台等限制保持。
