# 新控制台第三期（网站组）实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 设计文档第 8 节分期的第三期——网站组四个页面迁入新控制台：Web 服务、公开证书、WAF、gRPC；旧控制台在 `/legacy/` 照常可用；每页六语言、真浏览器核对。

**Architecture:** 沿用第二期的共享地基：`features/services/model.ts` 的通用预览—确认—执行（`POST /api/preview` → `POST /api/execute`）、`useServices`（30s 轮询）、`AppDialog`/`AppSwitch`/`AppTable`（TanStack Table v8 可排序）、`ChangeReviewDialog`；会话双戳（`X-Happy-Session`/`X-Happy-Owner`）已由 `request()` 统一携带。页面放 `features/sites/`。

**Tech Stack:** 同第二期（Vue 3.5、TS strict、TanStack Query v5 + Table v8、Reka UI、Vue I18n 11、Vitest + happy-dom）。

**Spec:** `docs/superpowers/specs/2026-12-23-frontend-redesign-design.md` 第 6 节信息架构（网站组）、第 4 节各模块描述、第 8 节分期。

## Global Constraints

- 与第二期相同：真浏览器核对每页（配方见 [[happy-dev-toolchain]] 与第二期计划）；六语言键集合一致（enforces by tests/locales）；每个提交单独可构建、测试通过；提交到 `handoff-execution`，不推送。
- HTTP 服务的增改走通用 `/api/preview`→`/api/execute`，payload 保留本页不编辑的 stored 字段（同转发的做法）；服务端拒绝码逐个映射。
- 布局三规则继续适用：容器查询排版、同行卡片等高、表格不裁切；每页 390 与 900–1300 宽度核对。

## Tasks

**接口梳理结论（2026-12-24/25，代理核对 `internal/server` + `web/src`）**：
- 服务增改全部走通用 `/api/preview`→`/api/execute`→`/api/cancel`（Plan/Job 形状与第二期一致）；`/api/services` 已带 `httpDiagnostics`（code/status/at/requests/responses/rejected/failures/backendPool/backendDNS），诊断码清单见 `web/src/service-http-model.ts` 的 `diagnosticMessage`。
- HTTP spec 字段全集与跨字段规则（action=proxy|redirect|text、static 独立 kind、CORS/响应头/传输预算/后端池与 DNS/明文策略/业务认证/网络 ACL）记录在代理报告；校验镜像 `internal/core` 的 validate 家族。
- 业务认证走独立三段：`http/auth/stage`（users 1..8）→ `http/auth/preview {spec, stageId}` → 通用执行。
- WAF 六端点：`GET http/waf?service=`、`stage`（2 分钟）→ `preview`（启用要 stageId；停用不要；回滚要 rollbackRevision）→ `execute`/`cancel`/`receipt`；策略 ≤64 规则（变量×阶段矩阵）+ ≤8 豁免 + 五项预算；每服务一个绑定、全局 ≤16。
- gRPC：spec 仅 `name,kind,listen,target,enabled,grpc,frontendProtocol,httpHost`；`grpc.version` 两态（loopback-h2-v1 / private-upstream-h2-v1）、路由 0..8、PEM 预算 32 KiB；`POST /api/grpc/upstream-health` 探活（owner+双戳）。
- 证书：`inspect`（pem|der + 可选 hostname → CertificateReport）、`read`（存量清单读回）、`preview {name, pem|der, enabled}`（服务端算 SHA-256）、`export`（非 JSON：PEM 附件下载，需双戳）、`restore-preview`（需历史快照）。
- 前端 TLS（`/api/http/tls*` 一族：材料、设备门、文件源、手动保管、配对续期、托管收发）是独立子系统，本期**保留在旧控制台**；Web 服务页对 `frontendProtocol:"https"` 原样保留并标注（第二期私网表单的先例）。

### Task 1: 公开证书页

`/sites/certificates`（路由名 `certificates`）。清单（certificate 类服务：名称、启用、SHA-256、导出、启用开关）；导入对话框（格式 pem/der、文件选择、可选主机名）→ `inspect` 报告展示 → `preview {name, pem|der, enabled}` → 复核 → 执行；导出走非 JSON 下载（fetch + 双戳，读 `Content-Disposition` 文件名）。**恢复（restore）需要历史快照数据，第一期不做**——页面对存量服务显示说明，恢复仍在旧控制台（保留并标注）。

**实现说明（2026-12-25，已完成）**：
- 模型 `features/sites/certificates/model.ts`：清单取 `/api/services` 里 `kind=="certificate"` 的服务（spec 即 `{kind,name,enabled,certificatePEM,certificateSHA256}`，无 listen/target）；`inspect` 报告逐字段严格解析（链内每张证书的 subject/issuer/serial/SAN/算法/有效期/timeStatus、hostnameStatus、chainStatus、renewalWindow）；`preview` 走 `/api/certificates/preview {name, pem|der, enabled}`（服务端算 SHA-256），返回 ServicePlan 后走通用执行。`api.ts` 新增 `download()`：非 JSON 应答按原样带回并解析 `Content-Disposition` 文件名，同样携带会话双戳。
- 页面：清单表（名称、指纹前 12 位+尾 4 位、部署状态、启停开关、导出）；导入对话框先「核验」（inspect 报告内嵌展示：有效横幅、链状态、可选主机名匹配、每张证书一行）再「保存」进复核；复核标题按动作分键（导入=保存证书、开关=部署/停用）；启停走通用 preview→复核→execute。文件读取 pem 为文本、der 转 base64，512 KiB 上限先行于服务端。
- 验证：模型 6 测（清单过滤、报告严格解析、inspect/preview 请求体、导出文件名、拒绝码映射）+ 页面 5 测（清单与指纹缩短、经复核停用、无材料先行拒绝、核验→保存→复核→执行、只读成员）；happy-dom 的 File 注入走 `Object.defineProperty(files)` + change 事件。真浏览器核对随后（Task 5 一并跑在真容器上）。

### Task 2: Web 服务页

`/sites/web`（路由名 `web`）。HTTP 类服务（action：proxy/redirect/text）与静态站点的清单与增改；表单按 action 分节，校验镜像服务端（`internal/core` 的 http 校验函数）；backend DNS、TLS、业务认证、WAF、gRPC 字段按第二期私网表单的先例：原样保留并标注，编辑进本页表单的对应小节或留在旧控制台（以接口梳理结论为准）。

**实现说明（2026-12-25，已完成）**：
- 模型 `features/sites/web/model.ts`：清单取 http 与 static 两类（`parseWebService` 读 action、host 去端口、明文策略、并把未编辑的高级字段列成 `advanced` 清单——httpCORS/httpTransfer/backendPool/backendDNS/httpAuth/network/frontendProtocol/httpResponseHeaders/staticPolicy）；`payload` 按形状剥离（action 改变时旧字段随之删去，与旧前端 `service-payload.ts` 的剥离规则一致：非 proxy 删上游 TLS/webSocket/CORS/传输/后端池与 DNS，redirect 删 httpText/httpResponseHeaders/httpAuth，text 删 pool/DNS/CORS/transfer，http↔static 互删各自的字段）；`changes` 生成复核行（新建时空值行不出现）。
- 校验镜像：业务域名（小写标签、≥2 段、非 IP、非 *.localhost、`*.` 通配）、路径前缀（/ 开头、无 //、无 % ? # 空格、无点段、无尾斜杠）、重定向 URL（http(s)、≤2048、可打印、无 \ 与 #、带路径、**权威与 target 逐字相等**——含端口，服务端 `u.Host != s.Target`）、目标端口≠监听（redirect_loop）、text 状态码白名单与 8192 字节、wsSeconds 1–3600、管理入口占用。
- 页面：清单（动作/保留徽标/业务域名/指向/状态+`httpDiagnostics` 观测文字/启停/编辑），筛选与搜索沿用转发页模式；编辑对话框按 action 分节（proxy：上游、TLS、转发头、WebSocket；redirect：URL、码、查询串、目标；text：状态码+正文；static：站点标识）；高级字段在编辑框与行内都如实标注「保留」。`AppTextarea` 新组件（多行正文）。
- 真浏览器验证：建代理服务（经复核、启用开）→ `curl -H "Host: web.example.com:18090"` 得到真实上游的 `backend-ok`，不带正确 Host 得 421/`host_not_matched`（诊断文字同步显示）——业务域名路由与观测文案都对。手机宽度核对通过（发现并修复：phone-only 缺样式块、端点在手机上被折行截断——两个端点各自 nowrap）。

### Task 3: WAF 页

`/sites/waf`（路由名 `waf`）。`/api/http/waf*` 六端点；按梳理结论定展示与编辑范围。

**实现说明（2026-12-25，已完成）**：
- 模型 `features/sites/waf/model.ts`：状态逐字段解析（status 九态、last 观测、versions 历史）；策略矩阵镜像（变量×阶段表、detectSQLi/detectXSS 不得带匹配式、rx 需合法正则、匹配式禁引号/反斜杠/百分号、豁免路径与方法约束、五项预算的范围）；流程 stage（2 分钟）→ preview（启用要 stageId、停用不要、回滚要 rollbackRevision）→ execute/cancel。
- 页面：服务选择（datalist 只列合格的代理服务：http+proxy、无传输预算、无 WebSocket）→ 状态卡（九态、请求/拦截、版本、最近命中、恢复锁提示）→ 策略编辑器（模式、规则行、豁免行、五项预算）→ 服务器复核（模式/规则数/摘要/restartRestore 提醒）→ 应用；历史版本卡与回滚流程齐备。
- **真浏览器发现**：策略必须携带 `version: "coraza-typed-v1"`——服务端精确键解码缺它即拒。补上后端到端验证：给真实代理服务 web 绑定 detect 模式单规则（REQUEST_URI contains admin）→ 复核 → 生效中（版本 5、历史 r5）→ `curl /admin` 后状态请求计数 +2、拦截 0（detect 如实不拦）。
- 测试：模型 5（矩阵、规则/豁免/预算检查、拒绝码）+ 页面 3（状态读取、暂存→复核→绑定、停用免暂存）；harness 按路径匹配（查询串丢弃），WAF 桩用纯路径键。

### Task 4: gRPC 页

`/sites/grpc`（路由名 `grpc`）。gRPC 类服务的清单与上游健康（`/api/grpc/upstream-health`）。

**实现说明（2026-12-25，已完成）**：
- 模型 `features/sites/grpc/model.ts`：spec 仅 grpc 允许的七个顶层字段；`payload` 里 `primaryService` 是独立字段（走主 target 的默认服务），serviceRoutes 0–8 条且服务名不得与 primaryService 重复、目标不得等于自身 listen/target（服务端逐字拒绝，真浏览器发现）；私网版本须给规范 RFC1918 前缀（/24–/32，掩码对齐）；探活按 {name, version=配置版本, service?} 调 `/api/grpc/upstream-health`，五种结果与拒绝码如实呈现。
- 页面：清单（版本/路由数/指向截断/启停/探活/编辑）+ 编辑器（版本、端口、两个上限、网段、证书名、根证书、前端 TLS 发布、主服务与路由行）；路由行的证书名默认继承主证书名；客户端问题摘要整段显示（无告警也不静默）。
- 真浏览器验证：建「回环上游」代理（经复核）→ 列表如实显示；探活在普通 HTTP 实例上被拒并如实提示。渲染缺陷两处修复：`phone-only` 因页内样式与工具类加载顺序竞争在桌面泄露——规则全局化进 base.css 并从各页移除；指向列内容溢出到相邻列——截断加 title。
- 测试：模型 6（清单、网段、范围、payload 字段集与路由绑定、拒绝码）+ 页面 3（清单与探活拒绝、创建经复核、只读）。

### Task 5: 收尾

总览侧卡接入网站组数据（若 /api/overview 需扩展，另改后端）；文档核对；重建本地容器；按第一、二期的方式记录验收。

**实现说明（2026-12-25，已完成）**：
- 文档核对：网站组四页的指南（frp 两篇等）与产品一致，无旧页面指涉需要改；DESIGN/UX-CONTRACT 按既有决定留待第 7 期。总览的网站组侧卡留待其模块分期（总览接口本就按模块接入，无占位）。
- **验收记录（2026-12-25，镜像 `happy:local-3bd1281b`，一次性容器 `happy-accept3`（只读根文件系统、cap-drop ALL、no-new-privileges，16698），真实浏览器输入）**：
  1. ✓ 全新容器（普通 HTTP）→ 首设 → 建管理员 → 直接进入总览。
  2. ✓ 四页（/sites/web、/sites/certificates、/sites/waf、/sites/grpc）在容器内全部渲染、无原始键名。
  3. ✓ 各页的真实流程在任务实现时已逐页核对：证书导入（openssl 自签链 → 核验 → 复核 → 部署 → 导出）、Web 服务代理（真实上游 backend-ok、业务域名路由与 421 如实拒绝）、WAF（真实 Coraza 引擎绑定 detect 规则、请求计数与历史版本）、gRPC（经复核创建、探活拒绝如实）。
  4. ✓ 前端 237 测试、typecheck、lint 全过；容器内 `./internal/server` 全量（291s）与 `./internal/identity` 全绿；镜像从分支头构建成功（双前端 lint/typecheck/test + Go 构建）。
  5. ✓ 本地容器 `happy-local` 重建为 `happy:local-3bd1281b`（数据卷沿用，password-policy.json 保留；容器从首设开始，等所有者初始化；健康检查带 `-listen 127.0.0.1:16667`）。
- 阶段移交：前端 TLS 管理（设备门、配对续期、托管收发等 `/api/http/tls*` 一族）仍在旧控制台，Web 服务页对 `frontendProtocol` 保留并标注；证书恢复与快照历史、转发规则的网络策略编辑之外的 CORS/传输预算/后端池/业务认证小节，按各页说明留待后续任务。

---

**实现说明**：随各任务完成回填（接口形状、真浏览器发现、验收记录）。
