# 新控制台第二期 实施计划（网络）

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 「网络」分组的五个入口（端口转发、DDNS、STUN、Cloudflare Tunnel、FRP）都由新控制台接管，新建、修改、启停、诊断与结果回读在真实浏览器里走通；这些页面在旧控制台里的用户可见功能不丢。

**Architecture:** 端口转发、DDNS、STUN、Cloudflare DNS 是同一种「服务」对象（`core.Spec`），走既有的通用接口 `POST /api/preview`（正文是一条完整的服务配置）、`POST /api/execute {planId, key, confirm:true}`、`POST /api/cancel {planId}`。新增只读的 `GET /api/services` 供页面读取配置与运行状态：`/api/state` 把作业、审计和最多 128 份配置快照一起带回，不适合状态表轮询。Cloudflare Tunnel（`/api/cloudflared/*`）与 FRP（`/api/frp-peer/*`、`/api/frp-local/*`）是独立子系统，沿用各自接口。

写入保持产品既有的审批契约：表单 → 服务端预览 → 明确的变更确认 → 执行一次 → 作业回执与读回；出错保留输入，结果未知时读回现状，不自动重试。

**Tech Stack:** 同第一期。表格从本期起用 TanStack Table v8（`@tanstack/vue-table ^8.21.3`，2026-12-24 核对）：v9 已经是 latest，但它的接口我没有把握，与第一期选 `vue-router ^4.6` 是同一个理由。

**Spec:** `docs/superpowers/specs/2026-12-23-frontend-redesign-design.md` 第 5、6 节。

## Global Constraints

- 产品没有「删除服务」的能力（服务只能停用），页面不提供删除。
- 页面没有编辑的字段原样回传（例如转发规则上的业务网络策略、其它模块的字段），换页面不丢配置。
- 第一期的布局三条规则与强调色纪律适用于每个页面。
- 每页同时提供六种译文，界面测试按可访问角色与文案定位元素。
- 提交到 `handoff-execution`，不推送。

---

### Task 1: 共享部分——`GET /api/services`、服务模型、对话框、开关、可排序的表格

**Files:**
- Create: `internal/core/services_view.go`、`internal/server/services.go`
- Modify: `internal/server/server.go`（路由）
- Test: `internal/server/services_test.go`
- Create: `console/src/features/services/model.ts`、`console/src/features/services/useServices.ts`、`console/src/components/ui/AppDialog.vue`、`console/src/components/ui/AppSwitch.vue`、`console/src/components/ui/useSortedTable.ts`
- Modify: `console/src/components/ui/AppTable.vue`（表头排序）
- Test: `console/tests/features/services/model.test.ts`、`console/tests/components/ui/dialog.test.ts`、`console/tests/components/ui/sortedTable.test.ts`

**Interfaces:**
- `GET /api/services`（需登录，只读）→ `{version, appliedVersion, writeBlocked, canWrite, services[], runtime{}, forwardingDiagnostics?, httpDiagnostics?}`。`services` 是当前成员可见的服务配置（原样的 `core.Spec`），`runtime` 是各服务的运行状态；不带作业、审计和快照。空集合序列化为 `[]` 与 `{}`。`canWrite` 与 `/api/state` 里的同名标志同义：未受限的所有者。

- [x] **Step 1: 写失败的测试**：`TestServicesNeedASessionAndAreReadOnly`、`TestServicesListWhatThePrincipalMaySeeWithoutHistory`；`console/tests/features/services/model.test.ts`（读取、拒绝、预览/执行/取消的请求形状、拒绝码到文案）、`console/tests/components/ui/dialog.test.ts`（对话框的命名与焦点、开关、排序）
- [x] **Step 2: 跑测试确认失败**
- [x] **Step 3: 实现**：`internal/core/services_view.go` 的 `Services(p)` 直接复用 `Snapshot(p)` 的按主体裁剪（可见服务、运行状态、转发与 HTTP 诊断），另带 `version/appliedVersion/writeBlocked`；`internal/server/services.go` 加 `canWrite`（与 `/api/state` 的 `writeCapability` 同义）。控制台侧：`features/services/model.ts`（`StoredSpec` 原样保留服务的全部字段——页面只改自己认识的键）、`useServices.ts`（TanStack Query，30 秒轮询）、`AppDialog`（Reka UI，焦点移入与归还、Escape/遮罩关闭，busy 时不可关）、`AppSwitch`（role=switch）、`AppTable` 加排序表头（TanStack Table `getSortedRowModel`，`aria-sort`，第三次点击回到页面顺序）
- [x] **Step 4: 跑测试确认通过**（主机 `internal/server` 全绿；控制台 135 个测试全绿）
- [x] **Step 5: 提交**

### Task 2: 端口转发页

**Files:**
- Create: `console/src/features/network/forwarding/model.ts`、`console/src/features/network/ForwardingPage.vue`、`console/src/features/services/ChangeReviewDialog.vue`、`console/src/locales/{六种语言}/network.json`、`console/src/locales/{六种语言}/services.json`
- Modify: `console/src/app/router.ts`、`console/src/app/navigation.ts`、`console/tests/support/harness.ts`（路由表）
- Test: `console/tests/features/network/forwarding/model.test.ts`、`ForwardingPage.test.ts`

**Interfaces:**
- 路由 `/network/forwarding`（名称 `forwarding`）；侧栏「端口转发」指向它。
- 规则字段：名称、协议（TCP / UDP）、监听地址（`127.0.0.1` 或 `::1`，端口 1024–65535）、目标地址（同上）、是否启用；TCP 另有最大连接数（1–64）与空闲超时秒数（1–300），UDP 另有空闲超时秒数（1–300）与最大会话数（1–32）。不填限制时用产品默认值（TCP 64 / 60，UDP 30 / 32）。
- 写入：表单 → `POST /api/preview` → 变更确认（列出改动前后）→ `POST /api/execute` → 作业回执 → 读回列表。启停走同一条路，确认框只说明即将开始或停止监听。
- 服务端拒绝码按原样翻译成一句话（`invalid_spec`、`listen_conflict`、`forward_cycle`、`tcp_policy_change_requires_stop`、`management_target_denied`、`capacity` 等），未知码用通用错误。

- [x] **Step 1: 写失败的测试**：`console/tests/features/network/forwarding/model.test.ts`（规则的解析与回填、表单校验、payload 只改认识的键、改动列表）与 `ForwardingPage.test.ts`（列表与筛选、只读成员、新建走确认、服务端拒绝保留表单、重名先拦、开关启停、结果未知）
- [x] **Step 2: 跑测试确认失败**
- [x] **Step 3: 实现**：`features/network/forwarding/model.ts` 与 `ForwardingPage.vue`、`services/ChangeReviewDialog.vue`（改动前后逐字段对照，只启停时改用启停的问法）、路由 `/network/forwarding`、侧栏入口、总览页「新建端口转发」与转发行的「查看」指到新页
- [x] **Step 4: 测试、类型检查、lint 通过，并在多个宽度的真实浏览器里核对**（2026-12-24，全新实例：设置页建号 → 直接进总览；新建 `web 127.0.0.1:18080 → 127.0.0.1:8081` 确认框逐字段列出后应用，`nc` 证实监听出现；开关停用/启用文案正确、监听随之开关；编辑只列两处改动；重名在请求前被拦；预览拨号目标失败（`target_unreachable`）时表单保留输入并说明原因——为此把该码译成六语言文案；390/900/1280 三个宽度截图核对，390 下监听/转发到两列收起、路由移到名称下方——首轮 390 把端点挤成竖排字符，已修）
- [x] **Step 5: 提交**

### Task 3: DDNS 页

`/network/ddns`。两类记录：`fixture-v1` 的测试提供方与 `cloudflare-v1` 的 Cloudflare DNS（凭据引用、区域、记录）；「立即更新」走 `/api/ddns/cloudflare/{descriptor,preview,execute,receipt,read-current}`（`execute` 的 `confirm` 是计划 ID，返回 202）；只读巡检走 `/api/ddns/read-check/*`。

### Task 3: DDNS 页

`/network/ddns`。两类记录：`fixture-v1` 的测试提供方与 `cloudflare-v1` 的 Cloudflare DNS（凭据引用、区域、记录）；「立即更新」走 `/api/ddns/cloudflare/{descriptor,preview,execute,receipt,read-current}`（`execute` 的 `confirm` 是计划 ID，返回 202）；只读巡检走 `/api/ddns/read-check/*`。

**实现说明（2026-12-24，已完成）**：
- 列表列出两类记录（提供方、指向、记录内容、状态、开关）；`parseRecord` 严格解析（provider、recordType 只认已知值），表单校验镜像服务端规则（fixture 的端点/域名/双族地址/TTL、Cloudflare 的凭据引用/32 位十六进制 ID/小写记录名/同族规范地址）；payload 按 ddns 的「恰好形状」规则只带这四个键。
- 「立即同步」：`/api/ddns/fixture-preview` → 确认对话框（一次性发送的说明）→ 通用 execute → 成功后提示可核对，核对走 `/api/ddns/verify-fixture`；「立即更新」：`preview {readConsent:true}` → 无改动（noOp）时按钮禁用，有改动显示前→后 → `execute {confirm: planId}`（丢答复时用同一 key 取回执，不重发）→ `read-current` 显示读回内容与是否与目标一致。
- 定时核对只对 Cloudflare 记录显示——`PrepareDDNSCheck` 需要 Cloudflare 凭据做真实 DNS 读，fixture 记录永远 `auto_check_unavailable`（真实浏览器核对发现，按钮原先对两类记录都显示）。
- 手机宽度的指向/记录内容两列收起，路由移到名称下方——与转发页同一修法（首轮 390 宽度把端点挤成竖排字符）。
- 测试：模型 8 个 + 页面 6 个；真实浏览器 + 本地 fixture 提供方（实现 happy-ddns-fixture-v1 协议的最小 HTTP 服务，见 `.cache/tmp/happy-ddns-fixture.py`）验证：建号 → 建记录 → 同步（提供方日志 hello/apply/receipts/records 全见到）→ 核对「一致」；390 宽度核对。

### Task 4: STUN 页

`/network/stun`。`stun` 服务的配置（服务器、传输、超时、尝试次数）与「探测」：`/api/stun/probe-{preview,execute,result,cancel}`；结果里的映射地址是总览页公网地址的来源。

### Task 4: STUN 页

`/network/stun`。`stun` 服务的配置（服务器、传输、超时、尝试次数）与「探测」：`/api/stun/probe-{preview,execute,result,cancel}`；结果里的映射地址是总览页公网地址的来源。

**实现说明（2026-12-24，已完成）**：
- 配置走通用预览-确认-执行；payload 保留 UDP 传输的「省略」拼写（显式与省略哈希不同，`keepUDP` 规则照搬）；表单校验镜像服务端（端口 1024–65535 且不得为管理端口、超时 500–3000、次数 1–3、TCP 恰为 1）。
- 探测走专用四端点：`probe-preview {name}` → 确认对话框（说明向哪个服务器发一次绑定请求）→ `probe-execute` → 每 700ms 轮询 `probe-result` 直至结束；成功后与会话内上一次观测比较（首次/相同/变了），失败按服务端错误码翻译（stun_timeout、stun_server_error 等十种）。结果未知如实提示，不自动重发。
- 页面读回不加 `/api/state`：探测结果直接来自 probe-result 的作业，比较对象存会话内存。
- 手机宽度的 STUN 服务器列收起，路由移到名称下方；按钮（探测/编辑）在手机上隐藏（与转发页同一约定）。
- 测试：模型 7 个 + 页面 6 个（含两次探测的相同/变了比较、失败按码翻译）；真实浏览器 + 本地最小 STUN 服务器（RFC 5389 Binding，`.cache/tmp/happy-stun-server.py`，离线与在线自测通过）验证：建号 → 建配置 → 两次探测（探测完成 → 地址变了——每次探测新临时端口，真实如此）；390 宽度核对。

### Task 5: Cloudflare Tunnel 页

`/network/cloudflare`。`/api/cloudflared/status` 与 `prepare/*`、`live/*` 两组预览—执行—回执；`live/*` 要求 HTTPS。

**实现说明（2026-12-24，已完成）**：
- 路由在 `/network/cloudflare-tunnel`。页面只读两组数据：`POST /api/cloudflared/status`（组件、凭据状态、隧道服务）与 `GET /api/services`（可写标记、配置版本、隧道可选的源服务）。新建走 `prepare/preview` → 复核对话框 → `prepare/execute`（confirm 即 planId），复核打开时编辑框保留草稿；取消走 `prepare/cancel`。
- 表单校验先行于服务端：名称、源服务必选、隧道 ID 须为全零以外的标准 UUID、发布域名须为合法小写域名（不得为 IP）。服务端只收「回环 127.0.0.1 的纯 HTTP、带业务 Host、无路径前缀」的服务作源，下拉只列合格的。
- **真浏览器核对发现的合同缺口**：`/api/cloudflared` 一族走 WebDAV 管理族的鉴权（`webdavManagementPrincipal`），除会话 Cookie 外必须携带 `X-Happy-Session`（会话戳）与 `X-Happy-Owner`（所有者戳）两个头，缺一个都是 401 `unauthorized`；401 又触发会话结束流程被弹回总览。控制台现在从 `/api/account/me` 的 `session.stamp`/`session.ownerStamp` 学得两个戳，`request()` 对所有请求统一携带（FRP 一族同此鉴权，后续直接受益）。
- 组件未安装时如实显示「不可用」并禁用新建；只读成员看到说明文字且没有新建按钮。
- 测试：模型 + 页面 6 个（缺组件的真实性、列表、经复核创建、服务端拒绝保留表单、客户端先行校验、只读）；真实浏览器验证：登录 → 侧栏进入不回跳、缺组件真相、手机宽度与标题。

### Task 6: FRP 页

`/network/frp`。中继端、连接端、访问端三组角色与普通 TCP、命名端口对、托管 STCP；接口最多、状态最细，放在本组最后一个做。

**实现说明（2026-12-24，已完成）**：
- 页面五张卡：本机状态（三角色实时况 + 本机守护徽标，5s 轮询）、接入角色（六个受管角色一张表：配置/启动/停止/清除，中继另有撤销）、命名端口对（两槽启动与经服务端预览的停用）、托管 STCP（所有者台账四态按钮；首次准备的表单流程）、普通 TCP 连接端（预览—计划—执行的启停 + 在线核准库的新建/编辑/移除）。
- 模型层 `features/network/frp/model.ts` 照服务端形状逐字解析：角色视图的回执字段（stoppedFromRevision）只在回执出现；普通 TCP 列表拒收带回执字段的行；命名对固定两槽；托管 STCP 分所有者台账与首次准备两种形态。六个角色的请求经 `Promise.allSettled` 各自回答，管理器不存在（404）与被拒绝（403）分开呈现。
- 角色的 save 携带整份 profile（可选字段缺省不发送），其余动作只带 revision 且无 profile——这是服务端的硬形状；端口字段按表单文本宽容校验、线上整形为整数。命名对停用走 preview-retirement→retire（version:0+confirm），托管 STCP 与普通 TCP 均走服务端一次性 preview。
- **真浏览器核对确认**：普通 HTTP 实例上整个 FRP 管理面以 403 拒绝（peer status 用自己的 `frp_peer_status_forbidden`，其余用 `frp_visitor_forbidden`），页面如实显示「FRP 的管理接口只在 HTTPS 下开放」，不渲染空表；鉴权沿用会话双戳。完整角色/停用/托管流程由 20 个单测对假服务器核对（回执形状、preview 绑定、profile 缺省字段），真实 frpc/frps 的行为留在 Go 侧的既有验收里。
- 六语言补齐 frp 段（含文言版）；手机宽度核对通过。

### Task 7: 转发规则的业务网络表单

`network` 策略（`private-v1`：来源网段、目标网段）。Task 2 里带此策略的规则只原样保留并标注，编辑仍进旧控制台。

**实现说明（2026-12-24，已完成）**：
- `/api/services` 增加 `privateNetworkBlocked` 与 `canConfigurePrivateNetwork`（与 /api/state 同名同义），页面据此开关表单里的「业务网络」区。
- 表单的开关把规则在回环与私网两种拼法间切换：私网模式下监听/目标地址改为输入（须为本机内网 IPv4），多出「允许连接的来源网段」（1–8 个规范掩码的 RFC1918 前缀或 127.0.0.1/32，去重）与「目标所在网段」（目标地址须落在其中）。校验镜像 `internal/core/network_policy.go` 的形状规则，先行于服务端。
- payload 开时携带 `network:{mode:"private-v1",sourceCIDRs,targetCIDR}`，关时删除该键（把一条私网规则改回普通规则可行）；变更复核把策略显示为一行「业务网络」（来源 → 目标网段），新建时无策略则不出现该行。
- 服务端拒绝码 `network_invalid`、`network_management_policy_required`、`network_management_network_reserved`、`network_management_port_reserved` 在六语言补齐；开关在部署侧占用私网时禁用并说明。
- 测试：模型 3 个新测（合法/非法前缀、去重、目标越界、payload 开关、变更行）；页面 2 个新测（私网建规则经复核、占用时开关禁用）；`TestServices` 系 Go 测试通过。真实浏览器验证：建 `lan-nas`（监听 192.168.31.158:18131 → 192.168.31.158:8081，来源/目标网段 192.168.31.0/24）→ 复核含「业务网络」行 → 应用 → 启用（服务端拨目标一次成功，8081 有假目标）→ 运行中；编辑态回填完整。

### Task 8: 收尾

总览的「新建端口转发」指向新页面；相关文档里对旧页面的指涉；重建本地容器；按第一期的方式记录核对结果。

**实现说明（2026-12-24，已完成）**：
- 总览的「新建端口转发」已是通向 `/network/forwarding` 的真实路由链接（Task 2 时完成，本次复核）。文档核对：现有指南对网络模块的提法与产品一致（frp 两篇的「控制台」指原生 CLI 不启动控制台，非新旧页面指涉），DESIGN/UX-CONTRACT 按既有决定留待第 7 期，本轮无文档改动。
- **验收记录（2026-12-24，镜像 `happy:local-0d8d2b17`，一次性容器 `happy-accept2`（`docker run`，只读根文件系统、cap-drop ALL、no-new-privileges，16698），真实浏览器输入）**：
  1. ✓ 全新容器（不挂配置、普通 HTTP）→ 首设页 → 建管理员 → 直接进入总览，地址栏真实地址。
  2. ✓ 总览快捷操作「新建端口转发」是路由链接，点击进入 `/network/forwarding`；经它新建回环规则（127.0.0.1:18110 → 127.0.0.1:8081，目标为共享网络命名空间的助手容器监听）→ 复核 → 应用 → 启用（服务端拨目标一次）→ 运行中。中途一次「目标连不上」的失败发生在假目标尚未就绪时，错误文案按 `target_unreachable` 如实显示——这正是该路径的预期表现。
  3. ✓ 私网开关在全新容器上禁用并说明「业务网络由部署侧管理」：容器模式（`-container-bind` 且无 HTTPS 准入）本就封锁私网（`cmd/happy/main.go` 的既有规则），页面如实呈现；私网规则的完整建/启用流程已在非容器实例上真浏览器验证（见 Task 7 说明）。
  4. ✓ 隧道页在无 cloudflared 组件的容器上如实显示「不可用」并禁用新建；FRP 页在普通 HTTP 上显示「FRP 的管理接口只在 HTTPS 下开放」，不渲染空表。
  5. ✓ DDNS 与 STUN 页空态正常、无原始键名渲染；390 宽度下转发规则卡按约定收列。
  6. ✓ `/legacy/` 完整可用；镜像同时内嵌两套前端。
  7. ✓ 前端 193 个测试、typecheck、lint 全过；容器内 Go 套件 `./internal/server`（222s）与 `./internal/identity` 全绿；`docker build` 从分支头完成（镜像内跑双前端 lint/typecheck/test + Go 构建）。
  8. ✓ 本地容器 `happy-local` 重建为 `happy:local-0d8d2b17`（数据卷沿用 `happy_local_data`，password-policy.json 保留；旧 state 属上一镜像的凭据体系，新二进制重新落盘，容器从首设开始——与第一期重建时的表现一致，属预期）。健康检查带 `-listen 127.0.0.1:16667`，容器 healthy。
- 待办移交：happy-local 现处于首设状态，等所有者在其设备上完成初始化；镜像内默认 healthcheck 仍探 16666，`docker run` 需按容器实际端口带 `--health-cmd`（指南已写）。
