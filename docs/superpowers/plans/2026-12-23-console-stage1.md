# 新控制台第一期 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 所有者在本地容器里打开页面就能走通「首设 → 登录 → 总览」，地址栏是真实地址，刷新后仍是登录状态；旧控制台在 `/legacy/` 照常可用。

**Architecture:** 新前端放在 `console/`（Vue 3.5、TypeScript strict、Vite 7，沿用 `web/` 已验证的工具链版本线），资源在 `/app/` 下，history 模式路由。服务端数据用 TanStack Query，会话与界面状态用 Pinia，六种语言各一个文件。设计令牌取自已确认的样稿。Go 侧新增挂载规则、`/api/settings`、`/api/overview`，内嵌 `console/dist`。旧前端 `web/` 不动。

**Tech Stack:** Go 1.27（`sh scripts/go.sh`）；Node 24（nvm）、npm（镜像 registry.npmmirror.com）；Vue Router、Pinia、TanStack Query v5、Tailwind CSS 4、Reka UI、Vue I18n 11、Lucide、Vitest + Vue Test Utils + happy-dom。

**Spec:** `docs/superpowers/specs/2026-12-23-frontend-redesign-design.md` 第 3、4.7、5、6、8 节。已确认的样稿：会话可视化目录里的 `happy-redesign-a-refined.html`。

## Global Constraints

- 首设与登录在普通 HTTP 下可用；不引入令牌、设置码或任何带外步骤。
- 布局三条规则适用于每个页面：按内容区实际宽度排版（容器查询）；同一行并排的卡片等高；表格不裁切。每页在 500–1500 像素的多个宽度下截图核对，含 900–1300 的中等宽度与手机宽度。
- 强调色只用于主按钮、当前导航项、聚焦框和一处文字链接。
- 界面测试通过可访问角色与文案定位元素，不绑类名与样式；逻辑层多测。
- 简体中文为基准，每个页面同时提供 zh-Hans、zh-Hant、lzh-Hant、en、fr、eo 六种译文。
- 不使用 CDN；`console/dist` 提交进仓库并由 Go 内嵌。
- 每个提交单独可构建、测试通过。测试命令同认证核心计划：主机 `./internal/identity ./internal/server`，容器 `./internal/core ./cmd/happy`（core 单独跑）。
- 提交到 `handoff-execution`，不推送。在新控制台接管 `/` 之前不重建本地容器 `happy-local`（旧前端不认识 `setup` 状态）。

---

### Task 1: 挂载规则与 `console/embed.go`

**Files:**
- Create: `console/embed.go`、`console/dist/index.html`（占位，等真实构建替换）、`console/dist/app/`（占位）
- Modify: `internal/server/server.go`（静态分支）、`internal/server/static.go`（新建：分发逻辑）
- Test: `internal/server/static_test.go`

**Interfaces:**
- Produces: `/legacy`、`/legacy/*` → 旧 `index.html`；`/app/*` → `console/dist/app`（带指纹的资源 `Cache-Control: public, max-age=31536000, immutable`）；旧 `web/dist` 里存在的路径 → 原有处理器，行为不变；其余 GET/HEAD → 新 `index.html`（200，`Cache-Control: no-cache`）；非 GET/HEAD → 404；`happy-internal-gzip` 命名空间一律 404。

- [ ] **Step 1: 写失败的测试**：`TestLegacyRouteServesOldConsole`；`TestConsoleRoutesServeNewIndex`（`/`、`/setup`、`/login`、`/overview`、任意深路径都返回新 `index.html`）；`TestOldAssetsStillResolve`（`/assets/…`、`/brand/…` 原样）；`TestAppAssetsAreImmutable`；`TestNonReadMethodsAndInternalNamespaceStayClosed`。
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
- [ ] **Step 4: 跑测试确认通过**（主机）
- [ ] **Step 5: 提交** `console: mount the new app next to the legacy console`

### Task 2: `/api/settings` 与最短口令长度

**Files:**
- Create: `internal/core/settings.go`（读写数据目录下的 `settings.json`，0600，原子写）、`internal/server/settings.go`
- Modify: `internal/identity/policy.go`（`(*PasswordPolicy).WithMinimum(n) (*PasswordPolicy, error)`，指纹随之变化）、`internal/core/gateway.go`（打开时读取设置并应用最短长度）、`internal/server/server.go`（路由）
- Test: `internal/core/settings_test.go`、`internal/server/settings_test.go`、`internal/identity/policy_test.go`

**Interfaces:**
- Produces: `GET /api/settings/public`（无需登录）→ `{instanceName, passwordMinLength}`；`GET /api/settings`、`PUT /api/settings`（仅所有者）→ `{instanceName, appearance:{theme,brand}, language, passwordMinLength}`。`theme ∈ system|light|dark`，`brand ∈ jize|molin|cangqiu|yaolu`，`language` 为六种之一，`instanceName` 1–40 个码点，`passwordMinLength` 8–128。
- 最短长度的优先级：设置里的值 > 策略文件的 `minLength` > 默认 12。没有设置文件时，默认值取当前策略的最短长度。
- `GET /api/auth/mode` 的响应保持恰好 `{"kind":…}`（旧前端的解析器不接受多余的键）。

- [ ] **Step 1: 写失败的测试**：核心侧 `TestSettingsRoundTripAndDefaults`、`TestSettingsMinimumAppliesToPasswordAdmission`（把最短长度改成 16 后，15 个码点的口令被拒；改回后重新接受；重开网关后仍是新值）；服务侧 `TestPublicSettingsNeedNoSession`、`TestSettingsWritesNeedAnOwner`、`TestSettingsRejectOutOfRangeValues`。
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交** `auth: instance settings with a configurable password minimum`

### Task 3: `/api/overview`

**Files:**
- Create: `internal/server/overview.go`、`internal/core/overview.go`
- Modify: `internal/server/server.go`（路由）
- Test: `internal/server/overview_test.go`、`internal/core/overview_test.go`

**Interfaces:**
- Produces: `GET /api/overview`（需登录）→ `{publicAddress, services[], jobs[], attention[], counts{services, running, failedJobs, todayJobs}}`。`services[]` 每项 `{name, kind, enabled, runtime, needsAttention}`；`jobs[]` 为最近若干条 `{id, operation, status, at, serviceName}`；`attention[]` 每项 `{code, serviceName?, messageKey}`。第一期只汇总服务状态、DDNS 公网地址与作业；其余模块接入前不出现对应条目，不显示占位。只读成员看到的内容按现有授权裁剪。

- [ ] **Step 1: 写失败的测试**：`TestOverviewSummarizesServicesAndJobs`、`TestOverviewNeedsASession`、`TestOverviewHidesWhatThePrincipalMayNotSee`。
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**（公网地址取最近一次观测，没有就为空字符串，不触发网络请求）
- [ ] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交** `console: overview endpoint`

### Task 4: 脚手架与设计系统

**Files:**
- Create: `console/package.json`、`console/vite.config.ts`（`base: "/app/"`，资源输出到 `dist/app/assets`）、`console/tsconfig*.json`（strict）、`console/eslint.config.js`、`console/.prettierrc`（与 `web/` 一致）、`console/vitest.config.ts`、`console/src/app/*`（入口、路由、Pinia、Query、i18n 装配）、`console/src/styles/tokens.css`、`console/src/styles/base.css`、`console/src/locales/{zh-Hans,zh-Hant,lzh-Hant,en,fr,eo}/*.json`、`console/src/components/ui/*`、`console/src/components/layout/*`、`console/src/assets/brand/*`（从 `web/public/brand` 复制）
- Test: `console/tests/*`

**Interfaces:**
- 依赖固定版本：`vue ^3.5`、`vue-router`、`pinia`、`@tanstack/vue-query ^5`、`tailwindcss ^4` + `@tailwindcss/vite ^4`、`reka-ui ^2`、`vue-i18n ^11`、`lucide-vue-next`、`vitest`、`@vue/test-utils ^2`、`happy-dom`、`typescript ~5.9`、`vue-tsc ~3.1`、`vite ^7`、`@vitejs/plugin-vue ^6`。Vue Router 与 Pinia 的主版本在动工时核对：与其当前文档一致、与 Vue 3.5 兼容的最新稳定版；若其接口与 4 / 3 相比有破坏性变化且资料不足，则用 4 / 3 并在此记录原因。
- 基础组件：Button、IconButton、Field、Input、Checkbox、Select、Dialog、Card、StatusDot、DataTable、Tabs、Toast、AttentionStrip、KpiTile、EmptyState。
- 命令：`npm run build`、`npm test`、`npm run typecheck`、`npm run lint`、`npm run format`。

- [ ] **Step 1: 写失败的测试**：每个基础组件一条渲染与可访问名测试；i18n 六种语言的键集合一致。
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**（动工前加载 design 技能；令牌、字号、间距以样稿为准）
- [ ] **Step 4: 跑测试、类型检查、lint 全部通过**
- [ ] **Step 5: 提交** `console: scaffold, design tokens and base components`

### Task 5: 外壳、路由与会话

**Files:**
- Create: `console/src/app/router.ts`、`console/src/app/session.ts`（Pinia：模式、主体、能力）、`console/src/app/api.ts`（`/api/*` 客户端，统一错误码）、`console/src/components/layout/{AppShell,Sidebar,TopBar,PageHeader}.vue`、`console/src/app/theme.ts`
- Test: `console/tests/*`

**Interfaces:**
- 路由守卫先读 `/api/auth/mode`：`setup` → `/setup`，`local-account` 且未登录 → `/login`，`recovery` → `/recovery`；已登录访问 `/setup`、`/login` → `/overview`；未知地址 → 404 页。
- 侧栏按信息架构分组（总览、网络、网站、文件、服务与设备、自动化、系统）；尚未迁移的条目指向 `/legacy/`。
- 主题：跟随系统 / 浅色 / 深色，品牌主题四种；语言六种；浏览器本地的选择优先于实例默认值。

- [ ] **Step 1: 写失败的测试**：守卫的四种去向；退出后回到 `/login`；外壳在三种内容区宽度下的结构（用容器查询的断点类名不作为断言依据，只断言渲染顺序与可访问名）。
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
- [ ] **Step 4: 跑测试确认通过**，并在 1500 / 1180 / 760 / 390 像素截图核对
- [ ] **Step 5: 提交** `console: app shell, routing and session state`

### Task 6: 首设页与登录页

**Files:**
- Create: `console/src/features/auth/{SetupPage,LoginPage,RecoveryPage}.vue`、`console/src/features/auth/model.ts`
- Test: `console/tests/features/auth/*`

**Interfaces:**
- 首设页：用户名、显示名称（选填）、密码、确认密码，主按钮「完成设置并进入」；卡片下方一句初始化前的说明；成功后进入 `/overview`。用户名规则与服务端一致：`^[a-z0-9][a-z0-9_-]{2,47}$`。错误码映射：`password_invalid`（太短，显示当前最短长度）、`password_blocked`（太常见或包含用户名）、`identity_invalid`（用户名或显示名称不合法）、`rate_limited`（稍后再试）。
- 登录页：用户名、密码（可显示）、「保持登录 30 天」、「忘记密码？」（展开后给出 `docker exec -it <容器名> happy account reset-password` 与原生安装的命令）、主按钮「登录」。`unauthorized` 统一显示同一句话。

- [ ] **Step 1: 写失败的测试**：首设提交成功后的跳转；各错误码的文案；确认密码不一致不发请求；登录勾选保持登录时请求体带 `remember:true`；登录失败统一文案。
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**（版式按设计文档 5.5：品牌左上、语言右上、居中卡片、右下角极淡的麒麟水印）
- [ ] **Step 4: 跑测试确认通过**，并在 1500 / 1180 / 760 / 390 像素截图核对
- [ ] **Step 5: 提交** `console: setup and sign-in pages`

### Task 7: 总览页

**Files:**
- Create: `console/src/features/overview/{OverviewPage.vue,model.ts}`
- Test: `console/tests/features/overview/*`

**Interfaces:**
- Consumes: `GET /api/overview`。
- 页面：页面头（标题、最后检查时间、次按钮「Web 终端」、主按钮「新建」）；提示条列出 `attention` 的每一件事；四张指标卡；服务状态表；「需要处理」与「快捷操作」并排等高；最近作业表。

- [ ] **Step 1: 写失败的测试**：数据到各区块的映射；空状态；只读成员的可见范围。
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
- [ ] **Step 4: 跑测试确认通过**，并在 1500 / 1180 / 1000 / 760 / 390 像素截图核对（含并排卡片等高、表格不裁切）
- [ ] **Step 5: 提交** `console: overview page`

### Task 8: 成员、个人资料、会话、设置

**Files:**
- Create: `console/src/features/accounts/{MembersPage,ProfilePage,SessionsPage.vue,model.ts}`、`console/src/features/settings/SettingsPage.vue`
- Test: `console/tests/features/accounts/*`、`console/tests/features/settings/*`

**Interfaces:**
- Consumes: 现有 `/api/account/*` 的 list、profile/credential/… preview、execute、cancel，`GET /api/account/sessions` 与下线接口，`/api/settings`。
- 成员：列表、新建只读成员、改显示名称、启用或停用、重置密码（所有者输入自己的当前密码）；破坏性操作二次确认。个人资料：改自己的密码与显示名称。会话：查看与下线。设置：实例名称、外观、语言、最短口令长度。

- [ ] **Step 1: 写失败的测试**（每页的关键流程）
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
- [ ] **Step 4: 跑测试确认通过**，并在多个宽度截图核对
- [ ] **Step 5: 提交** `console: members, profile, sessions and settings pages`

### Task 9: 管理套接字与重置口令命令

**Files:**
- Create: `internal/server/admin.go`（数据目录下 `happy-admin.sock`，0600，换行分隔的 JSON）、`cmd/happy/account.go`（`happy account reset-password [--user 用户名]`）
- Modify: `cmd/happy/main.go`（子命令分发、服务启动时监听套接字）、`internal/core/account_credential.go` 或新增 `internal/core/password_reset.go`（本机重置路径）
- Test: `internal/server/admin_test.go`、`cmd/happy/account_test.go`

**Interfaces:**
- Produces: `happy account reset-password [--user name]`：连上套接字即视为拥有本机；交互式隐藏输入新口令（或 `--identity-input` 传 JSON）；服务完成重置并撤销该成员的全部会话。套接字不存在时给出明确错误（服务未运行）。Linux 与 macOS 提供；Windows 不提供（文档写明）。口令不得出现在参数、环境变量、URL、日志里。

- [ ] **Step 1: 写失败的测试**：套接字权限为 0600；重置后新口令能登录、旧口令不能、该成员的会话全部失效；未知用户名；非所有者数据目录外的人连不上。
- [ ] **Step 2: 跑测试确认失败**
- [ ] **Step 3: 实现**
- [ ] **Step 4: 跑测试确认通过**（容器里跑 `docker exec` 的真实流程）
- [ ] **Step 5: 提交** `auth: reset a password through the admin socket`

### Task 10: Dockerfile、本地容器与验收

**Files:**
- Modify: `Dockerfile`（增加前端构建阶段，产出 `console/dist`）、`.dockerignore`
- Test: 按设计文档第 8 节的验收清单逐项实测

- [ ] **Step 1: Dockerfile 增加控制台构建阶段**，镜像同时包含两套前端
- [ ] **Step 2: 重建本地容器 `happy-local`**（这一步之后新控制台才接管 `/`）
- [ ] **Step 3: 按验收清单 1–8 逐项实测并记录结果**
- [ ] **Step 4: 提交** `console: build the new app into the image`

---

## 之后的计划

- **认证与安装收尾**：移除设置码首设流程（`internal/server/first_run.go`、`cmd/happy/first_run.go`、`internal/firstrun` 的票据、`compose.yaml`、`scripts/verify-compose-first-run.py`、README 与 Docker 安装文档、`docker/install-hub.py`）；原生安装助手的 `installed_initialization_required` 状态；五个仍用令牌登录的 Python 验收脚本；`DESIGN.md`、`UX-CONTRACT.md`、`docs/*.md` 里与新设计冲突的条目；全量测试。

## Self-Review

- **Spec coverage**：第 3 节挂载规则 → Task 1；4.7 设置 → Task 2、8；5.1–5.4 技术栈、目录、设计系统、布局规则 → Task 4、5；5.5 页面 → Task 6、7、8；5.6 多语言 → Task 4 起每页；5.7 测试 → 各任务；6 信息架构 → Task 5；4.6 重置口令 → Task 9；8 分期第一期的其余条目 → Task 10 与「之后的计划」。
- **类型一致性**：`/api/settings` 的字段在 Task 2 定义，Task 6（公开部分）与 Task 8 使用同一形状；`/api/overview` 在 Task 3 定义，Task 7 使用。
