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

### Task 1: 挂载规则、`console/embed.go` 与最小应用

**Files:**
- Create: `console/embed.go`、`console/package.json`、`console/package-lock.json`、`console/index.html`、`console/vite.config.ts`（`base: "/app/"`，`publicDir: false`）、`console/vitest.config.ts`、`console/tsconfig.json`、`console/eslint.config.js`、`console/src/{main.ts,App.vue,styles/base.css}`、`console/tests/app.test.ts`
- Modify: `internal/server/server.go`（静态分支改为 `serveStatic`）、`internal/staticassets/assets.go`（导出 `PrivateDir`）、`cmd/happy/main.go` 与 `cmd/happy/formal_container_runner.go`（挂载）、`Dockerfile`（`console` 构建阶段、拷入 `console/embed.go` 与产物）、`.dockerignore`、`.gitignore`、`Makefile`（`console` 目标）
- Test: `internal/server/static_test.go`、`cmd/happy/setup_process_test.go`（真实二进制：`/` 与 `/overview` 返回内嵌的新控制台页面，`/legacy/` 返回旧页面）

**Interfaces:**
- Produces: `(*Server).MountConsole(files fs.FS) error`——`files` 是构建产物，`index.html` 是所有路由的页面，其余文件在 `/app/<文件>`。路由：`/legacy`、`/legacy/*` → 旧 `index.html`；`/app/<文件>` → 新控制台的文件（`assets/` 下带指纹的 `Cache-Control: public, max-age=31536000, immutable`，其余 `no-cache`；目录与缺失文件 404，不列目录）；旧 `web/dist` 顶层的其它条目（`assets`、`brand`、`licenses`）→ 原有处理器，行为不变；`happy-internal-gzip` 一律 404；其余 GET/HEAD → 新 `index.html`（`no-cache`，带 ETag）；非 GET/HEAD → 404。没有挂载新控制台时，旧控制台照旧占据 `/`。路径先规范化再匹配，`/app/../x` 这类写法只会落到别的路由，不会越过产物目录。
- 构建产物不入库（与 `web/` 一致），所以挂载规则与一个最小可构建的应用一起提交：`npm ci && npm run build` 生成 `console/dist`，页面如实说明新控制台在建、并给出 `/legacy/` 的入口。

- [x] **Step 1: 写失败的测试**：`TestLegacyRoutesServeTheOldConsolePage`、`TestConsoleRoutesServeTheNewConsolePage`、`TestOldConsoleFilesStayAtTheirOwnAddresses`、`TestConsoleFilesAreImmutableOnlyWhenFingerprinted`、`TestConsoleFilesDoNotListDirectoriesOrEscape`、`TestStaticRoutesRefuseWritesAndThePrivateNamespace`、`TestWithoutANewConsoleTheOldOneKeepsTheRoot`、`TestWithoutAnyFilesOnlyAMountedConsoleIsServed`、`TestMountConsoleNeedsARealPage`、`TestConsoleFilesNeedNotBeSeekable`。
- [x] **Step 2: 跑测试确认失败**
- [x] **Step 3: 实现**（含 Dockerfile、忽略规则、Makefile）
- [x] **Step 4: 跑测试确认通过**（主机 `./internal/server`，容器 `./cmd/happy`；本地 `docker build` 通过）
- [x] **Step 5: 提交** `console: mount the new app next to the legacy console`

### Task 2: `/api/settings` 与最短口令长度

**Files:**
- Create: `internal/core/settings.go`（读写数据目录下的 `settings.json`，0600，原子写）、`internal/server/settings.go`
- Modify: `internal/identity/policy.go`（`(*PasswordPolicy).WithMinimum(n) (*PasswordPolicy, error)`，指纹随之变化）、`internal/core/gateway.go`（打开时读取设置并应用最短长度）、`internal/server/server.go`（路由）
- Test: `internal/core/settings_test.go`、`internal/server/settings_test.go`、`internal/identity/policy_test.go`

**实现说明**：设置保存在数据目录的 `settings.json`（版本 1，0600，原子写）；文件缺失或损坏时用默认值，下次保存覆盖。没有加载到口令策略时，最短长度只被记下，不清空现有的策略。`PUT /api/settings` 的正文按键逐个解析：Go 的解码器对键名不区分大小写，会让 `"Language"` 与 `"language"` 指向同一字段，所以要求拼写精确、每个字段恰好出现一次、全部必填。

**Interfaces:**
- Produces: `GET /api/settings/public`（无需登录）→ `{instanceName, passwordMinLength}`；`GET /api/settings`、`PUT /api/settings`（仅所有者）→ `{instanceName, appearance:{theme,brand}, language, passwordMinLength}`。`theme ∈ system|light|dark`，`brand ∈ jize|molin|cangqiu|yaolu`，`language` 为六种之一，`instanceName` 1–40 个码点，`passwordMinLength` 8–128。
- 最短长度的优先级：设置里的值 > 策略文件的 `minLength` > 默认 12。没有设置文件时，默认值取当前策略的最短长度。
- `GET /api/auth/mode` 的响应保持恰好 `{"kind":…}`（旧前端的解析器不接受多余的键）。

- [x] **Step 1: 写失败的测试**：核心侧 `TestSettingsStartWithDefaultsAndRoundTrip`、`TestSettingsMinimumStartsFromThePolicyFile`、`TestSettingsRejectInvalidValuesAndChangeNothing`、`TestSettingsFallBackToDefaultsOverAnUnreadableFile`、`TestSettingsWithoutAPolicyKeepTheValueButAdmitNothing`，`identity` 侧 `TestPolicyWithMinimumKeepsEntriesAndChangesIdentity`；服务侧 `TestPublicSettingsNeedNoSession`、`TestSettingsAreReadableAndWritableByAnUnscopedOwnerOnly`、`TestSettingsRejectMalformedAndOutOfRangeInput`。
- [x] **Step 2: 跑测试确认失败**
- [x] **Step 3: 实现**
- [x] **Step 4: 跑测试确认通过**
- [x] **Step 5: 提交** `auth: instance settings with a configurable password minimum`

### Task 3: `/api/overview`

**Files:**
- Create: `internal/server/overview.go`、`internal/core/overview.go`
- Modify: `internal/server/server.go`（路由）
- Test: `internal/server/overview_test.go`、`internal/core/overview_test.go`

**Interfaces:**
- Produces: `GET /api/overview`（需登录）→ `{observedAt, publicAddress, publicAddressAt, services[], jobs[], attention[], counts{services, running, failedJobs, todayJobs}}`。`services[]` 每项 `{name, kind, enabled, runtime, needsAttention}`；`jobs[]` 为最近 8 条（由新到旧）`{id, operation, status, at, serviceName}`；`attention[]` 每项 `{message, service?, job?}`，`message` 是 `service_failed`、`service_not_running`、`service_still_running`、`job_failed`、`job_unknown` 之一；`counts.running` 只数正好处于目标状态的服务。
- 规则：服务不在其配置要求的状态即需要处理（正在启动或停止的不算）；状态为 `unknown` 的作业、以及 24 小时内失败的作业需要处理。`publicAddress` 是最近一次观测到的地址（STUN 探测去掉端口，或 DDNS 自动任务的观测记录），不是实时查询，没有观测记录时为空；`publicAddressAt` 是观测时间，没有时省略。空列表序列化为 `[]`。只读成员看到的内容按现有授权裁剪。第一期只汇总服务状态、公网地址与作业；其余模块接入前不出现对应条目。

- [x] **Step 1: 写失败的测试**：核心侧 `TestOverviewSummarizesServicesAndJobs`、`TestOverviewKeepsOnlyTheLatestJobs`、`TestOverviewServiceTroubleFollowsTheDesiredState`、`TestOverviewCountsTodayInTheServersTimeZone`、`TestOverviewPublicAddressIsTheLatestObservation`、`TestOverviewShowsOnlyWhatThePrincipalMaySee`；服务侧 `TestOverviewNeedsASessionAndIsReadOnly`、`TestOverviewSummarizesWhatTheOwnerSees`。
- [x] **Step 2: 跑测试确认失败**
- [x] **Step 3: 实现**（公网地址取最近一次观测，没有就为空字符串，不触发网络请求）
- [x] **Step 4: 跑测试确认通过**
- [x] **Step 5: 提交** `console: overview endpoint`

### Task 4: 脚手架与设计系统

**Files:**
- Create: 构建链（`package.json`、`vite.config.ts`、`vitest.config.ts`、`tsconfig.json`、`eslint.config.js`）已随 Task 1 建立；本任务增加其余依赖与 `console/src/app/*`（入口、路由、Pinia、Query、i18n 装配）、`console/src/styles/tokens.css`、`console/src/styles/base.css`、`console/src/locales/{zh-Hans,zh-Hant,lzh-Hant,en,fr,eo}/*.json`、`console/src/components/ui/*`、`console/src/components/layout/*`、`console/src/assets/brand/*`（从 `web/public/brand` 复制）
- Test: `console/tests/*`

**Interfaces:**
- 依赖（2026-12-23 核对）：`vue ^3.5`、`tailwindcss ^4.3` + `@tailwindcss/vite ^4.3`、`reka-ui ^2.12`、`@tanstack/vue-query ^5`、`vue-i18n ^11`、`@lucide/vue ^1.96`（`lucide-vue-next` 在 1.0.0 被标为弃用，镜像构建时 npm 给出提示后换掉）；开发依赖 `vite ^7.3`、`@vitejs/plugin-vue ^6`、`typescript ~5.9`、`vue-tsc ~3.4`、`vitest ^3.2`、`@vue/test-utils ^2`、`happy-dom`、`eslint` + `typescript-eslint` + `eslint-plugin-vue` + `eslint-config-prettier`、`prettier`（版本与 `web/` 一致）。**路由与状态库用 `vue-router ^4.6`、`pinia ^3.0`**：最新的 `vue-router 5` 的接口变化我没有把握，而它声明的状态库伙伴正是 `pinia ^3.0.4`，所以取这两个成熟的版本并在此记录原因。
- 锁文件必须指向官方源 `registry.npmjs.org`（与 `web/package-lock.json` 一致）。本机 npm 配的是国内镜像，新增依赖后要把 `package-lock.json` 里的 `resolved` 主机名换回官方源，并用 `npm ci --registry=https://registry.npmjs.org/` 校验。
- 基础组件：Button、IconButton、Field、Input、Checkbox、Select、Dialog、Card、StatusDot、DataTable、Tabs、Toast、AttentionStrip、KpiTile、EmptyState。
- 命令：`npm run build`、`npm test`、`npm run typecheck`、`npm run lint`、`npm run format`。

**实现说明（2026-12-23）**：令牌在 `console/src/styles/tokens.css`——默认族霁泽/墨麟随 `color-scheme` 切换，苍虬、瑶鹿各为整套配色；文档元素上 `data-palette` 选配色、`data-mode` 选明暗（`src/app/theme.ts`）。**根字号保持浏览器默认的 16px**，正文的 14px 设在 `body` 上：Tailwind 的间距与字号工具都按 rem 计，把根字号改成 14px 会把整套间距和标题字号缩小 12.5%（在真实浏览器里量出来才发现）。页面容器 `.page` 是具名容器查询（`container: page / inline-size`）。`eslint-config-prettier` 关掉与格式化重叠的规则，格式只归 Prettier；`vue/require-default-prop` 对用 TypeScript 声明的可选 props 关闭。文案由 `@intlify/unplugin-vue-i18n` 在构建时编译成语法树，运行时解释求值，不需要 eval——服务端的内容安全策略是 `script-src 'self'`，已在真实浏览器下验证六种语言都能渲染；简体中文随主包，其余五种按需加载。

- [x] **Step 1: 写失败的测试**：每个基础组件一条渲染与可访问名测试；i18n 六种语言的键集合一致。
- [x] **Step 2: 跑测试确认失败**
- [x] **Step 3: 实现**（动工前加载 design 技能；令牌、字号、间距以样稿为准）
- [x] **Step 4: 跑测试、类型检查、lint 全部通过**
- [x] **Step 5: 提交** `console: scaffold, design tokens and base components`

### Task 5: 外壳、路由与会话

**Files:**
- Create: `console/src/app/router.ts`、`console/src/app/session.ts`（Pinia：模式、主体、能力）、`console/src/app/api.ts`（`/api/*` 客户端，统一错误码）、`console/src/components/layout/{AppShell,Sidebar,TopBar,PageHeader}.vue`、`console/src/app/theme.ts`
- Test: `console/tests/*`

**Interfaces:**
- 路由守卫先读 `/api/auth/mode`：`setup` → `/setup`，`local-account` 且未登录 → `/login`，`recovery` → `/recovery`；已登录访问 `/setup`、`/login` → `/overview`；未知地址 → 404 页。
- 侧栏按信息架构分组（总览、网络、网站、文件、服务与设备、自动化、系统）；尚未迁移的条目指向 `/legacy/`。
- 主题：跟随系统 / 浅色 / 深色，品牌主题四种；语言六种；浏览器本地的选择优先于实例默认值。

**实现说明**：`src/app/router.ts` 的守卫先读模式：普通页面用 `session.load()`（整个页面生命周期只问一次，失败才重试），进入认证页时用 `session.refresh()` 重新读取——服务端在给出模式时签发登录意图 cookie（5 分钟有效），退出登录会注销它，所以退出后或会话过期后回到登录页必须重新取，否则登录会被拒；单测里的假服务端（`tests/support/harness.ts`）内置了这条 cookie 规则，这个问题就是在真实浏览器里退出后再登录时暴露的。会话中途失效时守卫回到登录页并带上返回地址，且不会在途中反复触发（`headingToAuth`）。窄于 900 像素时侧栏移入抽屉（Reka UI 的 Dialog，带遮罩、关闭按钮、Escape 关闭与焦点管理）。顶栏的全局搜索推迟到总览页有内容可跳转时再做。外壳与抽屉在 1500 / 1180 / 1000 / 760 / 390 宽度下截图核对过，均无横向溢出。

- [x] **Step 1: 写失败的测试**：守卫的四种去向；退出后回到 `/login`；外壳在三种内容区宽度下的结构（用容器查询的断点类名不作为断言依据，只断言渲染顺序与可访问名）。
- [x] **Step 2: 跑测试确认失败**
- [x] **Step 3: 实现**
- [x] **Step 4: 跑测试确认通过**，并在 1500 / 1180 / 760 / 390 像素截图核对
- [x] **Step 5: 提交** `console: app shell, routing and session state`

### Task 6: 首设页与登录页

**Files:**
- Create: `console/src/features/auth/{SetupPage,LoginPage,RecoveryPage}.vue`、`console/src/features/auth/model.ts`
- Test: `console/tests/features/auth/*`

**Interfaces:**
- 首设页：用户名、显示名称（选填）、密码、确认密码，主按钮「完成设置并进入」；卡片下方一句初始化前的说明；成功后进入 `/overview`。用户名规则与服务端一致：`^[a-z0-9][a-z0-9_-]{2,47}$`。错误码映射：`password_invalid`（太短，显示当前最短长度）、`password_blocked`（太常见或包含用户名）、`identity_invalid`（用户名或显示名称不合法）、`rate_limited`（稍后再试）。
- 登录页：用户名、密码（可显示）、「保持登录 30 天」、「忘记密码？」（展开后给出 `docker exec -it <容器名> happy account reset-password` 与原生安装的命令）、主按钮「登录」。`unauthorized` 统一显示同一句话。

**实现说明**：版式 `components/layout/AuthLayout.vue`。容器用 `overflow: clip` 而不是 `hidden`——水印故意伸出容器，`hidden` 会让容器变成可滚动区域，输入框获得焦点时整页被滚向水印（在真实浏览器里量到横向 48 像素、纵向 72 像素的偏移）。用户名下方无常驻规则提示，与样稿一致；规则在出错时给出。校验失败后焦点移到第一个出错的输入框。`<html lang>` 随语言切换更新。**「忘记密码？」一段随 Task 9 一起提交**：它给出的是重置命令，命令存在之前不能印在页面上。

- [x] **Step 1: 写失败的测试**：首设提交成功后的跳转；各错误码的文案；确认密码不一致不发请求；登录勾选保持登录时请求体带 `remember:true`；登录失败统一文案。
- [x] **Step 2: 跑测试确认失败**
- [x] **Step 3: 实现**（版式按设计文档 5.5：品牌左上、语言右上、居中卡片、右下角极淡的麒麟水印）
- [x] **Step 4: 跑测试确认通过**，并在 1500 / 1180 / 760 / 390 像素截图核对
- [x] **Step 5: 提交** `console: setup and sign-in pages`

### Task 7: 总览页

**Files:**
- Create: `console/src/features/overview/{OverviewPage.vue,model.ts}`
- Test: `console/tests/features/overview/*`

**Interfaces:**
- Consumes: `GET /api/overview`。
- 页面：页面头（标题、最后检查时间、次按钮「Web 终端」、主按钮「新建」）；提示条列出 `attention` 的每一件事；四张指标卡；服务状态表；「需要处理」与「快捷操作」并排等高；最近作业表。

**实现说明（2026-12-23）**：页面 `src/features/overview/`，数据经 TanStack Query 共享（`useOverview`，页面与顶栏提醒共用一份，开着页面每 30 秒重读）。顶栏的提醒入口（`AttentionIndicator.vue`）随之就位：有事时是一枚带计数的胶囊，无事时只剩铃铛，都指向总览——不另建通知系统。指标卡第一期三张（公网地址、在线服务、今日作业）；「运行中的容器」等 Docker 模块迁入时再补，不显示占位。布局用容器查询：宽时服务表 + 右列（需要处理、快捷操作），中等宽度时两张侧卡并排等高，窄时单列；390 像素下服务表的操作列隐藏、文字换行。配置类作业在现有接口里本就匿名（operation 为空），页面以破折号显示而不是编造文案。已在真实浏览器以 1500 / 1180 / 1000 / 760 / 390 宽度核对，均无横向溢出。提示条带真实故障数据的渲染留待验收清单（需要一处真实故障；该路径有单元测试覆盖）。

- [x] **Step 1: 写失败的测试**：数据到各区块的映射；空状态；只读成员的可见范围。
- [x] **Step 2: 跑测试确认失败**
- [x] **Step 3: 实现**
- [x] **Step 4: 跑测试确认通过**，并在 1500 / 1180 / 1000 / 760 / 390 像素截图核对（含并排卡片等高、表格不裁切）
- [x] **Step 5: 提交** `console: overview page`

### Task 8: 成员、个人资料、会话、设置

**Files:**
- Create: `console/src/features/accounts/{MembersPage,ProfilePage,SessionsPage.vue,model.ts}`、`console/src/features/settings/SettingsPage.vue`
- Test: `console/tests/features/accounts/*`、`console/tests/features/settings/*`

**Interfaces:**
- Consumes: 现有 `/api/account/*` 的 list、profile/credential/… preview、execute、cancel，`GET /api/account/sessions` 与下线接口，`/api/settings`。
- 成员：列表、新建只读成员、改显示名称、启用或停用、重置密码（所有者输入自己的当前密码）；破坏性操作二次确认。个人资料：改自己的密码与显示名称。会话：查看与下线。设置：实例名称、外观、语言、最短口令长度。

- [x] **Step 1: 写失败的测试**（每页的关键流程）：MembersPage 三例（建成员的完整请求体含 `disabled:false` 与调用者口令、服务拒绝时对话框保留并示错、改访问权必须先填当前口令），SessionsPage 两例（下线单个会话与「下线其它会话」都要当前口令、body 用 `operation:"sessions-selective"`），SettingsPage 两例（保存后 store 立即重读公开设置、外观即时生效、超长实例名不出网）。
- [x] **Step 2: 跑测试确认失败**
- [x] **Step 3: 实现**
- [x] **Step 4: 跑测试确认通过**，并在多个宽度截图核对。**真实浏览器端到端**（127.0.0.1:16699，英文界面）：admin 建成员 reader 成功、reader 用初始口令登录成功且侧栏无「成员」入口、admin 在成员会话页与自己的会话页各撤销一个会话（口令步骤生效）、改名两次经 /api/account/list 证实、实例名与深浅色保存后侧栏/`data-mode` 立即跟随；900px 复检：成员表动作列换行不再压到状态列，设置页三个下拉与输入框同宽（`AppSelect` 增加 `fill` 属性，`LanguageSwitch` 的内联用法不受影响）。**对话框打开即显示三条字段错误**的缺陷已修（字段错误等首次提交才出现）。**过程中发现并修复的三个真服务契约缺口**（假服务器不校验、真服务才暴露）：credential-preview 的 create 必须带 `disabled`；`GET /api/account/sessions` 自己的会话必须是裸路径（`?accountId=` 空值是 400），他人会话才带 `accountId` 查询参数；sessions-selective-preview 的 operation 是 `"sessions-selective"` 而非 `"sessions"`。访问确认与会话撤销对话框补上了服务端一律要求的当前口令（step-up）；`password_busy` 映射到新的 `common.error.busy`；六个语言文件补齐 `confirm.yourPassword`、`sessions.confirmOthersBody`、`error.yourRequired`。
- [x] **Step 5: 提交** `console: members, profile, sessions and settings pages`

### Task 9: 管理套接字与重置口令命令

**Files:**
- Create: `internal/server/admin.go`（数据目录下 `happy-admin.sock`，0600，换行分隔的 JSON）、`cmd/happy/account.go`（`happy account reset-password [--user 用户名]`）
- Modify: `cmd/happy/main.go`（子命令分发、服务启动时监听套接字）、`internal/core/account_credential.go` 或新增 `internal/core/password_reset.go`（本机重置路径）
- Test: `internal/server/admin_test.go`、`cmd/happy/account_test.go`

**Interfaces:**
- Produces: `happy account reset-password [--user name]`：连上套接字即视为拥有本机；交互式隐藏输入新口令（或 `--identity-input` 传 JSON）；服务完成重置并撤销该成员的全部会话。套接字不存在时给出明确错误（服务未运行）。Linux 与 macOS 提供；Windows 不提供（文档写明）。口令不得出现在参数、环境变量、URL、日志里。

**实现说明（2026-12-23）**：套接字在 `internal/adminsocket`（不属 HTTP 服务器）：数据目录下 `happy-admin.sock`，0600，一问一答的换行 JSON；`Call` 是 CLI 侧。核心的 `ResetAccountPasswordByCustody(username, password)` 在锁外派生新 verifier，锁内以一名未受限的所有者为 actor 应用 `identity.Change{Operation:"update"}`（AuthVersion 随之递增），记一条 `identity.password` 回执并立即退役该成员的全部会话；不带用户名时若实例只有一个成员即用它，多个则拒绝猜。CLI 是 `happy account reset-password [--user 名] [--data 目录] [--identity-input 文件]`，交互式隐藏输入走仓库现成的 termios 辅助，口令不出现在参数、环境或输出里；Windows 返回 `admin_socket_unsupported`。**深目录回退**：套接字路径受 `sun_path` 上限（最短平台 104）限制，深层的数据目录绑定失败时改在 `/tmp/happy-admin-<哈希>/` 里绑定并在数据目录留符号链接，`Call` 直拨失败会顺着链接拨短路径——测试里发现的第二个此类边界。测试里还发现 `testing.T.TempDir()` 在 umask 022 下是 0755，不满足服务的属主校验，夹具照既有惯例自建 0700 子目录。容器里三套全绿（socket、core、cmd/happy 全量）。

- [x] **Step 1: 写失败的测试**：套接字权限为 0600；重置后新口令能登录、旧口令不能、该成员的会话全部失效；未知用户名；非所有者数据目录外的人连不上。
- [x] **Step 2: 跑测试确认失败**
- [x] **Step 3: 实现**
- [x] **Step 4: 跑测试确认通过**（容器里跑 `docker exec` 的真实流程）
- [x] **Step 5: 提交** `auth: reset a password through the admin socket`

### Task 10: Dockerfile、本地容器与验收

**Files:**
- Modify: `Dockerfile`（增加前端构建阶段，产出 `console/dist`）、`.dockerignore`
- Test: 按设计文档第 8 节的验收清单逐项实测

- [x] **Step 1: Dockerfile 增加控制台构建阶段**，镜像同时包含两套前端（随 Task 1 完成）
- [x] **Step 2: 重建本地容器 `happy-local`**（2026-12-23：镜像 `happy:local-b19a3347`，含 web 与 console 双前端；数据卷沿用 `happy_local_data`——旧 state 属重构前的旧凭据体系，无法携带所有者进入新身份模型，新二进制以 schema-2 全新状态落盘（password-policy.json 等配置保留），容器从首设开始，属预期；另起一次性容器 `happy-accept`（16698）跑全新 `docker run` 的验收）
- [x] **Step 3: 按验收清单 1–8 逐项实测并记录结果**（2026-12-23，真容器 + Safari 真实输入；应用内浏览器在该标签跨源导航后合成点击通道失效，改用 Safari 无障碍树完成 1/2/4/6 的页面交互，5 的对话框提交与校验由截图证实后在容器内按对话框完全相同的请求体闭环）：
  1. ✓ 全新 `docker run`（不挂文件、普通 HTTP）→ 首设页 → 建管理员 → 直接进入总览，地址栏真实地址，刷新后仍是登录状态。
  2. ✓ 退出后是整页登录页；错误口令得到统一错误「用户名或密码不对，请检查后重试。」；正确口令回到总览。
  3. 部分：勾选「保持登录 30 天」生效（复选框与记住会话机制有 Go 测试覆盖：30 分钟空闲窗、12 小时上限、remember 30 天）；「第二天仍登录」与「30 分钟不操作后重登」属等待型验证，留待按日复查或以测试为准。
  4. ✓ 「忘记密码？」展开显示 `docker exec -it <容器名> happy account reset-password`（且不遮登录按钮）；容器内真执行该命令（口令走 stdin 的 identity-input，不出现在参数）→ 旧口令被拒、新口令登录成功。
  5. ✓ 新建只读成员；成员以初始口令登录；所有者重置其口令（旧口令失效、新口令可用）；停用后登录被拒。对话框提交与校验在 Safari 截图中证实（口令含用户名被拒的即时报错即客户端校验在工作）。
  6. ✓ 旧控制台在 `/legacy/` 完整可用（主导航 M08–M11、账户管理，admin 会话直接生效）。
  7. ✓ Go 套件与前端测试/lint/类型检查通过（容器内 uid 1000；注：重建容器里全量 `./...` 两次在 `internal/core` 撞到既有传输测试家族的 10 分钟超时挂起——传输家族单独跑 380s 全绿、`FixtureSmoke` 单跑通过、root 全量通过、工作树零 Go 改动，判定为既有环境性抖动，已记入工具链记忆待查）；镜像同时包含两套前端并已启动（`/` 新控制台、`/legacy/` 旧控制台均 200）。
  8. ✓（沿用当日对同一构建的多宽度核对：900px 复检成员表动作列换行不压状态列、设置页下拉撑满；此前 1500/1180/1000/760/390 已核对总览与外壳）。
- [x] **Step 4: 提交** 验收记录（镜像构建与容器重建无仓库改动；Dockerfile 阶段随 Task 1 提交）。重建 happy-local 时发现镜像默认健康探测打 `-listen` 默认值 16666，与主机端口规则监听的 16667 不符，需以 `--health-cmd '/usr/local/bin/happy -healthcheck -listen 127.0.0.1:16667'` 覆盖后容器才转 healthy。

---

## 之后的计划

- **顶栏的全局搜索与提醒**：等总览页接入数据后再做（搜索要有可跳转的页面，提醒要有 `attention` 列表）。
- **账户菜单**：侧栏底部的齿轮按钮与个人资料 / 设置入口随 Task 8；在那里的位置现在是一个「退出」按钮。

- **发布证据脚本纳入 `console/`**：✅ 已完成（ec3efe93）——`docker/source-evidence.cjs` 的报告同时携带 web 与 console 两段前端锁与依赖树（console 段来自 console 阶段的挂载树）；清点范围加入 `console/`（排除 node_modules/dist），清单必须含 console 三件套；配对计划的候选与 npm 归档校验覆盖双锁（同一条目双锁声明时须都匹配，报告标注归属树）；`inBundle` 嵌套依赖无独立 registry 地址，由父包的固定 tarball 佐证。其测试（不依赖 Go 与 Docker）全绿；注意 macOS 上跑该测试需 `TMPDIR=<repo>/.cache/tmp`（默认 /var 下有符号链接祖先，会被 evidence 的目录校验拒绝）。
- **认证与安装收尾**：移除设置码首设流程——✅ 已完成（fb671b43，删 8 个 Go 文件与 2 个验收脚本共 −2196 行：`internal/server/first_run.go`、`cmd/happy/first_run.go`、`internal/firstrun` 票据×4 及其测试；`firstrun.Init` 保留 TLS/策略/属主职责但不再生成票据；`container-init` 文案与 compose/README/docker-hub-install.md 改为「打开地址建管理员」；主机冒烟：全新目录 → setup → `/api/setup` 建号成功，数据目录无票据文件。容器内 uid 1000：cmd/happy、firstrun、server 全绿）。**已完成（本轮）**：六篇文档与 README 原生段全部改为浏览器 setup 流（native-linux-systemd、docker-prebuilt、docker.md、native-operator-guide、localai/native-start、packaging/native README 两行）；产品侧删除 `initialize-interactive` TTY 交互流（local_identity.go 收敛为 file-based initialize + 终端确认；删 4 个交互实现文件与 3 个测试；termios 辅助保留为共享的 hidden_input_termios_{linux,darwin}.go，admin-socket 重置命令仍用）。
**首设时的文件库登记 ✅ 已完成（6ef50c60）**：删设置码流程时，原本由认领处理器完成的文件库登记一起丢了——页面建号只建账号，而 README、`compose.yaml` 与 Docker Hub 指南都承诺「文件目录同时登记为文件库」（对未修复的 HEAD 镜像实跑：建号成功、登记文件不存在）。现在 `InitializeIdentity` 建号后，在同一运行中的网关里把容器模式挂载的 `/var/lib/happy-storage` 登记为新所有者的文件库（`OpenOptions.SetupMediaRoot`）：目录不存在即无挂载；目录在但不可用则建号照常、错误随账号一并返回、不留痕，服务端记一行日志并照常签发会话。发布复用离线登记的同一套代码——网关把自己的状态目录按离线保管视图呈现（`liveFolderCustody`），锁下复核的准入是「刚建的所有者仍是所有者」；离线路径的各阶段故障测试在拆分后照常通过。真实引擎见证 `scripts/check-compose-file-library.py`（`--engine-storage` 把目录建在引擎数据盘上）：默认 `compose.yaml` + 专用目录，首设前目录原封不动，页面建号后立即成为文件库（登记在应用卷、库在文件目录），列表与新建文件夹当场可用，停止再启动后登记摘要与内容不变。

**摘要固定安装器 ✅ 已完成（1020caa1）**：`docker/install-hub.py` 的 `--apply` 改为「导入证书、CA 与策略 → `up --wait` → 确认处于首设模式 → 提示打开页面建号」，不再要求终端 TTY；以「首设前用 TTY 交互登记」为前提的整套 prestart 记录（约 500 行）与 `--prepare-first-start-resume`、`--resume-first-start`、`--check-first-start-record` 三个动作一并删除。新增 `--resume-start`（与 `install-local.py` 的同名动作同一思路）：只启动「已导入、因管理端口被占而没启动」的安装，复核原镜像、原应用卷内容（证书、CA、策略摘要）与「项目尚无容器」。`--check-owner-status` 在首设模式下提示打开设置页。检查脚本的 `verify-owner` 只用于交互登记之前，随之删除。`scripts/test-docker-hub-install.py` 按新流程重写（真实 Compose 渲染下 23 个测试通过：全新安装的各故障点、只读核对、端口被占后的续启动）；`test-docker-fresh-storage.py` 的仿真 Compose 参数位置自文档数组加上 `--project-directory` 后就错位两位（主线带进来的旧失败），一并修正。`docs/docker-hub-install.md` 的高级用法与 `docs/docker-advanced.md` 的分卷流程改为浏览器建号，离线 `folders-enroll` 降为 v0.1.3 及更早实例专用。

五个仍用令牌登录的 Python 验收脚本——✅ 三个已完成（42dceeb5）：`test-stun-management-tcp.py` 改为 /api/setup 建号 + 重启后重新登录（实跑 PASS，含 TCP Binding 与重启后凭据）；`audit-fixture.py` 改为自含一次性实例（私端口 + 合成凭据，不再碰 16666 实例；实跑 PASS 含 append 模式）；`check-preview-launcher.py`/`start-preview.command` 改为等待 state.json、提示设置页（实跑 PASS）。
**部署见证簇 ✅ 已完成（1f4b6e57，真实容器实跑全 PASS）**：阶段一断言卷内无 access-token → mode=setup → /api/setup 建 docker-owner → 建 disabled fixture → force-recreate → 旧会话 401 → 口令重登 → fixture 持久；策略导入前移到首次 `up` 之前（服务启动时一次性加载，缺失时拒绝 setup——这是本轮抓到的真实顺序缺陷）；identity-input ceremony 及其 PTY 见证从本脚本移除（file-based initialize 仍由本地身份文档与 cmd/happy 测试覆盖）；共享模块与假件签名收缩，token 请求体必须永远被拒。**文档同步 ✅ 已完成**：`docs/password-policy.md`（内置策略、可选的 `minLength`、默认 12–128、本机重置密码）、`docs/local-identity.md` 与 `docs/rollback.md`（设置页建号为常规路径、命令行初始化是离线备选；访问令牌与 bootstrap 的提法移除）、`docs/business-network.md`、`docs/terminal/*`、`docs/localai/native-start.md`、`docs/docker-controlled-core-http.md`、`docs/feature-coverage.md`（Docker 与账户两行）、`docs/files/owned-folders.md`（Docker 部署在首设时自动登记）、README（v0.1.3 指向当时的指南）与两份 Compose 文件的注释。`DESIGN.md`、`UX-CONTRACT.md` 记录的是现挂在 `/legacy/` 的旧控制台：各加一段范围说明（新规则以重建设计文档为准），并给登录、账户菜单、本地初始化指引等已过时的段落逐条加「已取代」标注。

**待所有者决定**：README 首图是旧控制台的文件管理页（新控制台第四期重做文件后才有的页面），是否现在换成新控制台的截图；v0.1.4 尚未发布，`compose.yaml` 默认镜像与 README 已按 v0.1.4 写。全量测试结果见本次提交说明。

## Self-Review

- **Spec coverage**：第 3 节挂载规则 → Task 1；4.7 设置 → Task 2、8；5.1–5.4 技术栈、目录、设计系统、布局规则 → Task 4、5；5.5 页面 → Task 6、7、8；5.6 多语言 → Task 4 起每页；5.7 测试 → 各任务；6 信息架构 → Task 5；4.6 重置口令 → Task 9；8 分期第一期的其余条目 → Task 10 与「之后的计划」。
- **类型一致性**：`/api/settings` 的字段在 Task 2 定义，Task 6（公开部分）与 Task 8 使用同一形状；`/api/overview` 在 Task 3 定义，Task 7 使用。
