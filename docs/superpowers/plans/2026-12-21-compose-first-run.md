# Docker 单 Compose 首设 实施计划

> **执行记录（2026-12-22）：** Task 1–9 已实现并在本机验收，与计划的差异和证据见文末「执行记录」。

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 干净 Linux 主机只用根目录 `docker-compose.yml` 和官方镜像，`docker compose up -d` 后在浏览器里完成首个管理员的创建，之后账号、配置和文件在重启后保留。

**Architecture:** 新增一次性的初始化步骤 `happy container-init`（root 运行）为应用卷生成独立 CA、管理端证书、首设密码策略和认领票据，并校验、修正文件目录。主服务在「管理员未创建且票据未使用」时进入待首设模式：不打开网关，只提供 `auth/mode`、`health/ready`、`setup/claim` 和静态页面。认领成功后在进程内走现有的本地身份登记（独占锁、预览、执行）并登记文件库，然后进程退出，由 Docker 重启进入正常模式。

**Tech Stack:** Go 1.27.5（标准库 `crypto/x509`、`crypto/ecdsa`）、Vue 3 + TypeScript（项目内既有写法：无路由库、无 i18n 库、`node --test`）、Docker Compose、Python 3（验收脚本）。

**Spec:** [开发计划](../../handoff/plan.md) 第一波 · [技术方案](../../handoff/architecture.md)「一份 Compose 直启」「产品数据与部署」 · [产品方案](../../handoff/product.md)「初次部署」

## Global Constraints

- 容器模式下管理端必须是 HTTPS（`cmd/happy/docker_startup.go`、`main.go` 的 `docker_requires_management_https`），证书文件格式固定为 `{"certificatePEM","privateKeyPEM"}`，链为「叶子 + CA」，叶子的 SAN 必须精确包含来源主机（`internal/core/management_tls.go` 的 `managementTLSMaterial`、`managementTLSChain`）。
- 主服务以 `10001:10001` 运行、根文件系统只读、`cap_drop: ALL`；管理端口只发布到宿主 `127.0.0.1`。
- 应用目录 `/var/lib/happy` 与文件目录 `/var/lib/happy-storage` 分别挂载；文件库登记要求文件目录是真实挂载点（`internal/core/owned_folder_provision.go` 的 `checkMountedFolderRoot`）。
- 首个管理员的创建必须持有状态锁并走 `core.OpenLocalIdentity` → `Preview` → `Execute`（`internal/core/local_identity_plan.go`）；每次持有只允许一次成功转换。登记文件库要用新的持有，并通过所有者凭据认证（`EnrollOwnedFoldersOnMount`）。
- 密码、票据不得出现在命令行参数、环境变量、日志里（日志只打印设置码本身，这是设计上要给操作者看的；票据文件内容即为设置码）。
- 密码策略格式：UTF-8 JSON，键恰为 `version`、`source`、`license`、`entries`，1–50,000 条、规范化后不重复（`internal/identity/policy.go`）。新密码 15–128 个码点。
- 所有用户可见文案六种语言齐全：`zh-Hans`、`zh-Hant`、`lzh-Hant`、`en`、`fr`、`eo`（`web/src/preferences.ts`）。
- 错误用项目既有的小写下划线错误码字符串；代码风格随既有文件（紧凑写法、`fail(...)`）。
- 权威验证环境是 Linux。Go 测试在 Linux 容器里跑；前端用 Node 24 并把 `TMPDIR` 指向真实路径。
- 不替换 v0.1.3；新版本号在发布时由所有者确定，本计划文档与 Compose 默认值暂按 `v0.1.4`。

## File Structure

新增：

| 文件 | 职责 |
| --- | --- |
| `internal/firstrun/ticket.go` | 认领票据：生成、规范化、读取、写入、删除 |
| `internal/firstrun/tls.go` | 生成管理端 CA 与叶子证书，产出 TLS 输入 JSON 与 CA PEM |
| `internal/firstrun/policy.go` + `policy_data.go` | 内置首设密码策略 |
| `internal/firstrun/init.go` | 容器首启初始化与文件目录校验 |
| `internal/server/first_run.go` | 待首设模式的 HTTP 处理器 |
| `cmd/happy/container_init.go` | `container-init` 子命令 |
| `cmd/happy/first_run.go` | 待首设模式的启动、认领、登记 |
| `web/src/FirstRunSetup.vue` | 首设页面 |
| `web/src/first-run-model.ts` | 首设请求的构造与校验 |
| `scripts/verify-compose-first-run.py` | 真实 Docker Engine 验收 |
| 对应的 `_test.go` / `.test.ts` | 测试 |

修改：

| 文件 | 改动 |
| --- | --- |
| `cmd/happy/main.go` | 分发 `container-init`；监听器就绪后、打开网关前判断是否进入待首设模式 |
| `cmd/happy/healthcheck.go`、`management_https_probe.go` | 健康检查接受 `{"status":"setup"}` |
| `cmd/happy/owner_enrollment_status.go` | `first-run` 映射为 `owner_enrollment_required` |
| `docker-compose.yml` | 新增 `happy-init` 服务；镜像默认值；`happy` 依赖初始化完成 |
| `web/src/login-model.ts`、`App.vue` | 新增 `first-run` 认证模式并渲染首设组件 |
| `README.md`、`docs/docker-hub-install.md`、`docs/docker-advanced.md` | Docker 安装说明改为新流程 |
| `.dockerignore`、`Dockerfile` | 无需改动（`cmd/`、`internal/` 已包含） |

---

### Task 1: 认领票据（`internal/firstrun/ticket.go`）

**Files:**
- Create: `internal/firstrun/ticket.go`
- Test: `internal/firstrun/ticket_test.go`

**Interfaces:**
- Produces:
  - `const TicketName = "first-run-ticket"`
  - `func NewCode() (string, error)` — 32 字符，字母表 `A-Z2-7`（base32），每 8 个字符用 `-` 分组：`XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX`，共 128 位熵。
  - `func Normalize(code string) (string, bool)` — 去掉空格和 `-`、转大写；长度不是 32 或含字母表外字符则返回 false。
  - `func Load(dataDir string) (string, error)` — 文件不存在返回 `"", nil`；文件必须是常规文件、权限 `0600`、单链接、非符号链接、大小不超过 128 字节，否则返回错误 `first_run_ticket_unavailable`。
  - `func Store(dataDir, code string) error` — 以 `O_EXCL` 写入 `0600`；已存在返回 `first_run_ticket_exists`。
  - `func Remove(dataDir string) error`

- [x] **Step 1: 写失败测试**

```go
func TestTicketRoundTripAndNormalization(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil { t.Fatal(e) }
	code, e := NewCode()
	if e != nil || len(code) != 35 { t.Fatalf("code = %q, %v", code, e) }
	if e = Store(dir, code); e != nil { t.Fatal(e) }
	info, e := os.Lstat(filepath.Join(dir, TicketName))
	if e != nil || info.Mode().Perm() != 0600 { t.Fatalf("mode = %v, %v", info.Mode(), e) }
	loaded, e := Load(dir)
	if e != nil || loaded != code { t.Fatalf("loaded = %q, %v", loaded, e) }
	if e = Store(dir, code); e == nil || e.Error() != "first_run_ticket_exists" { t.Fatalf("second store = %v", e) }
	if n, ok := Normalize("  " + strings.ToLower(code) + " "); !ok || n != strings.ReplaceAll(code, "-", "") { t.Fatalf("normalize = %q, %v", n, ok) }
	if _, ok := Normalize("short"); ok { t.Fatal("short code accepted") }
	if _, e = Load(t.TempDir()); e != nil { t.Fatalf("absent = %v", e) }
}
```

- [x] **Step 2: 跑测试确认失败** — `sh scripts/go.sh test ./internal/firstrun/ -run TestTicket`（包不存在）
- [x] **Step 3: 实现** — 按 Interfaces 节实现。
- [x] **Step 4: 跑测试确认通过**
- [ ] **Step 5: 提交**

---

### Task 2: 证书生成（`internal/firstrun/tls.go`）

**Files:**
- Create: `internal/firstrun/tls.go`
- Test: `internal/firstrun/tls_test.go`

**Interfaces:**
- Produces: `func GenerateManagementTLS(origin string, now time.Time) (bundle, caPEM []byte, err error)`
  - `origin` 经 `managementorigin.Parse` 校验；主机名是 IPv4 字面量时叶子只带该 IP，否则带 DNS 名（`localhost` 时同时带 `DNS:localhost` 和 `IP:127.0.0.1`）。
  - CA：ECDSA P-256，自签，`IsCA`、`KeyUsageCertSign`，有效期 10 年，`CommonName = "Happy management CA"`。
  - 叶子：ECDSA P-256，`KeyUsageDigitalSignature`，`ExtKeyUsageServerAuth`，有效期 825 天，序列号为随机 128 位。
  - `bundle` = `{"certificatePEM": 叶子 PEM + CA PEM, "privateKeyPEM": PKCS#8 PEM}`；`caPEM` = CA PEM。

- [x] **Step 1: 写失败测试**

```go
func TestGeneratedBundleLoadsForOrigin(t *testing.T) {
	for _, origin := range []string{"https://localhost:16666", "https://127.0.0.1:16666"} {
		bundle, ca, e := GenerateManagementTLS(origin, time.Now())
		if e != nil { t.Fatal(e) }
		path := filepath.Join(t.TempDir(), "management-tls.json")
		if e = os.WriteFile(path, bundle, 0600); e != nil { t.Fatal(e) }
		profile, e := core.LoadManagementTLS(path, origin)
		if e != nil { t.Fatalf("%s: %v", origin, e) }
		profile.Close()
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(ca) || len(ca) == 0 { t.Fatal("ca pem") }
	}
}
```

- [x] **Step 2–4:** 同上，已完成；第 5 步提交见文末执行记录；实现时参照 `internal/core/tls_receiver_management_linux.go` 的 `createManagedTransportIdentity`。

---

### Task 3: 内置密码策略（`internal/firstrun/policy.go`、`policy_data.go`）

**Files:**
- Create: `internal/firstrun/policy_data.go`（常见弱密码字面量列表 `baselinePasswords`）、`internal/firstrun/policy.go`
- Test: `internal/firstrun/policy_test.go`

**Interfaces:**
- Produces: `func BaselinePolicy() ([]byte, error)` — 返回合法的策略 JSON；`source` 为 `"Happy built-in first-run baseline (project-authored common weak passwords)"`，`license` 为 `"Happy project-authored list; no third-party dataset"`；条目排序去重。

- [x] **Step 1: 写失败测试**

```go
func TestBaselinePolicyParsesAndRejectsWeakPasswords(t *testing.T) {
	raw, e := BaselinePolicy()
	if e != nil { t.Fatal(e) }
	policy, e := identity.ParsePasswordPolicy(raw)
	if e != nil || policy == nil || policy.EntryCount() < 500 { t.Fatalf("policy = %v, %v", policy, e) }
	// 策略文件本身可被启动加载器接受。
	dir := t.TempDir()
	path := filepath.Join(dir, "password-policy.json")
	if e = os.WriteFile(path, raw, 0600); e != nil { t.Fatal(e) }
	if _, e = core.LoadAccountPolicy(path); e != nil { t.Fatal(e) }
}
```

- [x] **Step 2–4:** 同上，已完成；第 5 步提交见文末执行记录。

---

### Task 4: 容器首启初始化（`internal/firstrun/init.go`、`cmd/happy/container_init.go`）

**Files:**
- Create: `internal/firstrun/init.go`（`//go:build linux`）、`cmd/happy/container_init.go`（`//go:build linux`）+ `container_init_other.go`（非 Linux 拒绝）
- Modify: `cmd/happy/main.go`（分发子命令；保留字守护）
- Test: `internal/firstrun/init_test.go`、`cmd/happy/container_init_test.go`

**Interfaces:**
- Produces:
  - `type InitOptions struct{ App, Storage, Origin string; UID, GID int }`
  - `func Init(o InitOptions) (Result, error)`；`type Result struct{ FirstRun bool; Created int }`
  - 错误码：`container_init_paths_invalid`、`container_init_same_directory`、`container_init_storage_not_empty`、`container_init_storage_foreign`、`container_init_application_foreign`、`container_init_origin_invalid`。
  - 行为：
    1. `App`、`Storage` 必须是已存在的目录、非符号链接、互不相同（`os.SameFile` 为假）。
    2. `Storage` 为空 → `chown UID:GID`、`chmod 0700`（非递归）；只含 `private-files-v1/` 且属主正确 → 通过；其它内容 → `container_init_storage_not_empty`；含 `state.json` → `container_init_storage_foreign`。
    3. `App` 为空 → `chmod 0700`、`chown`，写入 `management-tls.json`、`management-ca.pem`、`password-policy.json`、`first-run-ticket`（均 `0600`、属主 `UID:GID`），`FirstRun = true`。`App` 非空：含 `private-files-v1/` → `container_init_application_foreign`；否则只补缺失的属主与权限，不改任何已有文件内容。
  - 子命令：`happy container-init -data DIR -storage DIR -management-origin ORIGIN`，只允许恰好这三个参数；输出一行 JSON `{"status":"initialized"|"preserved","firstRun":true|false}`。

- [x] **Step 1: 写失败测试**（Linux，以 euid 运行；chown 断言只在 euid 为 0 时检查）

```go
func TestInitFreshThenPreserve(t *testing.T) {
	root := t.TempDir()
	app, storage := filepath.Join(root, "app"), filepath.Join(root, "storage")
	for _, d := range []string{app, storage} {
		if e := os.Mkdir(d, 0700); e != nil { t.Fatal(e) }
	}
	uid, gid := os.Geteuid(), os.Getegid()
	first, e := Init(InitOptions{App: app, Storage: storage, Origin: "https://localhost:16666", UID: uid, GID: gid})
	if e != nil || !first.FirstRun { t.Fatalf("first = %+v, %v", first, e) }
	before := map[string]string{}
	for _, name := range []string{"management-tls.json", "management-ca.pem", "password-policy.json", "first-run-ticket"} {
		raw, e := os.ReadFile(filepath.Join(app, name))
		if e != nil { t.Fatal(e) }
		before[name] = string(raw)
	}
	second, e := Init(InitOptions{App: app, Storage: storage, Origin: "https://localhost:16666", UID: uid, GID: gid})
	if e != nil || second.FirstRun { t.Fatalf("second = %+v, %v", second, e) }
	for name, want := range before {
		raw, _ := os.ReadFile(filepath.Join(app, name))
		if string(raw) != want { t.Fatalf("%s changed on second init", name) }
	}
}
```

  另加：存储目录非空被拒、含 `state.json` 被拒、应用目录含 `private-files-v1` 被拒、同一目录被拒、来源非法被拒。

- [x] **Step 2–4:** 同上，已完成；第 5 步提交见文末执行记录。`main.go` 的分发放在其它子命令旁，并像 `dockerStorageObserveCommand` 一样拒绝把保留字混进普通启动参数。

---

### Task 5: 待首设 HTTP 处理器（`internal/server/first_run.go`）

**Files:**
- Create: `internal/server/first_run.go`
- Test: `internal/server/first_run_test.go`

**Interfaces:**
- Consumes: `staticassets.New(assets fs.FS) http.Handler`、`managementorigin.Parse`。
- Produces:
  - `type FirstRunClaim struct{ Ticket, Username, DisplayName, Password, Confirm string }`
  - `type FirstRunOptions struct{ Origin string; Assets fs.FS; Claim func(context.Context, FirstRunClaim) error }`
  - `func NewFirstRun(o FirstRunOptions) (*FirstRun, error)`
  - `func (f *FirstRun) ServeHTTP(w http.ResponseWriter, r *http.Request)`
  - `func (f *FirstRun) Done() <-chan struct{}` — 认领成功后关闭。
  - 路由：`GET /health/ready` → `{"status":"setup"}`；`GET /api/auth/mode` → `{"kind":"first-run"}`；`POST /api/setup/claim`（`Content-Type: application/json`，请求体 ≤ 4 KiB，`DisallowUnknownFields`，字段恰为 `ticket`、`username`、`displayName`、`password`、`confirm`）→ `{"status":"enrolled"}`；其它 `/api/` → 404 `not_found`；非 API 的 GET/HEAD → 静态页面。
  - 安全：与 `Server.ServeHTTP` 相同的响应头；TLS 必需（`r.TLS == nil` → 403 `tls_required`）；`Host` 必须等于来源的 host；非 GET 必须 `Origin` 等于来源；限速：同一来源每分钟最多 8 次认领，全局同时只处理一个认领；认领函数的错误码原样返回（状态 409），输入不合法返回 400 `invalid_input`，限速 429 `rate_limited`。

- [x] **Step 1: 写失败测试**（`httptest.NewTLSServer` + `http.Client` 用 `server.TLS()`、请求带 `Host`/`Origin`）

```go
func TestFirstRunClaimRequiresOriginAndTicket(t *testing.T) {
	var got FirstRunClaim
	f, e := NewFirstRun(FirstRunOptions{Origin: "https://localhost:16666", Claim: func(_ context.Context, c FirstRunClaim) error {
		got = c
		if c.Ticket != "AAAA" { return errors.New("first_run_ticket_invalid") }
		return nil
	}})
	if e != nil { t.Fatal(e) }
	post := func(origin string, body string) *http.Response {
		r, _ := http.NewRequest("POST", "https://localhost:16666/api/setup/claim", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if origin != "" { r.Header.Set("Origin", origin) }
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		res, e := c.Do(r)
		if e != nil { t.Fatal(e) }
		return res
	}
	if res := post("", `{"ticket":"AAAA","username":"alice","displayName":"Alice","password":"correct horse battery","confirm":"correct horse battery"}`); res.StatusCode != 403 {
		t.Fatalf("missing origin = %d", res.StatusCode)
	}
	if res := post("https://localhost:16666", `{"ticket":"BBBB","username":"alice","displayName":"Alice","password":"correct horse battery","confirm":"correct horse battery"}`); res.StatusCode != 409 {
		t.Fatalf("wrong ticket = %d", res.StatusCode)
	}
	select { case <-f.Done(): t.Fatal("done after failure"); default: }
}
```

  另加：成功后 `Done()` 关闭、`auth/mode`、`health/ready`、错误 Host 被拒、未知字段被拒、限速。

- [x] **Step 2–4:** 同上，已完成；第 5 步提交见文末执行记录。

---

### Task 6: 认领与登记（`cmd/happy/first_run.go`）

**Files:**
- Create: `cmd/happy/first_run.go`（`//go:build linux`）
- Modify: `cmd/happy/main.go`（进入待首设模式的判断）、`cmd/happy/healthcheck.go`、`cmd/happy/management_https_probe.go`、`cmd/happy/owner_enrollment_status.go`
- Test: `cmd/happy/first_run_test.go`、`cmd/happy/healthcheck_test.go`（补 `setup`）

**Interfaces:**
- Consumes: Task 1、Task 5；`core.LoadLocalIdentityPolicy`、`core.OpenLocalIdentity`、`LocalIdentity.Preview`、`LocalIdentity.Execute`、`LocalIdentity.EnrollOwnedFoldersOnMount`、`readLocalPrivateInput` 的文件规则。
- Produces:
  - `const containerStoragePath = "/var/lib/happy-storage"`
  - `func firstRunPending(data, policyPath string) bool` — 票据存在，且 `core.OpenLocalIdentity(filepath.Join(data,"state.json"), policy)` 成功（随后立即关闭）。
  - `func claimFirstRun(ctx context.Context, data, policyPath, storage string, c server.FirstRunClaim) error`：
    1. 读票据，`Normalize` 后常量时间比较；不符 → `first_run_ticket_invalid`。
    2. `confirm != password` → `invalid_input`。
    3. `OpenLocalIdentity(state, policy)` → `Preview(LocalIdentityDraft{Operation:"initialize", Username, DisplayName}, password)` 失败则返回其错误码 → `Execute(plan.ID, true)` → `Close()`。
    4. `storage != ""`：把 `{"username","password"}` 写入应用目录下的临时私有文件（`0600`，随机名），重新 `OpenLocalIdentity(state, nil)`，调用 `EnrollOwnedFoldersOnMount(ctx, tmp, storage, func(plan) bool { return plan.MediaRoot == storage })`，无论成败都删除临时文件。
    5. `firstrun.Remove(data)` 删除票据。
  - `func serveFirstRun(l net.Listener, data, policyPath, storage, origin string, assets fs.FS) error` — 用 Task 5 的处理器服务；`Done()` 关闭后等 500ms 返回 `nil`；启动时向日志打印设置码和访问地址。
  - `main.go`：在监听器包好 TLS 之后、`openGatewayWithPolicyCheck` 之前：

```go
	if dockerContainerRequested && *dockerInput == "" && firstRunPending(path, *policyPath) {
		return serveFirstRun(l, path, *policyPath, containerStoragePath, *managementOrigin, web.Assets)
	}
```

  - 健康检查：`checkManagementHealthAuthority` 与 `probeManagementReady` 接受 `{"status":"ready"}` 或 `{"status":"setup"}`。
  - `owner-enrollment-status`：`{"kind":"first-run"}` → `owner_enrollment_required`。

- [x] **Step 1: 写失败测试**（Linux；应用目录 0700 归 euid；`storage` 传空串时不登记文件库）

```go
func TestClaimFirstRunCreatesOwnerAndConsumesTicket(t *testing.T) {
	data := t.TempDir()
	policy := filepath.Join(data, "password-policy.json")
	raw, _ := firstrun.BaselinePolicy()
	if e := os.WriteFile(policy, raw, 0600); e != nil { t.Fatal(e) }
	code, _ := firstrun.NewCode()
	if e := firstrun.Store(data, code); e != nil { t.Fatal(e) }
	claim := server.FirstRunClaim{Ticket: code, Username: "alice", DisplayName: "Alice", Password: "correct horse battery", Confirm: "correct horse battery"}
	wrong := claim
	wrong.Ticket = "AAAAAAAA-AAAAAAAA-AAAAAAAA-AAAAAAAA"
	if e := claimFirstRun(context.Background(), data, policy, "", wrong); e == nil || e.Error() != "first_run_ticket_invalid" { t.Fatalf("wrong ticket = %v", e) }
	if _, e := firstrun.Load(data); e != nil { t.Fatal("ticket consumed by failed attempt") }
	if e := claimFirstRun(context.Background(), data, policy, "", claim); e != nil { t.Fatal(e) }
	if _, e := firstrun.Load(data); !os.IsNotExist(e) { t.Fatalf("ticket remains: %v", e) }
	c, e := core.OpenLocalIdentity(filepath.Join(data, "state.json"), nil)
	if e != nil { t.Fatal(e) }
	defer c.Close()
	if _, e = c.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "bob", DisplayName: "Bob"}, "another long password"); e == nil { t.Fatal("second initialization allowed") }
}
```

- [x] **Step 2–4:** 同上，已完成；第 5 步提交见文末执行记录。另起进程级测试：真实二进制在待首设状态启动 → `auth/mode` 返回 `first-run` → 认领 → 进程退出且状态为 `local-account`。

---

### Task 7: 首设页面（`web/src/FirstRunSetup.vue`、`first-run-model.ts`、`App.vue`、`login-model.ts`）

**Files:**
- Create: `web/src/first-run-model.ts`、`web/src/FirstRunSetup.vue`
- Modify: `web/src/login-model.ts`（`AuthMode` 加 `"first-run"`）、`web/src/App.vue`（登录区分支）
- Test: `web/tests/first-run-model.test.ts`、`web/tests/first-run-setup-mounted.test.ts`

**Interfaces:**
- Produces:
  - `export function firstRunPayload(draft: { ticket: string; username: string; displayName: string; password: string; confirm: string }): { ticket: string; username: string; displayName: string; password: string; confirm: string }` — 规则：票据去空格、大写；用户名 `/^[a-zA-Z0-9][a-zA-Z0-9_-]{2,47}$/`；显示名 1–320 字节；两次密码一致、15–128 码点、UTF-8 ≤ 1024 字节；否则抛 `Error("invalid_input")`。
  - `FirstRunSetup.vue`：props `{ locale: Locale }`，emits `done`；字段：设置码、用户名、显示名、密码、确认密码；提交 `api("setup/claim", payload)`；成功后 emit `done`。
  - `App.vue`：`authMode === "first-run"` 时渲染 `<FirstRunSetup>`；`done` 后显示完成文案并每秒重读 `auth/mode`，直到变成 `local-account`（服务重启窗口内读取失败按继续等待处理，最多 60 秒）。

- [x] **Step 1: 写失败测试**

```ts
import assert from "node:assert/strict";
import test from "node:test";
import { firstRunPayload } from "../src/first-run-model.ts";

test("first-run payload normalizes the ticket and keeps valid fields", () => {
  const payload = firstRunPayload({ ticket: "aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa", username: "alice", displayName: "Alice", password: "correct horse battery", confirm: "correct horse battery" });
  assert.equal(payload.ticket, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
  assert.equal(payload.username, "alice");
});

test("first-run payload rejects invalid input", () => {
  const base = { ticket: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", username: "alice", displayName: "Alice", password: "correct horse battery", confirm: "correct horse battery" };
  for (const patch of [{ ticket: "short" }, { username: "a" }, { username: "bad name" }, { displayName: "" }, { password: "short", confirm: "short" }, { confirm: "different" }]) {
    assert.throws(() => firstRunPayload({ ...base, ...patch }), /invalid_input/);
  }
});
```

  `first-run-setup-mounted.test.ts` 用 `tests/auth-static-harness.ts` 的方式挂载组件，断言六种语言各有标题、提交时调用传入的请求函数且载荷正确、失败时显示错误码。

- [x] **Step 2:** `npm test` 确认失败
- [x] **Step 3–4:** 实现、通过，已完成；第 5 步提交见文末执行记录

---

### Task 8: 根 Compose 与文档

**Files:**
- Modify: `docker-compose.yml`、`README.md`、`docs/docker-hub-install.md`、`docs/docker-advanced.md`、`docs/handoff/plan.md`（状态）
- Test: `scripts/test-docker-hub.py`（如断言根 Compose 的结构需同步）

**Interfaces:**
- Produces: 根 `docker-compose.yml`：
  - `happy-init`：`user: "0:0"`、`network_mode: none`、`read_only: true`、`cap_drop: [ALL]`、`cap_add: [CHOWN, FOWNER, DAC_OVERRIDE]`、`security_opt: [no-new-privileges:true]`、`restart: "no"`、`command: ["container-init", "-data", "/var/lib/happy", "-storage", "/var/lib/happy-storage", "-management-origin", "https://localhost:${HAPPY_PORT:-16666}"]`，挂载与 `happy` 相同。
  - `happy`：`image: ${HAPPY_IMAGE:-docker.io/fooololo/happy:v0.1.4}`、`pull_policy` 默认、去掉 `platform`、`depends_on.happy-init.condition: service_completed_successfully`，其余保持。
  - `HAPPY_STORAGE_DIR` 仍为必填；`HAPPY_HUB_REPOSITORY`、`HAPPY_HUB_INDEX`、`HAPPY_HUB_ARCH` 不再使用。

- [x] **Step 1:** 根 `compose.yaml` 用真实 Compose 解析通过（`scripts/test-compose-first-run.py`，6 项），未设置 `HAPPY_STORAGE_DIR` 时报明确错误。
- [x] **Step 2–3:** 改文件（新增 `compose.yaml`，见执行记录）、更新文档，已完成；第 5 步提交见文末执行记录

---

### Task 9: 真实 Docker Engine 验收（`scripts/verify-compose-first-run.py`）

**Files:**
- Create: `scripts/verify-compose-first-run.py`
- Test: 该脚本自身就是测试；另加 `scripts/test-verify-compose-first-run.py` 做离线语法/参数自检（不连 Docker）。

**Steps:**
1. 用项目 `Dockerfile` 构建本地镜像（或用 `--image` 指定）。
2. 临时目录里放 `docker-compose.yml`，`HAPPY_STORAGE_DIR` 指向新建的空目录；`docker compose -p <随机> up -d --wait`。
3. 断言 `happy-init` 退出码 0；`happy` 为 healthy；`docker compose logs happy` 含设置码。
4. 用应用卷里的 `management-ca.pem` 作为信任根，`GET /api/auth/mode` 为 `first-run`，`/health/ready` 为 `setup`。
5. 无票据、错误票据的认领都被拒（409），且 `auth/mode` 仍为 `first-run`。
6. 正确认领 → 200；容器自行重启；`auth/mode` 变为 `local-account`。
7. 登录 → 上传一个文件到文件库 → 宿主文件目录里能找到该文件。
8. `docker compose down`（不加 `-v`）再 `up -d --wait`：账号能登录、文件仍在。
9. 错盘场景各起一个项目：文件目录预先放入无关文件 → `happy-init` 失败并退出非零；把文件目录指向含 `state.json` 的目录 → 失败。
10. 全部通过输出 `compose_first_run_verified`。

- [x] **Step 1:** 脚本在本机 Docker Engine（OrbStack，linux/arm64）实跑通过并保存输出。
- [ ] **Step 2:** 提交。

---

## 验证总表

| 范围 | 命令 | 预期 |
| --- | --- | --- |
| 新包单测 | `docker exec happy-dev sh -c 'cd /src && sh scripts/go.sh test -race -count=1 ./internal/firstrun/ ./internal/server/ -run "FirstRun|Ticket|GeneratedBundle|BaselinePolicy|Init"'` | ok |
| 命令行单测 | `docker exec happy-dev sh -c 'cd /src && sh scripts/go.sh test -race -count=1 ./cmd/happy/ -run "FirstRun|ContainerInit|Health"'` | ok |
| 静态检查 | `docker exec happy-dev sh -c 'cd /src && sh scripts/go.sh vet ./cmd/... ./internal/... ./web'` | 无输出 |
| 前端 | `cd web && npm run lint && npm run typecheck && npm test`（Node 24、`TMPDIR` 为真实路径） | 全部通过 |
| 真实引擎 | `python3 scripts/verify-compose-first-run.py` | `compose_first_run_verified` |

---

## 执行记录（2026-12-22）

Task 1–9 已实现并在本机验收（macOS 上的 OrbStack Docker Engine，linux/arm64）。与计划的差异：

1. **Task 8：根 Compose 是新增的 `compose.yaml`，`docker-compose.yml` 没有改。** `docker/install-hub.py`、`upgrade-hub.py`、`review-hub-update.py`、`paired-restore-hub.py`、`scripts/pin-docker-native.py`、`docker/upgrade-storage-local.py` 都把根 `docker-compose.yml` 的渲染模型逐字段与保存的模型比对；改它会让已登记的摘要固定安装在下一次核对时失败。Compose 默认优先读 `compose.yaml`，两种安装方式互不影响。
2. **Task 2：证书补了 Subject / Authority Key Identifier。** 原实现的叶子证书不带 Authority Key Identifier，Python 3.13 的严格校验直接拒绝（`Missing Authority Key Identifier`）。`TestGeneratedChainCarriesKeyIdentifiers` 固定这一点。
3. **Task 6：认领中断后可以续做。** 管理员已建成但文件目录登记失败时，再次认领走 `local_initialize_unavailable` 分支继续登记，不重建管理员；`first_run_test.go` 的续做测试固定这一点。
4. **Task 9：另加了真实浏览器走查 `scripts/verify-first-run-browser.mjs`。** ZCode 内置浏览器不信任实例自签 CA（渲染空白页），改用无头 Microsoft Edge + `playwright-core`（装在仓库外的 `.cache/browser-check`，不改系统信任设置）。脚本覆盖：390 × 844 下 4 主题 × 6 语言共 24 种已存偏好组合（主题被绘制、页面语言正确、44px 触控目标、无横向溢出）；错误设置码被拒且账号保留；正确设置码完成首设、页面自行等到重启后的登录页；手机与桌面宽度登录进控制台。
5. **各任务的第 5 步「提交」没有执行。** 没有收到提交指示，改动留在分支 `handoff-execution` 的工作区。

验证总表在本机的实际命令与结果（权威 Go 验证在 `happy-dev` 容器内以 `1000:1000` 运行，通过 `/work-go.sh` 同步到容器原生目录后执行；在 `/src` 绑定挂载上直接跑会出现与身份校验相关的假失败）：

| 范围 | 实际命令 | 结果 |
| --- | --- | --- |
| 新包与命令行单测 | `docker exec -u 1000:1000 happy-dev sh /work-go.sh test ./... -timeout 60m -count=1` | 见 [plan.md](../../handoff/plan.md)「执行记录」W0 行 |
| 静态检查 | `sh scripts/go.sh vet ./cmd/... ./internal/... ./web`（容器内）；`gofmt -l`（宿主机） | 无输出 |
| 前端 | `npm test` 5549 项、`npm run test:product` 5538 项通过；`npm run lint`、`npm run typecheck`、`npm run format`、`npm run build` 通过 | 全部通过 |
| Compose 解析 | `python3 -IBS scripts/test-compose-first-run.py`（真实 `docker compose config`） | 6 项通过 |
| 验收脚本自检 | `python3 -IBS scripts/test-verify-compose-first-run.py` | 4 项通过 |
| 真实引擎 | `python3 -IBS scripts/verify-compose-first-run.py --image docker.io/fooololo/happy:first-run-local --pull-policy never --port 17666 --subnet 172.30.93.0/24 --engine-storage` | `compose_first_run_verified 39s` |
| 真实浏览器 | `node scripts/verify-first-run-browser.mjs https://localhost:<端口> <私有设置码文件>` | `browser_first_run_verified 10 steps`（首设、登录之外，增加了浮球开关、文件库初始化、上传、下载） |

原始输出保存在 [docs/handoff/evidence/2026-12-22](../../handoff/evidence/2026-12-22/README.md)。

`--engine-storage` 是 OrbStack / Docker Desktop 专用：这台机器的引擎虚拟机里 `/var/lib` 是合成叠加层，目录读回不一致，会让文件目录登记误报不完整；把目录放到 `/var/lib/docker/volumes`（btrfs）下才可靠。Linux 主机上不需要这个参数。
