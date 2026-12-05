# Cloudflare DNS：本地原生启用与人工确认

## 当前适用范围

此功能已接入实际 core、管理 HTTP 与原生 CLI，不再只是 transport 测试替身。普通生产二进制已验证正式 TTY 初始化、默认关闭、私有凭据加载、owner descriptor 与注销拒绝旧会话；独立测试标签下已验证真实 HTTP 与自有 TLS 服务的 GET／PATCH、响应丢失及撤权流程。

这些证据不代表真实 Cloudflare 账号或外网 DNS 更新已经验收。当前统一候选仍等待最终前端完整门禁、对应嵌入资源与同版原生组合验收；没有浏览器或 Docker 运行验收，也没有受支持的 Cloudflare Docker 启用 profile。

## 1. 先建立正式本地账号

仅在可信本机终端运行。准备所有者私有的数据目录与凭据目录，并按[密码策略格式](../password-policy.md)准备实际策略文件。示例的 `$BASE` 必须是你实际使用的规范绝对路径，目录及文件不得经过符号链接；私有目录通常为 `0700`，凭据文件为 `0600`，还必须满足程序的所有者与祖先目录保管检查。

```sh
BASE=/absolute/path/to/happy-private
./happy -data "$BASE/data" \
  -identity-action initialize-interactive \
  -password-policy "$BASE/password-policy.json"
```

使用真正 controlling TTY，按提示输入用户名、显示名及两次隐藏密码，然后核对计划并输入完整 plan ID。密码不是命令参数、环境变量或 JSON 密码文件。已有身份、恢复或未完成的初始化应按各自原流程处理，不能用此命令接管。

初始化与下面的 Cloudflare 启动参数是互斥的两次独立操作。没有正式 local-account 时，启用 Cloudflare 会失败关闭，不会退回 bootstrap token。

## 2. 准备私有凭据文件

`$BASE/cloudflare.json` 的结构如下。所有占位值都必须替换；示例不含可用令牌。

```json
{
  "version": "cloudflare-token-v1",
  "credentials": [
    {
      "ref": "home-dns",
      "zoneId": "<32位小写十六进制zone ID>",
      "token": "<你的私有Cloudflare API token>"
    }
  ]
}
```

文件最多 80 KiB、1 至 16 项；`ref` 唯一且符合 `[a-z][a-z0-9-]{0,31}`。只允许上述字段，拒绝重复字段、null、错误类型和非法编码。token 必须通过适配器校验，不要把它写入服务配置、命令行、日志或分享材料。程序不搜索环境变量，也不提供自定义 endpoint、CA、代理或 transport 参数。

凭据只在启动时读取为密封快照，编辑文件不会热更新。加载成功、descriptor 可用或看到 ref 都只证明本地安装，不证明令牌具有远端区域权限。

## 3. 显式启动本地管理服务

```sh
./happy -data "$BASE/data" \
  -listen 127.0.0.1:16666 \
  -password-policy "$BASE/password-policy.json" \
  -ddns-cloudflare-input "$BASE/cloudflare.json"
```

不传 `-ddns-cloudflare-input` 则默认关闭。该参数只能出现一次且不能为空，必须是规范绝对路径；不要放在 positional 参数或 `--` 之后。

只允许规范 `127.0.0.1:1024..65535` 管理监听，端口不能有前导零。不能与 container-bind、container-management-network、management-origin、management-tls-input、management-ca、healthcheck、身份初始化／恢复、ACME 准备或 MCP stdio 独占模式混用，显式空值或 false 也不能用来绕过互斥校验。这是受支持的本地管理配置，不是容器检测或远程部署支持。

用正式、不受服务范围限制的 owner 账号登录；reader、受限主体、bootstrap 和恢复模式都不能取得此更新权限。关闭时程序先取消并等待 Gateway 活动，再关闭凭据快照；不能撤回已经发送到远端的修改，也不承诺完整擦除 Go 字符串内存。

## 4. 配置与执行分开确认

服务配置是被动数据：`kind: "ddns"`，`cloudflareDNS` 包含 `provider`（固定 `cloudflare-v1`）、`credentialRef`、`zoneId`、`recordId`、`recordName`、`recordType`（A 或 AAAA）与 `content`。`recordId` 必须是 32 位小写十六进制；`recordName` 使用规范的小写 ASCII／IDNA 名称。选择实际已安装 ref 及其 zone，填写对应记录及目标 IP。只支持现有 DNS-only（`proxied: false`）记录，橙云代理记录会被拒绝，不会自动关闭代理。保存配置即使启用服务，也不授权远端请求；本纵切没有自动轮询、定时更新或自动发现公网 IP。

人工操作顺序：

1. 明确同意读取后，预览发送一次 GET，显示实际记录、修改前后值、计划 ID 和有效期。没有读取同意不应发送请求。
2. 核对完整预览后再单独确认执行。执行只更新该 A／AAAA 记录的 `content`，不创建或删除记录，不改代理、TTL 等元数据。预览不是远端 CAS 保证，远端可能并发变化。
3. `202 {job}` 只表示已接纳，不是更新成功。必须查看回执终态；正常 HTTP handler 结束不应取消已经接纳的 job。
4. 若执行回复丢失，使用原 `planId` 与原 `key` 查询回执／恢复同一操作，不新造 key 自动重发。一次授权不会因为重试变成第二次 PATCH。

公开接口均位于 `/api/ddns/cloudflare/`：`descriptor` 为 GET；其他为 POST。请求体分别为：

```text
preview:      {name, readConsent: true}
execute:      {planId, key, confirm: 与 planId 完全相同的字符串}
receipt:      {planId, key}
read-current: {jobId, readConsent: true}
```

POST 使用同源 Origin、application/json 和正式会话；只允许约定字段、最多 4 KiB，鉴权先于 body 解码。预览与读取现状返回裸 DTO，执行返回 HTTP 202 `{job}`，回执返回 HTTP 200 `{job}`。不要在请求或配置中附加 token。

## 5. 不确定结果、撤权与恢复边界

可能已经发出 PATCH 后发生错误时，结果保留 `unknown`。再次明确同意读取现状即使发现目标值已经相符，也不能把历史 `unknown` 洗成成功，不能因此自动再发 PATCH；目标围栏由服务端持久保留，换 credential ref、重启或修改服务名都不会清除，也不能用这些操作绕过。

界面遇到 401 会清除本地 authenticated 状态与待批准计划，失效旧会话，不能只关闭本面板继续写；必须重新登录并获取新的授权状态。后端持久的 `WriteBlocked`／`recovery_required` 则表示存储恢复安全锁，重新登录不能解除，须按恢复流程处理。导航离开或取消会使旧回调失效；重新登录后重新读取授权状态，不沿用旧批准。

面板保存的原操作 tuple 仅在当前内存生命周期内用于恢复，不持久到 localStorage/sessionStorage，不承诺跨页面刷新、进程重启或新身份恢复。发生这些变化后应查看服务端历史和当前权限；不要通过猜测旧 key、生成新 key 或反复点击来处理不确定结果。
