# 大喜：原生受保护的 MCP 连接（当前范围）

此 Linux 原生命令默认只连接同机的 HTTPS MCP 资源。它不会启动管理服务，不会自动
执行厂商工具。可发起一次限定的原生 OAuth 授权（见下文），不会后台刷新访问令牌。
它不代表跨主机 MCP 已实测，图形界面或瑞兽已集成。

使用者自行批准提供方和工具。在大喜数据目录之外，准备一个放在自己独占的
`0700` 目录内的 `0600` JSON 文件，包含：

- `version`: 1，`state`: `connected`。
- `endpoint`: 精确到路径的 `https://127.0.0.1:端口/mcp` 或 `https://localhost:端口/mcp`。
  如果资源由你管理且在可信私网，可写 `privateLan: true` 并填一个 RFC 1918 的字面
  IPv4 地址，TLS 证书须含对应 IP SAN。不会查询 DNS、通过代理或切换到别的地址。
- `rootPEM`: 选定提供方的单张 CA 证书 PEM 文本。
- `accessToken`: 已授权的 Bearer 访问令牌。不要把它放入 URL、命令参数、截图或共享记录。

```sh
happy mcp-catalog --list-protected-tools --private-connection /absolute/private/connection.json
happy mcp-catalog --call-reviewed-protected-tool TOOL --private-connection /absolute/private/connection.json
happy mcp-catalog --disconnect-protected --private-connection /absolute/private/connection.json
```

有控制终端时，明确确认一次后才联网。名单命令只列出报告的工具名称，不执行工具；
名单不是对提供方或工具的安全认证。工具必须是当前列表里有明确的只读提示、
无额外参数的那个工具。提供方的只读提示不等于安全保证。大喜不会跟随跳转或重试
中途断开的调用，返回的文本也不具备工具权限。

本地断开会先持久化不可用状态并移除当前配置里的令牌，不联系提供方。重启或
再次执行原命令也不会从该文件发出调用。此操作不撤销服务方令牌，也不能删除
曾手动复制或备份的令牌；不要将这个文件加入备份。要重新授权，应使用新的有效
凭据明确建立新连接。

## 通知提供方撤销访问令牌

若所选提供方使用公用 OAuth 客户端、支持
[RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html)，可以在连接文件中额外指定
`revocationEndpoint` 和 `publicClientId`。撤销端点必须和 MCP 资源使用同一个
固定 HTTPS 主机、端口和 CA，不接受跳转或服务端临时提供的新地址。不支持客户端
密钥、刷新令牌撤销或代替用户确认提供方政策。

```sh
happy mcp-catalog --revoke-protected --private-connection /absolute/private/connection.json
```

用户明确确认后，大喜先持久化本地断开，再向已选端点发送一次撤销请求。提供方
若未明确应答，本地仍断开，不会自动重试。HTTP 200 只表示提供方回应了撤销请求，
不单独证明该令牌已从所有资源失效；请按提供方记录核实。仅本地断开仍使用
`--disconnect-protected`，它不会发出任何提供方请求。

## 原生 OAuth 授权

可用已有的公用 OAuth 客户端为一个已确认的 MCP 资源授权，不必手工粘贴访问令牌。
这版仅支持同一 HTTPS 主机和端口的 MCP 资源与授权服务器、根路径发行者、
发行者自行提供的根级授权服务器元数据、PKCE S256，以及一项明确的权限。已知
提供方必须允许浏览器返回动态端口的 `http://127.0.0.1:端口/oauth/callback`。
浏览器应能验证提供方证书；不要关闭证书验证。

另备一个本人独占文件，`version` 为 1、`state` 为 `oauth_pending`，
并包含 `endpoint`、`rootPEM`、`issuer`（无尾斜线的 HTTPS 根地址）、
`publicClientId` 和单个 `scope`。选填 `privateLan`、`revocationEndpoint`。
不要填写 `accessToken`；权限和位置要求同上。

```sh
happy mcp-catalog --connect-protected-oauth --private-connection /absolute/private/connection.json
```

确认后，在同机的可信浏览器中打开终端给出的临时链接。只有原请求状态、发行者
和回调符合要求才会向已选端点交换一次代码，并保存有到期时间的访问令牌。
不匹配的发行者或在提供方声明支持时缺失的发行者会拒绝；启动授权时不会列出
或执行工具。授权窗口为两分钟。默认不保存、不使用刷新令牌，过期后需重新授权。
这不是自动发现任意提供方或注册客户端的完整实现。
参考 [MCP 授权响应验证](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization#authorization-response-validation)。

## 可选：手动刷新并轮换令牌

如果提供方支持和声明会发放可轮换的刷新令牌，可在初次授权的配置中另加绝对路径
`refreshKeyFile`。把密钥放在另一个本人独占的 `0700` 目录，文件权限 `0600`。
密钥文件是 `version` 为 1、`key` 为 32 字节随机密钥的无填充标准 Base64 的 JSON。
不要把密钥和连接文件放进同一份备份。刷新令牌加密保存；它跟原资源、发行者、
权限、客户端和证书绑定。

```sh
happy mcp-catalog --refresh-protected-oauth --private-connection /absolute/private/connection.json
```

只在本人明确确认后刷新一次。在请求前先持久化暂停访问；只有拿到新的访问令牌和
不同的刷新令牌才恢复。如果提供方失败、连接中断或结果不确定，原凭据不会再用，
请重新授权，不要恢复旧连接文件。此命令不会调用工具或后台自动刷新。断开后，
新进程也不会再调用或刷新。本地断开会丢弃保存的刷新令牌，当前的提供方撤销命令
仍只请求撤销当次访问令牌，不保证整个授权被提供方吊销。

另可在**初次授权**时明确设置 `autoRefresh: true`。它只在本人已经确认一次列表或
工具调用、访问令牌又确实过期时，先刷新一次再继续。未启用时不会自动刷新；后台
不会刷新。请求一旦发往工具，401、掉线或未知结果都不会触发刷新后重放。出现
刷新不确定时仍须重新授权。
