# 检查 DNS-01 别名（自有本机 DNS）

在你控制的本机权威 DNS 上，检查指定域名的 ACME 挑战别名是否与批准值一致：

```sh
happy acme-dns-alias-check --name='*.app.example.test' \
  --alias=_acme-challenge.auth.example.test --server=127.0.0.1:15353
```

也可用普通域名或 `[::1]:端口`。用小写域名且不加结尾圆点。命令只向该回环端口发一次 DNS 查询，核对唯一的本机权威 CNAME，不跟随别名、不使用系统解析器、不写任何记录，也不联系 CA。别名不符、回复截断或无权威应答就失败。通过只代表本机观察一致，不代表公网传播、DNSSEC、TXT 写入、通配符签发或续签通过。

## 在自有测试环境签发一张证书

Linux 原生 Happy 可对一个 `.test` 域名（普通域名或单个通配符）做一次 DNS-01 签发。不需要在 Compose
里增加文件或挂载。DNS 主服务器和 CA 均须绑定到显式配置的本机回环地址和非特权端口，
不使用系统 DNS 解析器、公共 CA 或云 DNS 服务。

在权限为 `0700` 的新目录内创建权限为 `0600` 的 JSON 配置文件。配置字段如下：

- `version`：填 `1`。 `name`：准确的一个证书名称，例如 `*.app.example.test`。
- `alias`：挑战 CNAME 的目标，例如 `_acme-challenge.auth.example.test`；
  `zone`：目标所在区，例如 `auth.example.test`；`address`：权威 DNS 的本机 TCP 地址。
- `tsigName` 和 `tsigSecret`：测试 DNS 的 HMAC-SHA256 TSIG 密钥名及 Base64 密钥。
  在 DNS 主服务器上也要把此密钥的更新权限限制为上述一个目标的 TXT；不要使用整个区的更新密钥。
- `directory` 和 `caAddress`：测试 ACME 的 HTTPS directory URL 和对应的本机连接地址。
- `transportRootPEM` 和 `issuerRootPEM`：分别信任 HTTPS 连接和证书签发链的 PEM 根。
- `accountKeyPEM` 和 `leafKeyPEM`：两把不同的 P-256 PKCS#8 PEM 私钥。

```sh
happy acme-dns-issue --profile /绝对路径/私有目录/profile.json --apply
```

Happy 确认精确的权威 CNAME 后，只在目标写入本次的 TXT 值。CA 确认授权后，Happy 只删除
这个值，保留原有 TXT。更新前后的记录不符，或写入结果不明时，会停止且不重试；目录里的
`dns01-operation.jsonl` 保留用于人工核对，不要删除它后盲目重跑。

成功时输出 `dns01-chain.pem`，不会替换当前证书或开启自动续签。将普通域名证书与同一
私钥按[管理端 HTTPS](../native-management-https.md)的格式放入私有 TLS 配置，即可显式启用。
管理端仍要求证书的 SAN 包含所选管理域名；通配符证书可用于支持通配符的 TLS 服务。公网传播、生产 DNS、现有证书自动切换、多域名共用一个订单和自动续签
不在此方式的覆盖范围内。

## 给原生管理端安排一次到期续签

Linux 原生、已创建管理员的 Happy 可对上述方式签发并正在使用的**单个普通测试域名**预约一次续签。保持原来的 HTTPS 地址和 TLS 配置文件；不用改 Compose。配置文件的目录须位于 Happy 数据备份目录之外。

将签发时输出的 `profileSHA256`、`fingerprint` 和 `accountURL` 写入同一私有目录下新的 `renew.json`（权限 `0600`）。以下字段均必填：

| 字段 | 值 |
| --- | --- |
| `version` | `1` |
| `profile` | 同目录的签发配置文件名，例如 `profile.json` |
| `profileSHA256` | 签发输出的 `profileSHA256` |
| `currentFingerprint` | 签发输出的 `fingerprint`，必须与当前 HTTPS 叶证书一致 |
| `accountURL` | 签发输出的 `accountURL`，不是私钥 |

在现有原生 HTTPS 启动参数上加 `--management-acme-renew-dns01=/绝对路径/私有目录/renew.json`。不要与手动热重载、预设证书切换或 HTTP-01 续签选项同时使用。Happy 在旧证书有效期最后三分之一内，使用原账号与密钥续签，验证签发链和准确域名后在同一个 HTTPS 入口切换。只增删当前验证值，不改 DNS 中其他 TXT。

若订单结果不明，仍提供原证书，不会重启后重下单；保留 `dns01-renewal.jsonl`，供人工核对。若新证书已确认且终态已保存，重启只读取这个证书结果，不再联系 CA 或 DNS。版本 1 只授权这一代证书，不自动滚动到下一代。CA 须提供本次订单的全新 DNS 验证，不接受直接复用旧授权。不适用于生产 CA、公网权威 DNS、通配符管理地址或已过期的旧证书。

## 授权同一入口连续续签两次

在**尚未使用的新计划目录**里，将 `renew.json` 的 `version` 设为 `2`，其余字段与单次计划相同。保持原来的 DNS 权限、账号、密钥和 HTTPS 地址。Happy 先续签并启用第一张新证书，验证该次的完整记录后，才等待新证书自己的续签窗口。每轮只下一单，不把第一轮的订单当成第二轮订单。

保留 `dns01-renewal.jsonl` 和 `dns01-renewal-2.jsonl`。第二轮结果不明时，第一轮证书继续服务到其有效期结束；重启不会补单。两轮都成功后，重启会验证两次记录并继续提供第二轮证书，即使第一轮证书已经过期。不要改旧计划或删除旧记录来重开续签。此版本只授权两轮，不自动发起第三轮，仍仅支持自有测试环境。

## 把根域和通配符放进同一张证书

如需在自有测试环境为 `app.example.test` 和 `*.app.example.test` 共用一张证书，将**签发配置** `profile.json` 的 `version` 设为 `2`，`name` 填不带星号的根域 `app.example.test`。其他字段和命令不变。两个名称共用同一个 CNAME 和 TXT 更新权限，不需要放宽 DNS 主服务器权限。Happy 先确认两个授权，再分别写入和删除自己的验证值；不会删除原有 TXT。任一授权结果不明时，不重新下单，也不把未确认的证书应用到当前入口。

通过同样的续签配置，可以对已启用的这张证书预约一次或两次续签。**签发配置**的版本决定证书覆盖的名称；**续签计划** `renew.json` 的版本决定续签次数，两者独立。管理端继续只接受原先指定的 HTTPS 主机名，不会因为证书包含通配符就放开子域的管理权限。证书可在另一个明确配置的 HTTPS 服务上验证根域和一级子域；不覆盖更深层级子域或其他域名。

## 两个反代站点一起换证

如需把上述证书用于两个测试站点，可用原生 `happy site-acme --profile /绝对路径/私有目录/sites.json`。先按前面的步骤签发、准备 TLS 文件和续签计划。网站配置也是本机私有 JSON，权限 `0600`，包含以下字段：

| 字段 | 示例 |
| --- | --- |
| `version` | `2` |
| `listen` | `127.0.0.1:18443` |
| `origin` | `https://app.example.test:18443` |
| `upstream` | `127.0.0.1:18080` |
| `childOrigin` | `https://edge.app.example.test:18443` |
| `childUpstream` | `127.0.0.1:18081` |
| `tlsInput` | 已启用的配对证书和私钥 JSON 文件的绝对路径 |
| `renewalPolicy` | 对应的 `renew.json` 绝对路径 |

两站共用证书，但各自只转发到指定的回环上游。只有这两个明确列出的主机可访问；通配符证书不会添加其他站点，也不会开启管理接口。这个本机测试入口只转发 GET/HEAD，不改 Compose。续签成功后，两站的新 TLS 连接使用同一张新证书；结果不明时继续使用仍有效的旧证书，不在重启后补单。
