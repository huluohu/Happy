# 从可信本机 HTTPS WebDAV 列出文件

`happy dav-source-list` 是只读原生命令。指定已有的 HTTPS WebDAV 集合（URL 必须以斜杠结束）及单张可信 CA 的 PEM 文件：

```sh
happy dav-source-list --collection=https://localhost:18443/archive/q4/ \
  --ca=/srv/happy/owned-webdav-ca.pem
```

当前只连本机 IPv4 回环，核对 URL 中的主机名和明确指定的 CA，不走代理、不查 DNS、不跟随跳转。不带登录信息，不写入来源。每次执行只读取一层目录。例如：

```json
[{"name":"copies","directory":true},{"name":"审计 Q4.txt","directory":false}]
```

`[]` 仅表示服务器确认集合存在且确实为空；TLS 失败、连接中断或来源拒绝时，命令退出失败（`dav_source_unavailable`），而不是返回空列表。有越界或歧义路径、无效的 DAV 结构或应答超限时返回 `dav_source_response`。列表最多接受 512 个子项和 256 KiB 响应体。只接受单张 CA 证书，不接受私钥文件。不要复制来历不明的 CA。

以上直连模式不写登记。要在 Files 页和命令行复用已批准来源、凭据及跨重启配置，见[原生来源登记说明](../webdav/native-files-source.md)。这不是完整的远端存储模块。独立 HTTPS 客户端测试覆盖绝对路径／绝对 URI、多组响应、中文空格、真实空目录与断线；不代表 UI、浏览器或 Compose 已通过。

## 下载一个已知文件

使用列表中的原文件名（不要预先做 URL 编码），指定一个新的绝对输出路径，以及从可信渠道取得的文件 SHA-256。输出目录须已存在、权限为 0700，文件限 8 MiB。

```sh
happy dav-source-fetch --collection=https://localhost:18443/archive/q4/ \
  --ca=/srv/happy/owned-webdav-ca.pem --file='审计 Q4.txt' \
  --output='/srv/happy/private/审计 Q4.txt' --sha256="$EXPECTED_SHA256"
```

下载数据流写入同目录的私有暂存文件。收到完整响应并核对 SHA-256 后才会创建目标文件；若目标已存在（包括下载中途出现），不会覆盖。截断、超限、偏离来源路径、跳转或校验失败都不会留下正式目标。强制终止可能留下私有暂存文件。Linux 在成功回执前同步目标目录；如果目标名称已发布，但清理或目录同步无法确认，命令返回 `dav_source_destination_uncertain`，应先检查原路径与 SHA-256，不要盲目重试或删除。其他平台未验证目录同步。此命令不支持恢复未完成下载、浏览器保存或来源登记和认证。

## 原生管理 HTTPS：为 Files API 配置一个固定来源

启动 Happy 时，可将经过确认的上述集合写入部署配置，通过 `--files-dav-collection=https://localhost:18443/archive/q4/` 和 `--files-dav-ca=/srv/happy/owned-webdav-ca.pem` 显式绑定一个只读来源。必须启用原生管理 HTTPS，来源仅回环且端口不能是 Happy 自身管理端口；不适用于容器。启动不探测来源，变更需要更新启动配置并重启。此处没有来源注册表，Happy 不自行把该配置写进状态。

已登录的主账号使用带当前会话标记的 `GET /api/files/dav-source` 列表；带同源请求头与当前会话标记的 `POST /api/files/dav-source/download`，正文为 `{"name":"审计 Q4.txt"}`，下载时不需要操作员预先输入摘要。Happy 验证 TLS 和 HTTP 完整帧，最多读取 8 MiB，并且仅在全部收到后返回附件。拒绝无法判断是否完整的关闭定界响应。来源故障不是空目录，登录或会话无效时不会访问来源。固定启动参数是独立模式。来源登记、内网范围和上游凭据见[原生来源登记说明](../webdav/native-files-source.md)。

已登录的所有者可以在「私有文件 → WebDAV 来源」展开已配置或登记的来源，并按「刷新」列出根目录。「打开文件夹」明确读取下一层，「返回上一级」回到父目录；当前层的安全文件名可下载。不会自动回退到本地文件；失败不会显示为空目录。界面提示仅代表已将下载交给浏览器，不代表已经保存到磁盘。

嵌套列表使用带当前会话标记和同源请求头的 `POST /api/files/dav-source/browse`，示例正文为 `{"folder":["年度","Q4"]}`。嵌套下载使用既有下载路由，正文为 `{"folder":["年度","Q4"],"name":"审计 Q4.txt"}`。最多八级；每个名字都是解码后的独立目录名，不是 URL 或另外的来源。拒绝路径分隔符、点目录和形似预编码的百分号转义。不会发送写操作、跟随重定向或切换上游地址。

## 查询来源配额（原生命令）

`happy dav-source-quota` 只读取指定目录在 [RFC 4331](https://www.rfc-editor.org/rfc/rfc4331.html) 中的
已使用和可再分配两个字节数。可以复用同一个已登记来源、固定 TLS 信任和所有者私有凭据；不修改默认来源。

```sh
happy dav-source-quota --registered-data=/srv/happy/data --listen=127.0.0.1:16666 \
  --source-id="$APPROVED_SOURCE_ID" --credential-dir=/srv/happy/dav-credentials \
  --folder='年度/Q4'
```

该命令也接受 `--collection` 和 `--ca` 的现有显式来源方式，不允许和登记模式混用。
没有 `--folder` 时查询已登记集合本身。示例响应：`{"usedBytes":900,"availableBytes":0}`。
`0` 是来源明确报告的值；来源未提供任一字段时，以 `dav_source_quota_unavailable` 退出，
不会填 0，也不会假定无配额。兼容 [Nextcloud 文档](https://docs.nextcloud.com/server/stable/developer_manual/client_apis/WebDAV/basic.html#supported-properties)
中对「可用」的三种特殊值：尚未计算、未知、不限额。此时返回 `availableState` 并省略
`availableBytes`；其他负值仍视为无效应答。此兼容逻辑已在自有 HTTPS 测试来源核对，并非
真实 Nextcloud 实机验证。

在已授权的 Files 页面展开 WebDAV，点击「查看目录配额」查询当前目录。不会随进入页面、切换目录
或语言自动查询。切换来源、会话或目录后清除旧结果。登录拒绝、断线和无效应答分别报错。用量是
来源对该路径报告的统计，可能与上级共用额度，不是目录大小、磁盘总容量或写入权限的承诺；不汇总、
不写入来源、不跟随跳转。

### 下载目录中显示的版本

私有文件页读取目录时会请求源端的强 ETag（文件版本标签）。如果源端返回了唯一可用的标签，下载时会通过 `If-Match` 请求对应版本，并核对下载响应的标签。若源端报告版本已变，或没有返回同一个标签，Happy 不生成附件；界面清除旧列表，请先刷新当前目录，再点击下载。不会自动改取新版本。未报告强标签的来源保留原有普通只读下载；标签并不等于独立的文件 SHA-256，若要对照可信摘要请使用原生命令。

API 客户端可在根目录或嵌套目录请求中设 `X-Happy-DAV-Validators: strong-etag` 取得可用的 `etag`。下载可发送以下 JSON（标签内的引号已转义），成功时收到相同 `ETag`；不匹配返回 HTTP 412 和 `dav_source_revision_changed`。不带这两个可选项的旧客户端行为不变。

```json
{"name":"审计 Q4.txt","folder":["年度","Q4"],"ifMatch":"\"q4-v1\""}
```

## 删除备份恢复为同目录副本

在「文件 → WebDAV 来源 → 找回 WebDAV 文件」中，所有者可输入删除回执的
恢复编号，查看备份名、原目录、字节数和 SHA-256。只有当前来源同时开放受控
写入和恢复目录、且备份仍属于同一来源时，才可恢复。留空使用原文件名；
若远端已存在更新版本，填写同一目录的新名称并再次确认即可保留两个版本。
支持中文和文件名中间的空格，不接受路径、与原名等同的名称或模糊编码。

仅对选定的新名称发出不覆盖的条件写入。需要来源支持原子的
`If-None-Match: *`；即使检查后其他人先建了该文件，也不会覆盖。成功回执
绑定新名称和已读回核对的备份摘要。原文件、本地备份均保留；如果响应中断
或无法核对，先查看界面列出的实际目标，不自动重复提交。
此流程是同来源、同目录、单文件恢复，不是跨来源恢复或批量同步。
