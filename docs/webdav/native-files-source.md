# 大喜原生文件：登记并使用 WebDAV 来源

Linux 原生 HTTPS 模式可登记最多 16 个 WebDAV 来源，网页同一时刻使用其中一个。
网页支持列出子目录和下载，默认保持只读；下述独立命令可显式新建单个文件或目录，也可对单个文件改名或在验证本地备份后删除。未在 Compose 中启用。
默认只接受本机 HTTPS 回环地址；也可明确登记受信的内网来源。不要使用大喜
管理端口，建议给大喜配置只读上游账号。下面先演示首次登记。

1. 在大喜原有的私有数据目录（权限 `0700`）内登记来源。使用实际的大喜管理地址、来源集合地址和签发来源证书的单张 PEM CA：
   ```sh
   happy dav-source-register --data=/path/to/happy-data --listen=127.0.0.1:16666 \
     --collection=https://127.0.0.1:17443/archives/ --ca=/path/to/source-ca.pem
   ```
2. 保持原生 HTTPS 的数据目录、管理域名及证书参数不变，启动大喜时加 `--files-dav-registered`。不要同时传 `--files-dav-collection` 或 `--files-dav-ca`。
3. 以管理员登录，打开「私有文件」中的 WebDAV 来源，然后刷新目录并下载文件。上游离线时显示不可用；恢复后手动刷新即可。

登记时不联系上游。来源地址和 CA 公钥保存在大喜数据目录，原 CA 文件无需保留供大喜运行。
首次登记命令不会覆盖原配置。需要换来源时，优先通过下文的来源目录添加并切换，再按需
移除旧登记；不要删除或替换整个注册文件。若要禁用已登记来源，启动时去掉
`--files-dav-registered`，也不要启用下文的来源登记入口。

## 在命令行复用同一来源

列表和受校验的单文件导出会读取同一登记，不需要再次传入集合地址或 CA。命令必须由有权读取私有数据目录的本机账号运行，且传入实际的大喜管理地址。导出要求文件的已知 SHA-256 和本机私有输出目录（`0700`）；内容不匹配或目标文件已存在时不会发布或覆盖目标。

```sh
happy dav-source-list --registered-data=/path/to/happy-data --listen=127.0.0.1:16666
happy dav-source-fetch --registered-data=/path/to/happy-data --listen=127.0.0.1:16666 \
  --file='审计 Q4.txt' --sha256="$EXPECTED_SHA256" --output='/path/to/private/审计 Q4.txt'
```

如需查看源端报告的版本，可给 `dav-source-list` 加 `--with-etag`。只为返回单个有效强标签的文件
显示 `etag`，文件夹、弱标签、歧义或上游不支持的条目不带此字段。默认列表格式不变。
把选中文件的标签用于导出时，仍须提供独立确认的 SHA-256；标签本身不证明内容。

若已有可信的源端版本标签，可另加 `--if-match='"file-v7"'`（双引号属于标签）。
只接受单个强 ETag，且源端必须返回完全相同的 ETag 和匹配的 SHA-256。源端返回 412、
不返回 ETag 或返回不同标签时，会拒绝保存，不自动重试或退回无条件下载。
没有独立记录的 ETag 时继续使用原先的 SHA-256 校验方式。

## 从命令行新建单个远程文件

在你管理并已核实支持原子 `If-None-Match: *` 的 WebDAV 服务器上，可用独立的上传账号
为已登记来源新建文件。要求显式来源 ID、私有凭据、数据 SHA-256 和 `--create-only`。
目标文件先经 HEAD 检查，PUT 必须带标准的“仅不存在才创建”条件；已存在或源端返回
412 均拒绝。上游忽略条件时无法保证并发不覆盖，不能在未核实语义的服务器上启用。

```sh
happy dav-source-create --create-only --registered-data=/path/to/happy-data \
  --listen=127.0.0.1:16666 --source-id="$SOURCE_ID" \
  --credential=/absolute/private/writer.json --folder='年度/Q4' \
  --file='审计 Q4.txt' --sha256="$EXPECTED_SHA256" < '/path/to/private/审计 Q4.txt'
```

从标准输入读取最多 8 MiB，发送前校验 SHA-256。只有源端返回 201 且同地址 HTTPS GET
读回相同 SHA-256 才出成功回执。若返回 `dav_source_write_unconfirmed`，文件可能已经存在：
先确认源端，不要自动重试或删除。命令不跟随重定向，不支持覆盖、删除、改名、续传或网页写入。
写账号与日常只读网页配置分开，并只给该账号授予目标目录所需的权限。

## 从命令行新建单个远程目录

```sh
happy dav-source-mkdir --create-only --registered-data=/path/to/happy-data \
  --listen=127.0.0.1:16666 --source-id="$SOURCE_ID" \
  --credential=/absolute/private/writer.json --folder='年度' --directory='Q4 归档'
```

父目录必须已经存在。命令只发送一次 MKCOL，不递归建目录，不改动已有文件或目录。
只有收到 201 并在父目录重新列出该目录后才输出成功。重复、父目录缺失或服务器拒绝创建时
不重试；若返回 `dav_source_write_unconfirmed`，请先检查实际目录状态。

## 原生 HTTPS 管理接口：为已登记来源新建目录

默认无写接口。用 `--files-dav-registered` 启动时可另加
`--files-dav-mkdir-credential=/absolute/private/writer.json`，只允许当前登记来源的新建目录；
使用独立写入凭据，不把写账号用于日常浏览。只允许同源、未受限的所有者会话。
`GET /api/files/dav-source/write` 返回唯一的来源 ID。对
`POST /api/files/dav-source/write/mkdir` 提交 `sourceId`、`folder` 数组、
`name` 和 `confirm: true`；根目录用空数组。以 201 表示上游新建并重新列出成功。
失效会话、来源变更或撤掉本地凭据时拒绝新操作；已经抵达上游的请求不能撤回。
启用后，所有者可在「私有文件」的 WebDAV 区域按「新建目录」，核对当前父目录、输入名称后
再确认。成功会刷新原目录；如果没有收到成功回执，先手动刷新核对，不要直接重复提交。
上传、改名及删除须分别启用，见以下各节。

## 原生 HTTPS 管理接口：上传一个不存在的文件

单独使用 `--files-dav-create-credential=/absolute/private/writer.json` 启用，仅限
`--files-dav-registered` 和未受限的同源所有者会话。只启用新建目录不会打开上传。
目标 WebDAV 服务必须已经验证能**原子执行** `If-None-Match: *`，否则不要启用。
凭据独立于读取账号；浏览器或调用端不会接收到上游写凭据。

- `GET /api/files/dav-source/write/create` 返回当前 `sourceId` 和 `maxBytes`（8 MiB）。
- 同路由 `POST` 发送原始字节，要求准确的 `Content-Length` 和
  `Content-Type: application/octet-stream`，不使用分块或压缩传输。请求头
  `X-Happy-DAV-Create` 为 UTF-8 JSON 的无填充 Base64URL，字段严格为
  `sourceId`、`folder`（根目录用 `[]`）、`name`、小写十六进制 `sha256`、`confirm: true`。
  仍要求有效的会话与所有者校验头。
- 先核对收到的字节，再条件写入并重新下载核对 SHA-256；只在确认后返回 201
  和 `created: true`、`sha256`。同名返回 409，不覆盖。未收到成功回执或遇到
  `dav_source_write_unconfirmed` 时，先刷新目标目录核对，不要盲目重试。
  已经抵达上游的写入不能撤回。

在「私有文件」的 WebDAV 区域点击「上传文件」，核对目标目录和大小限制，选择一个文件，
再按「确认上传」。成功会刷新当前目录；若未确认，先成功刷新原目录核对，才可再次操作。

## 原生 HTTPS 管理接口：移动或改名单个文件

默认关闭。使用 `--files-dav-registered` 和
`--files-dav-rename-credential=/absolute/private/writer.json` 单独启用，不随上传或建目录开启。
只应对已验证在 MOVE 时原子执行 `If-Match` 和 `Overwrite: F` 的 WebDAV 服务启用。

- `GET /api/files/dav-source/write/rename` 返回正在使用的来源 ID，仅供未受限的所有者会话。
- 同路由 `POST` 接收严格 JSON：`sourceId`、`folder`、`from`、`to`、单个强
  `ifMatch`、小写十六进制 `sha256` 和 `confirm: true`。可选
  `destinationFolder` 是同一来源内已经存在的目录；省略时在原目录改名，`[]` 表示来源根
  目录。移动可以保留原名。只处理最多 8 MiB 的普通文件，不覆盖目标，不移动目录或跨来源。
- 原版本或字节已变更、目标已存在时拒绝。仅发一次条件 MOVE，不用复制再删代替；
  读取新位置核对摘要且原位置返回 404 后，才返回 200、`renamed: true` 和 `sha256`。
  旧客户端仍可省略目标目录。服务器自身必须执行两个 MOVE 条件；预检查不能替代原子判定。
- 在「私有文件 → WebDAV」点击「移动或改名」。目标目录留空表示当前目录，输入 `/`
  表示来源根目录，输入 `/归档/季度` 表示另一现有目录。核对完整新位置后再确认。
  成功后可打开目标目录；结果未确认时须先核对原位置和目标位置，不自动重试。

## 原生 HTTPS 管理接口：先备份再删除一个文件

仅支持已登记 WebDAV 来源中的普通文件，最多 8 MiB，不支持目录或批量删除。默认关闭；
须同时配置 `--files-dav-delete-credential` 与
`--files-dav-delete-recovery-dir`（不随上传或改名开启）。后者必须是当前运行用户专用的
0700 本机目录，与大喜数据目录分开。不要将其指向共享目录或 Web 服务根目录。
只可用于已实测能在 DELETE 时原子核对 `If-Match` 的来源。

- 所有者向 `GET /api/files/dav-source/write/delete` 核对来源 ID。向同一路径 POST 提交
  `sourceId`、`folder`、`name`、`ifMatch`（单个强 ETag）、小写十六进制 `sha256`
  和 `confirm: true`。在「私有文件」的 WebDAV 列表中可对带强版本标识的普通文件点「删除」。
  核对文件和目录，勾选确认后点「备份并删除」。页面成功后刷新目录并显示恢复编号；
  结果未确认时保留提示；只在原目录成功刷新后开放再次提交，不自动重试。
- 大喜先核对类型和版本，再将原始内容和清单写入 0600 文件并同步至磁盘。
  快照以 `backupId` 为目录名，内容位于 `file`，`record.json` 记载来源 ID、路径、版本和摘要。
  DELETE 前再次验证快照和源版本；原地址确认不再存在后才返回 200 及 `backupId`。
- 容量为 32 条记录，不自动清理；满时拒绝新删除。备份与失败或未确认操作的副本均保留，
  不依赖提供方回收站。先检查远端文件状态再决定是否重试。确认副本已安全迁存后才从
  专用目录移除。本机备份不会自动进入其他大喜备份任务。

### 预览和下载恢复副本

有删除回执中的恢复编号时，未受限的所有者可向
`POST /api/files/dav-source/write/recovery` 提交
`{"backupId":"<64 位小写十六进制恢复编号>","download":false}`。
大喜在核对清单、恢复编号和文件 SHA-256 后返回来源、原目录、文件名、原版本、摘要
和字节数。将 `download` 设为 `true` 可取回逐字节核对过的原件，附件同时返回
`X-Happy-SHA256`。不存在、损坏或权限不安全的副本均不返回文件。该接口不会访问
WebDAV 来源，也不会覆盖远端文件或删除本机副本。在「私有文件」的 WebDAV 面板中展开
「找回 WebDAV 文件」，填写回执编号（刚删除的副本会自动填入），先查看原目录、名称及
摘要，再下载经核对的副本。页面会另行核对下载字节；不会自动回传至远端。

如需通过 API 恢复到原处，须另外启用单文件写入，并确认来源支持原子
`If-None-Match: *`。未受限的所有者将预览中的 `backupId`、`sourceId`、
`sha256` 和 `confirm: true` POST 至
`/api/files/dav-source/write/recovery/restore`。仅允许对同一个来源的原目录和文件名
执行一次条件创建；不接受手填目标。已经存在同名文件时返回 409，不覆盖。
只有重新读取的字节与回执一致时才返回 201。恢复副本始终保留；如果写入结果未知，
先检查来源的原位置，不要自动重试。更换 CA 或固定地址后来源 ID 不同，无法用旧回执
直接恢复至新来源；可继续安全下载原件。网页预览只有在当前来源允许写入、且与回执
匹配时才显示「恢复到原位置」。确认后执行一次；若结果未知，页面在当前面板锁定该
回执的重复恢复，但仍可下载备份。

## 从命令行移动或改名单个文件

只在已核实会同时执行 `If-Match` 和 `Overwrite: F` 的自有服务器上使用。
先从 `dav-source-list --with-etag` 核对当前强 ETag，并独立确认原文件的 SHA-256。
只支持普通文件（至多 8 MiB），不移动目录、不跨来源、不覆盖目标。同目录改名时省略
`--to-folder`。移动到另一个现有目录使用 `--to-folder='归档/季度'`，到来源根目录使用
`--to-folder=/`；可令 `--from` 与 `--to` 相同以保留文件名：

```sh
happy dav-source-rename --rename-only --registered-data=/path/to/happy-data \
  --listen=127.0.0.1:16666 --source-id="$SOURCE_ID" \
  --credential=/absolute/private/writer.json --folder='年度/Q4' \
  --to-folder='归档/季度' --from='审计 A.txt' --to='审计 B.txt' --if-match="$REVIEWED_ETAG" \
  --sha256="$EXPECTED_SHA256"
```

核对目录、原文件版本及字节后只发一次 MOVE。收到 201 后还须读回新文件校验字节，
并确认旧地址返回 404，才出成功回执。若结果不明确，不重试或回滚，先核对源端两个名字。
源端违反条件时，预检查不能防止并发覆盖；未核实的服务器不要使用本命令。
协议语义见 [RFC 4918](https://www.rfc-editor.org/rfc/rfc4918#section-9.9)。

## 从命令行删除已备份的单个文件

这会删除上游文件。只在你管理、已核实会原子执行 DELETE 的 `If-Match` 条件的服务器上用。
先用 `dav-source-fetch` 保存并独立保留对应版本的本地副本。只允许普通文件（至多 8 MiB），
不会删除目录。先核对来源、强 ETag 和 SHA-256：

```sh
happy dav-source-delete --delete-only --registered-data=/path/to/happy-data \
  --listen=127.0.0.1:16666 --source-id="$SOURCE_ID" \
  --credential=/absolute/private/writer.json --folder='年度/Q4' \
  --file='审计 A.txt' --if-match="$REVIEWED_ETAG" --sha256="$EXPECTED_SHA256" \
  --backup=/absolute/private/审计A备份.txt
```

命令会在联网前、发送删除前分别校验本机独占的 `0600` 备份，先读取原文件比对字节，
再发一次带强 ETag 的条件 DELETE。只有上游确认且随后 HEAD 返回 404 才输出成功。
备份不改写、不移除。遇到不明确的结果先核对上游与备份，不自动重试。

## 不打开网页时维护多来源目录

已有首次登记时，停掉使用这份登记的原生进程。在本机私有数据目录运行：

```sh
happy dav-source-catalog --data=/path/to/happy-data --listen=127.0.0.1:16666
```

命令只读列出记录、当前来源 ID 和目录的 `digest`，不返回 CA 内容或密码。确认目标后，
使用刚读到的摘要更新；每次成功写入后都先重新读取目录，再做下一项：

```sh
# 添加不自动切换。内网来源与首次登记一样，需要显式 --private-lan。
happy dav-source-catalog --data=/path/to/happy-data --listen=127.0.0.1:16666 \
  --add=https://127.0.0.1:17444/backup/ --ca=/path/to/backup-ca.pem --expect="$DIGEST"
happy dav-source-catalog --data=/path/to/happy-data --listen=127.0.0.1:16666 \
  --select="$SOURCE_ID" --expect="$FRESH_DIGEST"
happy dav-source-catalog --data=/path/to/happy-data --listen=127.0.0.1:16666 \
  --forget="$INACTIVE_SOURCE_ID" --expect="$FRESH_DIGEST"
```

摘要过期、来源不匹配或试图移除当前来源都会拒绝。移除只取消本机登记，不删除
上游文件或本机凭据。所有目录维护均不联系上游。新命令行读取选定来源无需重复传入
CA；原生大喜需沿用原启动参数重启。如果发生回执写入失败或同步状态不明确，先重新
读取目录确认实际结果，不要盲重试。这是本机维护路径，不是异地或 Compose 验收。

供应方更换签发 CA 时，不必先删除来源（当前来源本来就不能移除）。核对新的
单张 CA PEM 后，在进程停止时运行：

```sh
happy dav-source-catalog --data=/path/to/happy-data --listen=127.0.0.1:16666 \
  --plan-ca="$SOURCE_ID" --ca=/path/to/new-ca.pem --expect="$FRESH_DIGEST"
# 从预览回执核对 caSHA256，再执行轮换；预览不会保存或联网。
happy dav-source-catalog --data=/path/to/happy-data --listen=127.0.0.1:16666 \
  --rotate-ca="$SOURCE_ID" --ca=/path/to/new-ca.pem --expect="$FRESH_DIGEST" --expect-ca="$EXPECTED_CA_SHA256"
```

预览回执含旧、新来源 ID 和新 CA 指纹。使用凭据目录时，可在实际轮换前按新 ID
另建凭据文件。带 `--expect-ca` 执行会拒绝预览后被换掉的 CA 文件；目录摘要仍必须一致。
读取回执中的 `previousSourceID` 和新 `sourceID`。轮换不改地址、内网范围或固定
IP，当前来源仍指向同一位置；旧 CA 立即从本地目录替换，不同时信任两张 CA。
旧凭据不会迁移。如需上游认证，重启或重新访问前，按下文为新 CA 指纹（及凭据
目录模式的新 ID）另行配置凭据。轮换本身不验证上游已换证，先用隔离环境核对，
再安排实际切换。

## 需要上游账号时

原生 HTTPS 模式支持给这个固定来源加 HTTP Basic 认证。另建一个
仅当前用户可读写的 `0600` JSON 文件，放在大喜数据目录之外、由当前用户独占的
`0700` 目录下。文件包含 `endpoint`（完整集合地址）、`caSHA256`（所登记 CA
证书 DER 的小写 SHA-256）、`username` 和 `password`。不要把用户名密码写进 URL
或命令行。可用 `openssl x509 -in /path/to/ca.pem -outform DER | sha256sum` 核对
CA 指纹。

启动时在 `--files-dav-registered` 之外，另加
`--files-dav-credential=/absolute/private/dav.json`。使用 `dav-source-list` 或
`dav-source-fetch` 时，给原有参数加 `--credential=/absolute/private/dav.json`
即可复用同一份登记和凭据。凭据不进入原生数据备份；恢复时须再次明确提供该私有文件。
上游拒绝访问时，文件页会提示核对凭据和读取权限，不会返回上游认证头或响应内容。
这也不会退出大喜账号。更换凭据后需重启。
这不是 Compose 部署方案。

## 登记已确认的内网 WebDAV

在授权管理该 WebDAV 的前提下，用原有登记命令，集合地址换为私有 IPv4 字面地址，
并明确加上 `--private-lan`。例如 `--collection=https://192.168.12.36:443/archives/`。
仅允许 RFC 1918 IPv4，需显式端口（标准 HTTPS 443，或 1024 至 65535，且不是大喜管理端口）。证书须由
指定 CA 签发，且 IP SAN 须包含该地址；仅有域名的证书不可用。大喜不使用系统 DNS、
HTTP 代理或重定向，也不会自动探测其他主机。启动、管理界面和命令行复用同一份登记。
此能力已通过离线范围校验；独立 WebDAV 主机上的跨机运行需单独验收。

## 从私有文件界面首次登记

以原生 HTTPS 启动大喜时，可选 `--files-dav-register-ui`，不要再使用固定来源参数
或 `--files-dav-registered`。管理员登录后，在私有文件的 WebDAV 来源里打开
「来源设置」。提交 HTTPS 集合地址、可信 CA PEM 和地址范围，核对回显的地址、
范围和 CA 指纹，再确认登记。登记和确认均不联系上游；首次点击刷新才读取目录。
登记结果写入同一份原生注册文件，登记后无需重启即可读取，重启也保留来源。
首次来源从「来源设置」登记；此面板不管理上游账号或口令。不适用于 Compose。

## 浏览子目录或导出其中的文件

在私有文件中，刷新 WebDAV 来源后，使用「打开文件夹」和「返回上一级」。
本机命令行也可以用同一登记，传入未做 URL 编码的相对目录名：

```sh
happy dav-source-list --registered-data=/path/to/happy-data --listen=127.0.0.1:16666 \
  --folder='年度/Q4'
happy dav-source-fetch --registered-data=/path/to/happy-data --listen=127.0.0.1:16666 \
  --folder='年度/Q4' --file='审计 Q4.txt' --sha256="$EXPECTED_SHA256" \
  --output='/path/to/private/审计 Q4.txt'
```

最多八级；不要传入绝对路径、点目录或 URL 转义。上游暂不可用时刷新不会冒充空目录。
原生进程验收覆盖同机独立 HTTPS 来源、登记后的深层文件读取、重启和恢复；尚未验收
独立来源主机、真实浏览器文件落盘或 Compose 部署。

### 导出较大的文件（仅本机命令行）

`dav-source-fetch` 默认接收最多 8 MiB。明确给出 `--max-bytes=67108864` 可把单次上限
设为 64 MiB，允许值是 1 至 134217728（128 MiB）的十进制字节数。不改网页下载上限。
例如在上面的文件导出命令后加上该参数，仍须提供从可信渠道独立记录的 SHA-256；
若已有该文件的强 ETag，也可以保留 `--if-match`。应事先确认私有输出目录有足够空间。

大喜只向既定 HTTPS 来源发一个请求，将文件直接写入私有临时文件；超过上限、响应截断、
校验失败或下载中断时不发布目标文件，不会覆盖已有文件。超过 8 MiB 的显式请求最多等待两分钟，
不会续传或自动重试。不等同于网页大文件下载或完整 WebDAV 存储支持。

## 多来源目录（原生 Linux）

首次登记后打开「已登记的 WebDAV 来源」，点击「查看来源」。添加、切换和移除登记均
先显示集合地址、地址范围和可信 CA 的指纹，另行确认。最多安装 16 个来源。添加来源
不访问上游，也不会切换。只能移除非当前来源，而且只改大喜本机的登记，不删除来源中的文件。
固定单来源 `--files-dav-credential` 部署不开放多来源编辑；如需多来源分别认证，请使用下面的凭据目录。

网页的私有文件和本机 CLI 默认使用同一当前来源。切换会中止旧来源仍进行的读取，服务端
标记响应的来源；旧结果不会画到新来源的界面。当前来源暂不可用时不会回退到别处。

本机所有者可给 `dav-source-list` 或 `dav-source-fetch` 增加
`--source-id=dav-<来源的32位小写十六进制ID>`，临时读取来源目录中一个指定来源，
包括未在网页选中的来源。它只用于 `--registered-data` 模式；ID 可从私有文件的
来源目录复制。此操作不会更改登记、网页选项或重启后的默认来源。不存在的 ID、
匹配不到登记的凭据或上游不可用时会拒绝，不读其他来源。文件导出仍要求已知摘要，
绝不覆盖现有文件。

旧单来源文件无需手动迁移。第一次审核通过的多来源变更以原有备份组件的第 2 版格式写入。
迁移后，旧版大喜会拒绝读第 2 版，不能直接降级继续打开该目录；保留迁移前备份。
现有原生冷备份分别验证管理 HTTPS 和本机 CLI 在运行、重启、恢复后三个阶段选同一来源。
验证使用同一主机上的两个独立 HTTPS 进程，各有同路径不同内容；未替代独立来源主机、
真实浏览器落盘或 Compose 验收。

## 多来源分别使用 Basic 凭据

只在可信的原生 HTTPS 部署启用此选项。由本机所有者在大喜数据目录之外建立 `0700`
凭据目录。为每个需要 Basic 认证的来源创建一个以该来源 ID 命名的 `0600` 文件，例如
`dav-<32 位小写十六进制>.json`。ID 在私有文件的来源目录中可见。每个文件仍使用上述
`endpoint`、`caSHA256`、`username`、`password` 结构，地址、范围和 CA 必须与该登记相符。
没有该来源的文件时，仅尝试匿名读取；存在却不匹配、权限错误或是符号链接时拒绝加载，
不改已选来源，也不把路径、口令或认证响应写入管理页。

- 原生服务加 `--files-dav-credential-dir=/absolute/private/webdav-secrets`，
  与 `--files-dav-register-ui` 或 `--files-dav-registered` 一起使用。
- 使用登记的命令行加 `--credential-dir=/absolute/private/webdav-secrets`。
- 目录选项与单份 `--files-dav-credential` 或 `--credential` 互斥；不用于固定集合启动模式。
- 切换或重启时会读取所选来源的凭据。若本次选择时有有效凭据，后续通过私有文件列目录、
  查配额或下载时都会重新核对同一份文件。以同属主 `0600` 文件原子替换该来源的凭据后，
  刷新即可使用新值，无需重启。缺失、权限不安全或绑定错误时不会向来源发请求，也不会降级到匿名。
  如果请求已送到上游，无法收回；在返回结果前再次核对，若此时凭据已撤销或更换，则不返回结果。
- 这不改匿名来源的行为；若来源选中时没有凭据，需重新选择或重启以启用。停用有凭据的来源时，
  若还要阻止它在重启或重新选择后尝试匿名读取，应切到其他来源并移除登记，或停用 WebDAV 来源功能。
  直接指定单份凭据文件的启动模式仍需重启。登记、浏览器状态及备份不含口令；恢复需另行提供凭据目录。

双来源 HTTPS 原生进程验收用 A 和 B 的不同账号、不同内容和完全相同的路径。错误的 B
凭据阻止切换，不向任一来源发送错误授权；正确配置后管理页下载 API 和本机命令行均读取
B，重启和原生冷备恢复后行为一致。

## 内网 WebDAV 使用只有域名的证书

来源证书没有 IP SAN、只包含 DNS 名称时，可以同时登记证书域名和固定内网 IPv4。例如：

```sh
happy dav-source-register --data=/path/to/happy-data --listen=127.0.0.1:16666 \
  --collection=https://nas.private.test:443/archives/ --ca=/path/to/source-ca.pem \
  --private-lan --private-ip=192.168.12.36
```

首次登记和多来源管理的界面也可选择同样的内网范围，并填入固定 IPv4。确认页会同时显示地址、固定 IP 和 CA 指纹。连接只拨入已确认的私有 IP，发送原域名为 HTTP/TLS 身份，按指定 CA 和证书域名核验；不会解析 DNS，也不会跟随重定向。公网、回环和链路本地 IP 不能作为固定内网地址。已有固定 IPv4 的域名来源在迁移后，可用下列本机流程确认新地址。含凭据的私有文件另加与已登记地址完全一致的 `"privateIP": "192.168.12.36"`；凭据不随备份保存，不会自动换绑到新地址。


### 保留 WebDAV 域名和 CA，只更换固定内网地址

仅用于已登记、固定内网 IPv4 的域名来源。先停止使用这份登记的原生大喜进程，再读取目录摘要。
预览不会保存或联系来源；核对域名、旧地址、新地址、CA 指纹和新的来源 ID：

```sh
happy dav-source-catalog --data="$HAPPY_DATA" --listen=127.0.0.1:16666 \
  --plan-ip="$OLD_SOURCE_ID" --private-ip="$NEW_PRIVATE_IPV4" --expect="$CATALOG_DIGEST"
happy dav-source-catalog --data="$HAPPY_DATA" --listen=127.0.0.1:16666 \
  --rebind-ip="$OLD_SOURCE_ID" --private-ip="$NEW_PRIVATE_IPV4" --expect="$CATALOG_DIGEST" \
  --expect-source="$REVIEWED_NEW_SOURCE_ID"
```

应用时要求目录摘要和预览得到的新来源 ID 均匹配。它只更换固定地址，不更改域名、
集合路径或 CA，也不切换到其他来源。如果原登记是默认来源，新 ID 继承该位置；
非默认来源仍然不是默认。不能用此命令换绑到公网、回环或链路本地地址。
若使用认证，可按预览中的新 ID、原域名和 CA 指纹、新 `privateIP` 预置独立的私有凭据文件；
旧凭据不迁移且不可用于新地址。对需要认证的来源，建议预置后在预览或应用命令追加
`--verify-credentials-dir="$HAPPY_WEBDAV_CREDENTIALS_DIR"`：缺少新 ID 对应的凭据、
文件权限不安全，或域名、路径、CA、固定 IP 不匹配时拒绝。应用拒绝时保留原登记。
`credentialSlotVerified: true` 仅表示本次读取的本机文件与新来源匹配，不保证远端接受凭据，
也不保证重启前文件不会再被改动。公开来源仍可不加此参数。
执行和预览都不会联网或删除凭据。确认后按原参数重启，
从已授权的新来源读取已知文件来验证连通性；目录写入成功不代表新 WebDAV 主机已验收。

### 导出一个已登记目录的直接文件

```sh
happy dav-source-snapshot \
  --registered-data /absolute/happy-data --listen 127.0.0.1:18888 \
  --source-id dav-0123456789abcdef0123456789abcdef \
  --folder '项目/Q4' --output /absolute/private-export/Q4.zip
```

来源 ID 由 `dav-source-catalog` 查询。省略 `--folder` 等于已登记集合的根目录；受保护来源可
传入既有 `--credential` 或 `--credential-dir` 参数。输出目录须已存在且权限为 `0700`；
不会覆盖同名文件。只导出本层文件，明确记录略过的子目录个数。最多 32 个文件、
每个文件 8 MiB、合计 32 MiB。文件名不适合跨平台解包或大小写归一后冲突会拒绝整个导出。

每个下载都绑定列表里的强 ETag，下载完成后重新列目录，有变化则不交付 ZIP。ZIP 中
`files/` 保留原名，`manifest.json` 记录每个条目的版本、字节数和本次计算的 SHA-256；
终端回执含整个 ZIP 的 SHA-256。这是只读、一次性的目录导出，不是服务器事务快照、
递归备份或持续双向同步；不会更新来源、跟随重定向或自动重试。

In **Files → WebDAV source**, refresh a registered source and open the desired
directory, then choose **Export folder files as ZIP**. This action reads the
current directory again, includes direct files only, and hands
`happy-webdav.zip` to the browser only after the full archive is verified.
The same limits and SHA-256 manifest apply as for the terminal export. The
management request has a shorter staging deadline than the CLI: use the CLI
for a slower source. If the source changes or the archive cannot be verified,
refresh the directory before retrying. Selecting the export does not modify
the source or confirm that the browser saved the file.

### 连同子目录导出为 ZIP

在 **文件 → WebDAV 来源** 选择目录，然后点 **导出目录树为 ZIP**。
终端在上面的 `dav-source-snapshot` 命令加 `--tree`；不加仍只导出本层。
整包保留相对路径、原文件名及空目录，`manifest.json` 的版本是 2，记录目录列表、
文件路径、强 ETag、字节数和 SHA-256。浏览器收的是 `happy-webdav-tree.zip`；
CLI 回执另外提供整个 ZIP 的 SHA-256 和目录数量。

在选定目录下最多再遍历 4 层、24 个子目录、32 个文件，每文件最多 8 MiB，
文件合计最多 32 MiB。拒绝不适合解包或大小写、Unicode 归一后冲突的文件及
目录名。每个文件按发现时的强 ETag 读取，结束前重新检查包括空目录在内的每一层。
文件变化、目录内容变化、撤销访问或超限不交付半包。不会写入远端或覆盖已有的本机文件。
这不是源服务器的全局事务快照。浏览器导出比 CLI 的等待时间短；慢速来源使用 CLI。

### Copy missing files between two registered WebDAV origins

Enable native HTTPS Files with `--files-dav-register-ui`, a private reader
credential cabinet `--files-dav-credential-dir=…`, and a **separate** private
writer cabinet `--files-dav-sync-writer-dir=…`. Both cabinets use the existing
per-source `0600` JSON slot format and must live outside the Happy data
directory. Install a source-reader slot and a target slot with just listing,
read-back and create permission. No password is passed in the browser or on
the command line. The destination provider must atomically honor HTTP
`If-None-Match: *` for PUT; a HEAD check alone is not enough.

In **Files → WebDAV source → Copy missing files between WebDAV sources**,
choose two registered origins and their existing folders, preview the list,
then explicitly confirm. Happy copies only missing direct files, up to 32,
8 MiB each and 32 MiB in total. It keeps existing names (including
case-equivalent names seen in the preview) and skips subdirectories. Nothing
is deleted or renamed. A changed listing invalidates the plan before any
write. Each new file is conditionally created and read back to verify its
SHA-256 hash. If it stops partway, the receipt lists only verified files.
For an unconfirmed result, check the destination before starting another
preview. The default mode is one-way, with no automatic retry, overwrite or
rollback. Optional two-way and nested modes are described below.

#### Schedule an add-only WebDAV copy on Linux

The standalone `dav-source-sync-job` runs the same no-overwrite operation on
an explicit schedule. It does not install anything, enable itself, or change
which origin is selected in Files. Make a dedicated owner-only journal
directory (mode `0700`) **separate from** the native data, credential cabinets
and configuration directory. Use a private `0600` JSON file in its own
owner-only directory, with the two registered source IDs and exact existing
directories. The interval is 60 to 86,400 seconds.

```json
{
  "version": 1,
  "scope": {
    "from": "dav-11111111111111111111111111111111",
    "to": "dav-22222222222222222222222222222222",
    "sourceFolder": ["reports"],
    "targetFolder": ["archive"]
  },
  "intervalSeconds": 900
}
```

Reuse these arguments for each action; `--listen` identifies Happy's native
management port for validation and does not create a listener here:

```sh
happy dav-source-sync-job --action=inspect \
  --data=/srv/happy/data --listen=127.0.0.1:18888 \
  --job=/srv/happy/jobs/reports-config/job.json \
  --reader-dir=/srv/happy/dav-readers --writer-dir=/srv/happy/dav-writers \
  --journal-dir=/srv/happy/jobs/reports-journal
```

1. `inspect` is offline. Review the two origins, folders and interval. Use
   `--action=arm --approve=<approveJob>` to write the initial journal without
   making a network request.
2. Run `--action=watch --approve=<approveJob>` under the operator's process
   supervisor, or submit `--action=tick --approve=<approveJob>` from cron.
   Early ticks do not contact upstream. No catch-up burst on restart. The job
   never overwrites existing files or follows subdirectories.
3. `--action=status` reads the durable result. `--action=pause
   --approve=<approveJob>` stops future starts when no attempt holds the
   exclusive lock. If an in-flight process is force-stopped, its journal
   remains `attempting`: the next worker refuses to repeat it.
4. For `attempting` or `blocked`, inspect the destination before taking further
   action. To re-arm after manual reconciliation, use `--action=resume
   --approve=<journalDigest>` from the exact reported state. Resume does not
   assert the previous operation succeeded or retry it immediately. A pause
   also requires its exact journal digest to resume. A new configuration or
   catalog approval is a separate job; do not discard an unresolved journal.

#### Serve a verified WebDAV folder snapshot through read-only FTPS

Use `dav-source-ftps` to start a separate foreground FTPS listener.
The default binds `127.0.0.1`. It captures the selected registered folder before listening.
It is a **fixed snapshot**, not a live mount: restart to capture a newer
version. The listener never forwards a client path upstream and never
modifies the provider. It exposes only original direct file names, not
subdirectories or the internal manifest (up to 32 direct files, 8 MiB
each and 32 MiB of captured file data).

Prepare one private profile JSON file, like the following. Use an
approved registered source ID and free loopback control/passive ports.

```json
{
  "version": 1,
  "sourceId": "dav-11111111111111111111111111111111",
  "folder": ["reports"],
  "controlListen": "127.0.0.1:2121",
  "passiveFirst": 2125,
  "passiveLast": 2128
}
```

```sh
happy dav-source-ftps --action=inspect \
  --data=/srv/happy/data --listen=127.0.0.1:18888 \
  --profile=/srv/happy/ftps-input/profile.json \
  --reader-dir=/srv/happy/dav-readers \
  --account=/srv/happy/ftps-input/reader.json \
  --tls=/srv/happy/ftps-input/tls.json
```

Keep each input in an owner-only directory and each private JSON file
mode `0600`. The FTPS account is a dedicated `username` / `password` JSON
credential, separate from management and upstream DAV login; use a
random 32–128 character password using letters, digits, underscore or
hyphen. The FTPS TLS input contains `certificatePEM` (leaf chain ending
in its admitted CA) and `privateKeyPEM` for a dedicated `localhost`
certificate. The client must trust that CA. The default is explicit FTPS
with `AUTH TLS`; set `"tlsMode": "implicit"` for clients that start TLS
immediately. Both modes require `PROT P` and the client's own
control-session TLS ticket on passive data connections. Unprotected data
and clients that cannot reuse the control session are not accepted.

Review the source/folder and endpoint, then repeat the command as
`--action=serve --approve=<approve>` using the digest from inspection.
The command reports `listening` only once all captured bytes and the
listener are ready. `LIST`, `MLSD` and `RETR` use protected data; write
operations are denied. Removing or replacing the business credential,
registered authority, reader slot, TLS input or profile retires the
listener and its sessions. This operator command does not expose a
public address, start at boot, or change an existing Happy FTPS service.

For a **live read-only** mount instead of the default fixed snapshot, add
`"mode": "live"` to the FTPS profile and inspect/approve that profile.
On a new client request the server reads the current directory metadata
directly from the same admitted upstream. Clients can enter subfolders
within the enrolled root (up to eight upstream folder segments in all).
The provider must report one strong ETag and one valid content length per
file. Listings do not download file contents. On retrieval Happy stages
at most 8 MiB and checks the ETag and byte count before handing the bytes
to the data connection. An unavailable provider or inconsistent response
produces an error, not stale cached data. A later retrieval may see a
different version from an earlier listing; FTP has no caller-side version
precondition. There are no writes, symlink/host-directory mounts, arbitrary
provider URLs, exposed public listeners or changes to existing FTPS services.

#### 限定一台内网客户端的只读 FTPS

默认仍是本机访问。如需从另一台你控制的内网客户端使用，配置中将
`controlListen` 换成服务机**已配置的专用 RFC1918 IPv4 地址和端口**，
再加 `"privateClient": "客户端的 RFC1918 IPv4 地址"`。只允许一个确切地址，
不接受网段、通配地址、公网、IPv6、同一源地址或回环；控制及被动端口都只绑定
所选地址，被动连接还必须来自同一客户端并恢复同一个控制 TLS 会话。
内网配置需要一张带该监听 IP 的**专用 IP SAN 证书**，客户端继续验证 CA，
不要转发到公网，也不要关闭证书检查。更改地址或 TLS 模式后必须重新检查和批准。

原版 curl 8.14.1 在 Linux 本机用 TLS 1.3 实测了显式、隐式两种方式下的
EPSV/PASV 列表和精确下载。不是所有 TLS 后端都支持 FTPS 数据会话恢复；
不能恢复时保持拒绝，不降级。内网配置已通过离线校验，尚未在两台独立设备间验收。

## 两个登记目录双向补齐

在文件页的跨来源复制栏选择两个已登记、HTTPS 地址不同的来源及现有目录，勾选「双向补齐」。
先预览即将写入每一侧的文件，再确认一次。原来单向复制仍是默认。双向模式只补直接子文件，
同名项（含常见大小写与 Unicode 等价名称）保留，不判断哪份更新，不删除、不覆盖，也不进入子目录。
两侧合计每次最多新增 32 个文件、32 MiB，单文件不超过 8 MiB。

两个来源都要在独立的读凭据目录和写凭据目录中配置各自槽位，共四个；同一来源不能复用同一凭据。
写权限需要读取目录和校验新文件，且源服务必须原子支持按 `If-None-Match: *` 仅创建。两个角色看到
的目录不能不同。大喜核对两边原始版本、备妥全部待复制字节并重新确认两个目录后才写入；每个成功项
从目标重新读回并核对 SHA-256。两端不是原子事务：后续写入未确认时，回执只列已核验项及停止位置。
请先核对两边内容，不能把它当镜像备份或冲突合并工具。

如需在 Linux 上定时双向补齐，在已有 `dav-source-sync-job` 的私有任务 JSON 的 `scope` 内加
`"bidirectional":true`。更改方向需要用新任务回执和独立空任务记录目录重新预览、批准并启动，不沿用
单向批准；命令仍不安装系统调度服务。首轮完成后后续轮次依据当时缺失项，不重试未知写入。

## 连同子目录单向补齐

在「私有文件 → WebDAV 来源」的跨来源复制栏，选好两个不同的已登记 HTTPS 来源和已有目标目录后，
勾选「包含子目录」。先检查预览中的相对路径、待新建目录和要保留的同名文件，再确认一次。
源端不修改；目标只补缺失文件和目录，保留空目录、中文和内部空格文件名，不覆盖、不删除。
若遇到大小写或 Unicode 混淆名称、文件与目录同名冲突，或嵌套文件版本变化，整份旧预览不可用。

一次最多附加 4 层、24 个子目录、32 个源文件；所选路径加子目录仍不得超过 8 层。
缺失文件每个最多 8 MiB，合计最多 32 MiB，只接受可核对的强 ETag。先取齐并校验所需文件，
再检查来源和目标的目录快照，随后按父目录优先顺序创建，最后逐文件写入并读回校验。
若中途停止，面板只列已确认的目录和文件。已写内容不自动回滚；若结果不确定，请先检查实际目标，
重新预览后再确认。目标必须正确实现 WebDAV MKCOL 和 HTTP 条件创建。

Linux 定时任务使用既有 `dav-source-sync-job` 流程，在任务 JSON 的 `scope` 添加
`"recursive":true`，重新检查并批准该任务。定时任务保留单次运行记录，不沿用旧的平面批准。

同时勾选「双向补齐」和「包含子目录」可按原路径为两边补缺，保留双方同名文件和空目录。
每个来源都需要各自独立的读取和创建凭据。同一侧两种账号须看到一致的目录内容，任一侧
凭据失效、目录版本变化或类型冲突都不接受旧预览。一次同时预览两个目的地，先准备两边的全部
缺失文件，再创建目录和写文件；中断回执按实际方向列出已确认的文件和目录。上述数量与大小
上限由两边合计共用。Linux 定时任务要在 `scope` 同时设 `"recursive":true` 和
`"bidirectional":true`，用新摘要独立审批；不会把旧的单向或单层批准变成双向递归批准。

### 手动保全同名文件的两个不同版本

在「文件」的 WebDAV 双来源面板选择两个不同的已登记来源和各自已存在的文件夹（可以
选择子目录），启用「双向补齐」，不选「包含子目录」，再选「保全一对同名文件」。
填写两边一致的原文件名，以及各自接收对方版本时要用的新文件名。例如：
来源和目标都有 `交接.txt`，可把来源版本另存到目标的 `来源版.txt`，把目标版本另存
到来源的 `目标版.txt`。三个名字必须不同，大小写或兼容字符别名也不能当作不同名字。

先检查预览的原件 SHA-256、复制方向和副本名称，再确认。大喜使用各来源独立的只读和
写入凭据核对目录视图，按各自的强 ETag 读取，比较的是内容而非跨服务器的 ETag 文本。
每份文件最多 8 MiB。两边内容相同、路径有别名冲突、原件或副本发生变化，或者已有副本名
被不同内容占用时，拒绝按旧预览写入。远端必须支持 `If-None-Match: *` 的不覆盖写入
语义及写后读取；该操作不删除或覆盖原件，不遍历无关子目录，不会自动选定一个胜出的
版本，也不会启动定时任务。

两个服务器之间没有原子提交。如果只确认了一边，先看回执并重新预览；已逐字节核对的
副本会被保留，只需确认补齐另一边。若回执提示结果未确认，不要盲目重试或删除副本。

在同一对目录有多个冲突时，点「再添加一个同名文件」，一次预览和确认最多四项。
每项分别显示双方原件的 SHA-256、互存方向及副本名；改动任一项都要重新预览。
整批名称不能互相重复或通过大小写、兼容字符伪装成不同名称。每个原件最多 8 MiB，
两边所有原件共最多 32 MiB。大喜先核对整批双方目录和版本，任何一项不一致就不开始写。
确认后按清单顺序先写目标侧，再写来源侧，逐文件读回核对。两台服务器之间仍无原子提交：
发生中断时，回执只列已验证的副本和中断位置；重新预览会保留经核对的已写副本，补剩余项。
批量模式不会扫描或自动挑选冲突，不递归、不作定时同步，也不会改写已有文件。
