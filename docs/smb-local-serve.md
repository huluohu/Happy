# SMB：本机签名只读共享

示例中的大写占位符需要先换成你自己的目录、文件或地址；文档不提供真实环境的路径或凭据。

`happy smb-local` 在一个明确的本机回环高位端口上，共享由本机操作员选择的文件或目录快照，不依赖 Samba 守护进程。这是早期受限运行模式，不是图形化 SMB 全模块。

- 使用两个分开的 0700 本机目录。放在其中的共享源文件、凭据文件须是当前进程所有者的常规私有文件（0600），禁止符号链接和多硬链接。
- 共享源只取启动时的内容。文件模式上限 4 MiB，仅共享指定文件；目录模式包含子目录，最多 64 项、8 层、总计 16 MiB，单文件仍不超过 4 MiB。目录下拒绝符号链接、硬链接、非私有文件、大小写重名及设备保留名；目录内的名称支持常用及扩展 A 区汉字、英数字、常见西欧拉丁重音字母和有限分隔符。可含中间的普通空格（如 `团队 文件/季度 报告.bin`）。支持组合和分解写法（如 `Équipe privée/Résumé.bin`），目录只列规范化后的名称；同一目录中的等价名称或大小写重名都拒绝。不是通用 Unicode 支持。不接受尾部空格或点、Windows 保留名、表情或控制字符。同属当前用户的常规 `.DS_Store` 文件不公开、不读取，仍计入扫描上限；该名称的链接或目录仍拒绝。单文件模式和配置中的宿主路径规则不变。始终拒绝写入、删除和重命名。
- 凭据文件为精确 JSON：`username` 和 `password`。请用独立、随机、至少 32 字符的安全值，不要复用 Happy、系统或其他服务密码，不要把口令放在命令参数。实例运行时会将必要凭据留在进程内存，直到停止。
- 强制 SMB 消息签名，不支持匿名或访客。监听固定 本机回环地址，不打开公网/局域网；SIGTERM 停止服务。不要把这个回环模式通过其他工具暴露到公网。

```sh
happy smb-local --file="$SMB_SOURCE_FILE" \
  --credentials="$SMB_CREDENTIAL_INPUT" --port=14445
```

目录模式将第一行的 `--file="$SMB_SOURCE_FILE"` 替换为 `--directory="$SMB_SHARE_DIR"`。凭据必须放在所选目录之外；只选存有待共享文件的目录，并在启动取快照期间停止修改。

使用实际独立 Go SMB 客户端验证本地 SMB 3.1.1 签名登录、线上的签名读请求及响应、精确字节、写保护及错误凭据拒绝。Linux Samba 4.22.11 自带客户端也已在回环验证签名登录、只读快照精确读回与写入拒绝，以及专用工作区内改名。Windows/Finder、普通共享的写入权限、局域网与 NAS 仍需单独验收。这里也不代表上游库只提供 SMB 3.1.1。

可重复验收的客户端在 `scripts/interop/smb-signed`。其 Go 模块是单独的测试依赖，不是服务依赖。

## 放在大喜原生管理进程中运行（Linux）

管理员可在已初始化的原生 HTTPS 部署上加 `--smb-native-profile="$SMB_PROFILE"`。
这是默认关闭的本机只读共享，不接受由网页传入的文件位置。启动配置文件须为当前用户所
拥有的 0600 JSON，且与认证文件都在大喜数据和共享目录之外；共享目录不得等于、包含或
位于大喜数据目录内。配置文件示例如下，用户名和密码仍放在独立的 (0600) 凭据文件里：

```json
{"version":1,"directory":"<SMB_SHARE_DIR>","credentialFile":"<SMB_CREDENTIAL_INPUT>","port":14445}
```

功能开启后，监听严格限于 本机回环地址，不能使用管理端口，也不能使用已占用的端口。
管理员管理页可读取实际监听状态，不显示源路径、账号或凭据。服务启动时取只读快照，
退出大喜会同时关闭 SMB 监听。沿用消息签名、拒绝访客和所有写动作的原有约束。

独立客户端在同一 Linux 主机上验证 SMB 3.1.1 签名读请求与签名响应、嵌套文件精确内容、
写拒绝及错误凭据拒绝。此段针对另一种客户端和实际管理进程，不代替 Windows/Finder、实际局域网、可写权限、共享
在线编辑、Compose、NAS 或软路由交付。

### 离线检查原生 SMB 配置（Linux）

更新私有配置、重新启动服务之前，可以用原部署的数据目录和管理监听地址检查：

```sh
happy smb-profile-check --profile="$SMB_PROFILE" \
  --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN"
```

该命令复用启动时的共享快照与账号检查，能发现共享目录不合规、文件权限不安全、
凭据失效、账号跨共享重复或 SMB 端口与管理端口冲突。只输出通过时的共享数、可登录账号数和可选的暂停账号数，
不显示路径、文件名、账号或口令。不写数据库、不启动服务、不让运行中的服务重载配置；
即使 SMB 端口正在使用，也可做离线检查。检查成功不表示端口空闲、HTTPS 可用、
已接纳任何线上会话或文件内容稍后不变；实际启动时仍重查。请在检查和启动时避免同时改动共享文件。

首次为同一个只读共享设置多个账号时，在上述命令后同时加上
`--require-dedicated-account-transports --expected-accounts=2`（三人用 `3`）。
人数包括主账号，允许 1 至 3 人。此检查只适用于 v1 回环专属连接、无附加共享和工作区的配置。
人数与实际接纳数不符时检查失败，请先核对默认共享的 `readerCredentialFiles`，不要继续启动。
它不核实账号是否为你预期的具体人员。检查旧配置或停用名单时请省略人数参数。

### 只允许使用已审核的配置启动（可选）

如果重启后必须保留专属连接或停用名单，在可信环境中审核配置，并用 `sha256sum "$SMB_PROFILE"` 记录
这份文件的 SHA-256。将审核时记下的 64 位小写十六进制摘要作为
`--smb-native-profile-sha256="$REVIEWED_SHA256"`，与原有的 `--smb-native-profile="$SMB_PROFILE"` 一起传给原生管理进程。
两个参数各传一次。不要在每次启动时对当前文件自动重算摘要。

配置内容不匹配（包括只增删换行）时，大喜拒绝启动。修改后请重新审核并更新启动参数。
摘要只核对配置文件本身，不固定外部凭据、共享文件内容或运行中的临时暂停状态。
省略摘要时，沿用原来的启动检查。

### 同一监听器提供多项签名只读共享（原生 HTTPS）

由本机所有者在 `--smb-native-profile` 指定的私有配置中，可在默认
`happy` 之外显式添加 1 至 3 个共享，不必为每个目录启动一个进程：

```json
{
  "version": 1,
  "directory": "<SMB_EXAMPLE_SHARE_DEFAULT>",
  "credentialFile": "<SMB_EXAMPLE_CREDENTIAL_JSON>",
  "port": 14445,
  "additionalShares": [
    {"name": "team-files", "directory": "<SMB_EXAMPLE_SHARE_TEAM>"},
    {"name": "archive", "directory": "<SMB_EXAMPLE_SHARE_ARCHIVE>"}
  ]
}
```

名称为 1 至 24 个小写英数字、下划线或连字符，首位须为字母或数字；
`happy`、`ipc`、`admin`、`print` 保留。每个源必须是独立私有快照目录，
不能重叠、嵌套或包含大喜数据、配置或凭据。启动前会验证全部快照；
任何一项不合格都不会开 SMB 端口。每份快照沿用 64 项、8 层、
总大小 16 MiB 的限制，一次最多四份。不要在取快照阶段改源文件。

未单独指定凭据的附加共享使用默认 SMB 账号。若某个附加共享只应由另一人读取，
为它加上可选的 `"credentialFile": "<SMB_EXAMPLE_TEAM_CREDENTIAL_JSON>"`。
每个独立文件须是专用的 0600 私有文件，放在所有共享与大喜数据目录之外；
每个独立共享必须使用不同的用户名，建议使用不同的随机密码。密码为 32 至 128 个
英数字、连字符或下划线。
独立账号不能挂载默认共享或其他人的共享，默认账号也不能读取独立共享。

管理页只在所有者手动读取状态时显示共享名称、地址和只读签名状态，
不显示路径或凭据。配置变更仍需重启，不提供热更新、动态权限或多用户组策略、
普通客户端设备互通资格、局域网监听或写入；不改变 `smb-local` 命令的行为。

### 一项命名共享可有独立的只读协作者

为一项附加共享设置 `readerCredentialFiles`，可再授权一至两名用户，每人使用各自的私有凭据文件：

```json
{
  "name": "team-files",
  "directory": "<SMB_EXAMPLE_SHARE_TEAM>",
  "credentialFile": "<SMB_EXAMPLE_TEAM_OWNER_JSON>",
  "readerCredentialFiles": ["<SMB_EXAMPLE_TEAM_REVIEWER_JSON>"]
}
```

主读者仍由该共享的 `credentialFile` 指定；省略该字段时沿用原来的默认账号。新增协作者仅能访问
明确列出其凭据的这一个共享，不会获得默认共享或其他共享的权限。所有账号名与凭据文件必须独立，
不能把同一文件或账号放到多个共享。凭据位于所有共享、大喜数据和运行配置之外，且须通过原有
的所有权及 0600 权限检查。任何一个协作者配置无效时，整个 SMB 监听都不会打开。

默认 `happy` 共享也支持一至两名额外读者：在启动配置 JSON 的顶层添加
`"readerCredentialFiles": ["<SMB_EXAMPLE_DEFAULT_REVIEWER_JSON>"]`。顶层新增的读者只读
`happy`，不会自动获得附加共享权限，即使附加共享省略了 `credentialFile` 并沿用原默认账号。
他们与附加共享的凭据文件和用户名也不能重复。

### 让指定账号在重启后仍不能登录（Linux 原生配置）

这由本机配置所有者设置，网页的单次暂停不会写入启动配置。先停止服务；如要让
主账号 `main-reader` 暂停、保留现有读者 `backup-reader`，在原私有配置中使用版本 2，
保留原有凭据文件、共享和权限。例如：

```json
{
  "version": 2,
  "directory": "<SMB_SHARE_DIR>",
  "credentialFile": "<SMB_EXAMPLE_MAIN_JSON>",
  "readerCredentialFiles": ["<SMB_EXAMPLE_BACKUP_JSON>"],
  "port": 14445,
  "suspendedAccounts": ["main-reader"]
}
```

名单按 SMB 账号原名匹配，覆盖该账号的全部共享。版本 2 必须列出至少一个已配置账号，
不能重复，也不能暂停全部账号。仍须保留所有原凭据文件及其权限；凭据变更仍会停止监听。
运行 `smb-profile-check`，本例应显示 `accounts=1 suspended=1`。按原配置路径重新启动，
被暂停账号不会注册，其他账号按各自原权限重新登录。重启会关闭所有旧连接。
如需恢复，停服后从名单中移除相应账号；恢复最后一个时删除该字段并将版本改回 1。
再次核对配置并重启。此配置不改变网页回执，也不会在运行中自动重载。

**已有专属连接配置时，也可生成一份待审核副本**，不必手改原件。
先由配置所有者停服并确认无其他人在改动配置、凭据和目录。仅限 Linux 非 root 原用户，
请备好此前单独审核并保存的原配置摘要 `REVIEWED_SHA256`。摘要不固定外部凭据，
须另行核对实际账号。不得在命令中临时从待核对的文件生成审批摘要。

在主机 Bash 执行下列命令并输入要新增停用的 SMB 账号原名（不是密码）：

```bash
(
  unset -v happy_smb_target &&
  IFS= read -r happy_smb_target &&
  builtin printf '%s\n' "$happy_smb_target" |
    happy smb-profile-stage-suspension --profile="$SMB_PROFILE" \
      --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN" \
      --reviewed-profile-sha256="$REVIEWED_SHA256" \
      --candidate=next.candidate.json --confirm-offline-candidate
)
```

命令只在原私有目录创建新的 `0600` 文件，不替换任何现有文件。需该文件系统支持
`O_TMPFILE` 和通过本机 procfs 发布；不支持时不降级。新文件为版本 2，保留原名单，
只增加这一个仍可登录的账号；不得停用最后一个账号。输出 `review_required not_applied`
表示仅生成候选。若中断或显示 `smb_stage_unconfirmed`，保留并核对同名文件，
不要当成已生效或覆盖重试。命令不会停止服务、切换配置或重启。
单独审阅副本，将下方检查用的 `SMB_PROFILE` 指向副本，再输入同一账号核实。
确认全部配置和外部凭据后才为副本另行固定新摘要，手动选用新路径与新摘要。原摘要不能沿用。

若已设置专属连接，需确认某一账号确实在停用名单内，而不只核对人数，请在主机 Bash
中执行下列命令，输入准确的 SMB 账号名并回车（不是密码）：

```bash
(
  unset -v happy_smb_target &&
  IFS= read -r happy_smb_target &&
  builtin printf '%s\n' "$happy_smb_target" |
    happy smb-profile-check --require-dedicated-account-transports \
      --require-suspended-account-stdin --profile="$SMB_PROFILE" \
      --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN"
)
```

输入必须经管道传入一个以换行结尾的账号，不接受命令行账号参数。
仅当退出成功并显示 `suspended_account_verified=true` 时，所输账号才在本次离线核对的专属配置名单内。
这不会更改任何账号、重新加载配置或断开当前会话。请保留原名单，单独审核整份配置、
重新固定其摘要，再手动启动。勿将本次检查或网页临时断开回执当作重启后已生效的证明。

### 只暂停一个账号的数据访问（原生 HTTPS）

用本机所有者账号登录，在「本机 SMB 共享」点「查看监听状态」。若正在监听且显示
「暂停账号的数据访问」，点它，输入准确的 SMB 账号，点「核对账号」，核实后再点
「确认暂停数据访问」。例如，暂停 A 后，A 的所有旧文件句柄都不能再发起读写，
A 也不能重新登录；同一条 TCP 连接上的 B 仍可用原句柄读写获准的文件。
这不会强制关闭连接，已经放行的操作仍可能完成。

点「查询暂停结果」核实。若仍在处理或回执不可用，先查看监听状态，再用同一所有者
查询原账号的暂停结果。正在监听不代表暂停成功；系统不会自动重试，只有明确提示重试
时才重新核对、确认。暂停仅持续到本次 SMB 服务进程重启，重启后按启动配置授权。

### 只断开一个账号的连接（Linux 原生，可选）

默认允许多个账号共用 TCP 连接，只能暂停数据访问，不能单独强制断开其中一个账号。
要单独断开某个账号，请选专属连接配置。无需更改 Compose、挂载或端口。
旧配置不会自动迁移。以下操作只适用于能自行指定启动参数的 Linux 原生 HTTPS 实例。
**便携版**请先核对新包，停服后以运行大喜的同一非 root 用户进入新包解压目录。
使用这里的 `./happy`，不要直接复制页面上的裸命令 `happy`：它可能找不到程序，或选中旧版本。
其他手动部署请把下方每个 `./happy` 换成已核对的新程序绝对路径。
托管版 `happy.service` 的固定启动命令不接收这些参数；不要修改单元或另起实例。

使用 Bash 和 GNU sha256sum，在同一个终端中先设置 `SMB_PROFILE`（原配置绝对路径）、`HAPPY_APP_DATA`（原数据目录绝对路径）、
`HAPPY_HTTPS_LISTEN`（原管理地址和端口，不带协议）和 `REVIEWED_SHA256`（审核原配置时另存的摘要）。
以下命令只在原私有目录生成新的 0600 候选，保留版本、共享、凭据引用和停用名单：

```sh
./happy smb-profile-stage-dedicated --profile="$SMB_PROFILE" \
  --data="$HAPPY_APP_DATA" --management-listen="$HAPPY_HTTPS_LISTEN" \
  --reviewed-profile-sha256="$REVIEWED_SHA256" \
  --candidate=dedicated.candidate.json --confirm-offline-candidate
```

只在收到 `smb_dedicated_candidate_staged review_required not_applied` 后继续。
这不是启动回执。先独立审核同目录的 `dedicated.candidate.json` 及权限，另存它的 SHA-256。
以下命令输入该新摘要，再输入 `REVIEWED` 确认。只复核并显示替换参数，不会启动服务：

```bash
(
  export LC_ALL=C &&
  set -o pipefail &&
  (( UID == EUID && EUID != 0 )) &&
  shopt -u nocasematch &&
  unset -v happy_copy happy_pin happy_confirm &&
  [[ $SMB_PROFILE =~ ^/[A-Za-z0-9._/-]{1,511}$ && $SMB_PROFILE != */ &&
     $SMB_PROFILE != *//* && ! $SMB_PROFILE =~ /[.]{1,2}(/|$) &&
     $REVIEWED_SHA256 =~ ^[a-f0-9]{64}$ ]] &&
  happy_copy="${SMB_PROFILE%/*}/dedicated.candidate.json" &&
  [[ "$happy_copy" != "$SMB_PROFILE" && -f "$happy_copy" && ! -L "$happy_copy" &&
     -f "$SMB_PROFILE" && ! -L "$SMB_PROFILE" ]] &&
  IFS= read -r -p 'SHA-256: ' happy_pin &&
  [[ $happy_pin =~ ^[a-f0-9]{64}$ && "$happy_pin" != "$REVIEWED_SHA256" ]] &&
  IFS= read -r -p 'REVIEWED: ' happy_confirm &&
  [[ "$happy_confirm" == REVIEWED ]] &&
  happy_match_pair() {
    builtin printf '%s  %s\n' "$REVIEWED_SHA256" "$SMB_PROFILE" "$happy_pin" "$happy_copy" |
      sha256sum --check --strict --status -
  } &&
  happy_match_pair &&
  ./happy smb-profile-check --require-dedicated-account-transports \
    --profile="$happy_copy" --data="$HAPPY_APP_DATA" \
    --management-listen="$HAPPY_HTTPS_LISTEN" >&2 &&
  happy_match_pair &&
  builtin printf '%s=%q %s=%q\n' --smb-native-profile "$happy_copy" \
    --smb-native-profile-sha256 "$happy_pin"
)
```

检查失败或未输出两个参数就停止。成功后，手动用它们替换原启动命令中对应的参数，
每项只保留一次，保留原 HTTPS 设置、数据目录和监听地址。不要在启动时重新计算摘要。
原配置保留，可在停服后用原文件和它自己的摘要恢复；不会自动回退。
若本机不支持安全创建候选，可手工审核另一份私有副本，只在顶层添加
`"dedicatedAccountTransports": true`，离线检查后再启动。遇到不确定结果不要覆盖重试。

停服会关闭所有旧连接，不会把共享连接自动拆开。请让每个账号分别建立新的 TCP 连接；
同一账号可在自己的连接上打开多个会话。即使退出全部会话，也不能在原连接上换账号，
必须新建连接。若客户端只能复用同一连接，请保留默认模式。

在「本机 SMB 共享」查看监听状态，选择「临时断开账号」，核对账号后确认。断开 A
会关闭 A 的所有专用连接，原句柄失效，A 在本次服务重启前不能重新登录；B 可继续
使用自己的原连接和句柄。回执只证明本机处理结果，不保证远端已收到通知。结果未知时
先查询原操作，不要重复提交。断开和暂停的回执不能互换，同一账号在本次运行中
不能从一种操作切换到另一种。

如需永久移除账号，请修改启动配置。**移走凭据文件会影响整个监听器**：主程序每隔约半秒
复核启动时接纳的凭据。发现缺失、内容改变或权限检查不再通过后，会关闭整个
SMB 回环监听并断开已连接的客户端；大喜 HTTPS 管理仍可用。它不会自动接纳新凭据，
即使把原文件放回也不会自行重开。更新私有启动配置、移除对应条目后再重启；
修改启动配置本身不热加载。此机制会暂时断开所有共享的连接，不是单用户热切换，
不提供写入权限或通用用户组。状态页只显示共享名，不显示协作者账号或凭据路径。

## 可写的本机临时共享（实验性，退出即丢失）

需要实测 SMB 写入时，可单独运行以下模式；它不会打开任何目录或现成文件：

```sh
happy smb-local --scratch=volatile \
  --credentials="$SMB_TEMP_CREDENTIAL_INPUT" --port=14445
```

客户端挂载 `happy-scratch`，不是原有的 `happy`。它只接受一个专用账号，固定在本机高位
IPv4 回环端口，仍强制 SMB 签名，拒绝访客。可创建、顺序写入或覆盖、读取和删除普通文件。
限单文件 1 MiB、总计 8 MiB、最多 32 个文件。支持下节说明的单层中文和英文文件名；不允许新建
子目录、重命名、链接、访问已有宿主文件或产生跳过现有结尾的写入。正常的只读共享与管理
进程配置不受影响。

**这是 RAM 临时区，不是持久共享。** 刷新或关闭客户端不会把数据备份到磁盘，Happy 停止或
重启后内容全部消失。不要用于唯一副本、备份或生产交付。当前验证为独立 SMB 3.1.1 客户端的
本机签名读写，未验证 Windows/Finder、LAN、NAS 或持久写入与完整权限。

## Linux 本机持久工作区（实验性，独立于临时共享）

先建立一个**新的空目录**（仅运行 Happy 的账号拥有，权限 0700），并在另一个私有目录准备专用凭据。启动时显式选择它：

```sh
happy smb-local --scratch-store="$SMB_WORKSPACE" \
  --credentials="$SMB_WORKSPACE_CREDENTIAL_INPUT" --port=14445
```

客户端挂载 `happy-workbench`。仍只监听本机回环、强制签名、仅接受一个专用账号，沿用临时
共享的文件大小和总量上限。工作区和临时写入共享的单层文件名可含常用及扩展 A 区汉字、
英数字、有限分隔符和中间的普通空格（如 `审计 Q4.bin`，最多 64 字）。
保留大小写并支持英文字母不区分大小写读取；文件名不能以点或空格结尾，不接受设备保留名、
全角分隔符、组合重音或表情。默认不允许重命名，可按下节显式启用。已确认的写入会先提交到该私有目录的 0600 状态文件，
新进程从同一目录重新打开时可读回；复制、只读核对和单文件导出也支持同样的文件名。
使用扩展名称前保留原快照；不支持这些名称的旧版不能读取含此类条目的工作区，不要用旧版打开后继续写。
该目录中的数据未另行加密；不要把它当备份或对外共享。
不接受已有普通文件所在的目录、符号链接、多链接状态文件或同一目录的第二个写入进程。
不要在服务运行时手动编辑内部状态。如果在提交中途掉电并遗留暂存文件，工作区会拒绝启动，
不会自己删除或覆盖暂存内容；应先保留目录副本再检查。当前没有真实掉电验收。

### 显式开启单客户端的文件重命名

在原有持久工作区命令上加 `--workbench-rename=on`。它不适用于临时共享、
只读审阅、普通目录共享或 HTTPS 管理配置：

```sh
happy smb-local --scratch-store="$SMB_WORKSPACE" --workbench-rename=on \
  --credentials="$SMB_WORKSPACE_CREDENTIAL_INPUT" --port=14445
```

`happy-workbench` 仍只在本机回环开放、强制消息签名。该模式同一时间只接纳一条
连接并顺序处理请求；另一个客户端或文件被另一个句柄打开时不会修改文件名。
可将普通文件改为另一个允许的单层名称（如 `审计 Q4.bin` → `定稿 Q4.bin`），
也可只改变显示的英文字母大小写。已有目标即拒绝，不覆盖任何文件，包括大小写不同的
等价名称。不跨目录、不改文件内容，也不额外放宽大小或数量。改名在提交持久快照后
才确认；重启读回新名字，冷复制、只读审阅及单文件导出都使用新名字。
若回包丢失或提交未确认，应先查目录确认结果，不要盲重试。

目前证明的是独立 SMB 3.1.1 签名客户端在 Linux 回环上的完整改名与恢复流程。
Windows、Finder、Samba 客户端、NAS、局域网和多用户写入权限仍不能以此作为验收。

### 停机复制到新工作区

退出源工作区进程后，建立另一处专用的 0700 空目录，然后执行：

```sh
happy smb-workbench-copy --source="$SMB_WORKSPACE" --destination="$SMB_WORKSPACE_COPY"
```

命令只复制经过校验的已提交快照，拒绝仍运行的源、存在未完成暂存文件的源和已经有内容的目标。
源目录不变，凭据不在快照里，也不会被复制。回执只有文件数、文件内容总字节和状态文件的
SHA-256。可用原启动方式将 `--scratch-store` 指向副本，另行指定专用凭据。若回执或落盘
确认失败，不要覆盖目标或反复重试；先检查两个目录。副本包含明文文件内容，须按敏感数据保护。
这是工作区单独的本机冷复制，不等于 Happy 整套备份或真实 NAS 恢复验收。

### 遇到未确认的暂存文件时取回已知旧版本

普通启动和复制仍会拒绝含有未确认暂存文件的原工作区。如果你已经有上次可信回执中的
快照 SHA-256，可以停掉原进程，只把与该摘要完全匹配的已提交版本复制到另一处
0700 空目录：

```sh
happy smb-workbench-copy --source="$SMB_WORKSPACE" \
  --destination="$SMB_RECOVERY_COPY" --salvage-confirmed \
  --expect-sha256="$TRUSTED_WORKBENCH_SHA256"
```

此命令不读取、应用或删除暂存内容，也不修复原目录，回执中的
`pendingLeftUntouched` 会明确保留暂存。摘要不符、原进程还在运行、出现其他文件
或暂存是链接等异常类型时拒绝。没有事先可信的摘要时不要从现有可疑文件重新计算一个
来绕过检查。检查副本内容后再决定是否启用；没有恢复中断时未确认的写入。

### 撤销仍在使用的本机共享凭据

要取消某个本机共享使用的那份凭据，可移走其专用凭据文件。Happy 下次检查时
会停止该共享并断开现有 SMB 会话，不会清除已提交的工作区文件。修改用户名或密码、
或让文件失去原有的私有权限，也会触发停止；相同内容的原子替换不会停止。
这是关闭单个本机 SMB 进程，不是在线增加或替换用户。要重新启用，请确认新凭据后
重启该进程；不要把这当作生产级多账号权限管理。

### 不可写地检查副本

需要先确认恢复出来的文件时，用另一个私有凭据文件，让客户端挂载
`happy-workbench-review`，而不是原可写共享：

```sh
happy smb-local --workbench-review="$SMB_WORKSPACE_COPY" \
  --credentials="$SMB_REVIEW_CREDENTIAL_INPUT" --port=14446
```

仅 Linux 本机回环、强制签名、一个专用账号。该模式拒绝覆写、创建、删除和重命名，
不会发布可写工作区；不会启动未提交的目录，也不会打开正在使用或留有暂存文件的工作区。
若是核对冷复制结果，建议同时追加 `--expect-sha256=<回执中的 SHA-256>`。
在监听启动前，Happy 会按实际要读取的快照字节计算并核对校验值；不匹配时不会打开 SMB 端口。
校验值须来自你另行保管并信任的那份回执，不是复制目录自身提供的值。
每个审阅进程都传入该摘要时，可以用不同的本机端口和各自的私有凭据，同时检查同一份副本。
撤掉一个审阅者的凭据，只会断开该审阅进程和它的会话；其他审阅进程继续读取。
不传摘要的审阅仍独占副本。要可写启动、复制或导出，须先停止该副本的全部审阅进程。
这个检查只针对工作区文件，
不能替代完整的 Happy 数据恢复、断电或目标设备验收。

### 不启动共享，只取回副本里的一个文件

停止副本的读写或审阅进程。用另行保管的冷复制回执摘要和一个独立的 0700 输出目录：

```sh
happy smb-workbench-export --source="$SMB_WORKSPACE_COPY" \
  --expect-sha256="$TRUSTED_WORKBENCH_SHA256" --file=report.bin \
  --output="$SMB_EXPORTED_FILE"
```

这条 Linux 本机命令不会开监听、不需要 SMB 凭据、不改副本，也不会覆盖已有目标。
它核对整个已提交快照的 SHA-256，只导出指定文件，写入 0600，并返回字节数和文件摘要。
工作区仍在使用、快照摘要不符、找不到文件、输出路径是符号链接或目标已经存在时拒绝。
如提示同步结果未确认或回执不可用，先检查目标与摘要，不要盲目重试。

它不是持久共享的最终实现：不支持编辑器的临时文件重命名替换、跨账号访问控制和子目录；
依赖库的延迟删除不能可靠回传磁盘错误，不应依赖客户端的删除成功提示。不要存放唯一副本，
也不支持外部客户端、Windows/Finder、NAS 或生产部署。原来的 `happy` 仍只读；
`happy-scratch` 仍在退出时清空。

### 把一个本地文件加入新的工作区副本（Linux）

停止源工作区的读写和审阅进程。用可信回执保存的原快照摘要，以及独立核对过的文件摘要，
把一份专为共享准备的本机文件加入另一处专用的 0700 空目录：

```sh
happy smb-workbench-import --source="$SMB_WORKSPACE" \
  --destination="$SMB_IMPORT_COPY" --input="$SMB_IMPORT_FILE" \
  --name='审计 Q4.bin' --expect-sha256="$TRUSTED_WORKBENCH_SHA256" \
  --input-sha256="$TRUSTED_FILE_SHA256"
```

输入须在源和目标工作区之外，位于当前用户所有的 0700 目录，且为同一用户所有的 0600
单链接普通文件。单文件最多 1 MiB，加入后仍须满足 8 MiB、32 项的工作区上限。
与原文件名大小写等价、源仍在使用、摘要不匹配或目标非空均拒绝。原工作区和输入文件不变；
不启动 SMB 或读取任何 SMB 凭据。回执给出原快照、新快照和导入文件的 SHA-256 及导入字节数。
先用新快照摘要和独立凭据以 `--workbench-review` 只读核对。副本仍包含明文文件内容。
若落盘结果未确认或拿不到回执，先保留并检查目标，勿盲目重试。此命令不改变在线编辑、
生产多账号权限、Windows/Finder 或 NAS 的支持范围。

## 原生 Linux：限定一台内网客户端的加密只读共享

默认仍只绑定 本机回环地址。只有在已有管理员登记、管理口仍为本机 HTTPS 的原生
Linux 部署中，才可在原生 SMB 启动配置加入下面这个字段。保留现有目录、专用凭据和
`port` 设置；用实际地址替换示例：

```json
"privateLAN": {"address":"<SMB_LAN_LISTEN_ADDRESS>","client":"<SMB_LAN_CLIENT_ADDRESS>"}
```

服务器只绑定配置的专用 RFC1918 IPv4 和已有高位端口。只允许指定的 TCP 套接字对端；
不接受网段、DNS、公网、回环、通配或多个客户端，也不透过 NAT 识别原始客户端。
此模式强制**每个 SMB 会话加密**，保留签名要求、独立凭据、目录只读和共享隔离。
不支持加密的客户端会被拒绝，不降级。切勿接公网、开启端口转发、跨不可信网段，
或替客户端关闭签名/加密要求。专用内网地址应受宿主防火墙保护；IP 约束不代替账号。

在停机窗口准备新的 0600 配置，以运行 Happy 的同一专用账号执行
`happy smb-profile-check` 离线核对目录快照和账号，再启动原生服务。离线检查不证明该地址可绑定，也不启动监听。管理页显示绑定地址和
加密要求，不返回客户端地址和凭据。客户端需要支持高位端口的 SMB 3.x；标准 445 端口、
Windows 桌面、Finder、NAS 和 Docker 不由本功能的独立 Linux 验证覆盖。

这是原生只读目录快照，不对外开放可写工作区或临时目录。撤销仍用私有凭据文件原有
失效机制：监听和已有 SMB 会话一起关闭，不停止 HTTPS 管理。重新启动需要重新核对配置。

加密共享和访问撤回已在两台隔离 Linux 虚拟机验证，不代表实体设备或 Docker 验收。

### 按账号区分读写的原生持久工作区（原生 Linux，限本机）

保留现有只读 happy 和附加快照配置。在同一个私有启动配置中，可选设置独立工作区，例如：

```json
{
  "version": 1,
  "directory": "<SMB_EXAMPLE_PUBLISHED_SNAPSHOT>",
  "credentialFile": "<SMB_EXAMPLE_SNAPSHOT_READER_JSON>",
  "port": 14445,
  "persistentWorkspace": {
    "name": "project-files",
    "directory": "<SMB_EXAMPLE_PROJECT_WORKSPACE>",
    "writerCredentialFile": "<SMB_EXAMPLE_PROJECT_WRITER_JSON>",
    "readerCredentialFiles": ["<SMB_EXAMPLE_PROJECT_REVIEWER_JSON>"]
  }
}
```

1. 为工作区创建一份全新的专用空目录（当前进程用户所有，权限 0700），或选择同一版本已创建且停止使用的工作区。它不得与任何快照、凭据、配置或大喜数据目录交叠；也不接受符号链接或普通的现有文件目录。不要手工编辑内部持久快照。
2. 为写入者和一至两名只读者分别设置独立的 0600 凭据文件，所有用户名和文件在这一份配置中必须唯一。写入者可更新工作区文件；只读者可读同一个工作区但不能上传、改名或删除。原共享用户无法访问工作区，工作区用户也不会获得原共享权限。
3. 停止实例后可以用上面的 `smb-profile-check` 检查，工作区会被短暂锁定但不会写入。以同一份 `--smb-native-profile` 启动后，通过原生 HTTPS 管理页查看工作区标签和监听地址。客户端始终要求签名、不接纳访客；本功能不能与 `privateLAN` 合用。不要把该回环口转发到外部。
4. 在独立客户端通过 `//<SMB_LOOPBACK_HOST>/project-files` 及配置的高位端口登录。重启后用同一账号和工作区读取持久数据。写操作相互串行，工作区仅支持有界平铺文件：至多 32 项，总计 8 MiB，单文件 1 MiB；改名不会替换另一个同名对象。普通大容量目录、多写入者、树形编辑和 Windows/Finder/NAS 未验收。
5. 如果一个启动时批准的凭据文件被移走、替换或权限不再合规，当前实现会关闭整个 SMB 监听和现有连接，HTTPS 管理保留。不做动态授予，也不会自动恢复；修订私有配置后从停服状态重新检查并启动。

隔离 Linux 原生进程上，用 Samba 原版客户端做签名读写测试，另用独立客户端持有已认证的只读连接；该证据不等于生产网络、其他平台或 SMB 全模块验收。

### 共享实际的普通目录（原生 Linux，限本机）

给上面的 private persistent workspace 添加以下字段，即可让它使用实际的磁盘目录和子目录，
而不是专用的工作区快照文件：

```json
"backend": "directory",
"additionalWriterCredentialFiles": ["<SMB_EXAMPLE_SECOND_WRITER_JSON>"]
```

不设 `backend` 时原有小型工作区不变。升级到普通目录模式时要选一个新的专用目录，迁移时
不要把内部工作区状态文件当普通共享内容。原生 Linux 进程独占打开该 0700 目录。文件必须是
同一所有者的 0600 常规文件；单文件上限 256 MiB，最多 8 层子目录，每层最多检查 1024 项。
不跟随别名或共享符号链接、特殊文件和多硬链接。索引不包括不合规文件。为团队共享专门安排
本地磁盘空间；暂不提供整个目录总量配额。运行期间不要让另一个应用在背后改动共享路径。

主写入者外可指定最多两名额外写入者。写入者能建立目录、上传、改名和删除；只读账号可浏览
和下载。不同权限仍在同一个共享上生效。已有同名目标不会被改名覆盖，目录不能通过改名移入更深层级。各条写请求同步到磁盘
后才确认，但同一个文件的大文件传输中断后不承诺整份文件原子替换。新目录不改变默认只读
共享。与专用工作区一样只允许本机签名访问，并沿用凭据撤销时关闭当前 SMB 监听的策略。

尚未实测真实局域网写入、Windows/Finder、NAS、高并发编辑、磁盘配额与大文件极限。

### 普通目录的加密受限内网共享（原生 Linux）

普通目录模式可显式用于一个已指定的内网客户端。这不是允许整个网段，也不是开启
公网 SMB。默认仍关闭。历史的小型快照工作区不支持内网写入。下面是在上一节普通
目录配置上增加的两个字段，保留现有目录和账号条目不变：

```json
{
  "privateLAN": {"address": "<SMB_LAN_LISTEN_ADDRESS>", "client": "<SMB_LAN_CLIENT_ADDRESS>"},
  "persistentWorkspace": {
    "name": "project-files",
    "directory": "<SMB_EXAMPLE_PROJECT_DIRECTORY>",
    "writerCredentialFile": "<SMB_EXAMPLE_PROJECT_WRITER_JSON>",
    "readerCredentialFiles": ["<SMB_EXAMPLE_PROJECT_REVIEWER_JSON>"],
    "backend": "directory",
    "privateLANWritable": true
  }
}
```

监听地址和客户端地址须是不同的 RFC1918 地址。大喜只接受指定的客户端源地址，
强制 SMB 签名和加密，无访客，不会打开其他监听地址。写入与只读账号仍分别配置；
限制只作用于该独立目录，默认共享保持只读。不要将此端口通过代理、转发、共享源
地址或暴露到公网。管理 HTTPS 仍走原有单独的受控端口。管理员可在监听状态中
看到加密要求和工作区名称，界面不会显示共享路径、客户端地址或凭据。

用两台互相独立的 Linux 虚拟机完成了加密网络读写、只读保护和连接撤销实测。服务和两台
虚拟机分别重启后，普通磁盘目录里的文件与权限均保持不变。
真实物理 LAN、Windows/Finder、NAS、默认 445 端口和安装包仍未验收。
