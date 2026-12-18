# 大喜 · 原生版手册

不需要 Docker。下文以 **Linux 便携包**为例；解包前请核对发包方单独提供的校验值，并选择与你的系统和 CPU 匹配的版本。

![原生版三步：解压便携包、登记管理员、在浏览器登录](images/guides/native-start.svg)

## 1. 选对安装包

| 包里有什么 | 怎么用 |
| --- | --- |
| `happy` 可执行文件 | 便携版，解包后按下文操作。 |
| `happy-native` 和 `happy.service.in` | Linux systemd 版，按包内 `docs/native-linux-systemd.md` 安装和维护。 |

## 2. 第一次登录

在解压目录运行下列命令。先把有权使用的[密码策略](password-policy.md#format-and-provenance)保存到提示的路径；正在运行的实例先停止。

```sh
DATA="$HOME/.local/share/happy"
mkdir -p -m 700 "$DATA"
# 将 password-policy.json 保存到 $DATA，设为 0600 后继续
chmod 600 "$DATA/password-policy.json"
./happy -data "$DATA" -identity-action initialize-interactive \
  -password-policy "$DATA/password-policy.json"
```

按提示登记管理员并输入完整确认编号。**已有账号则跳过登记**，继续使用原数据目录。然后启动：

```sh
./happy -data "$DATA" -listen 127.0.0.1:16666 \
  -password-policy "$DATA/password-policy.json"
```

在本机打开 <http://127.0.0.1:16666>。没有默认密码；远程访问用已有的可信隧道，不要把管理端直接暴露到公网。

## 3. 使用与维护

- 登录后，在左侧选择功能：[管理台实拍](../README.md) · [SMB 文件共享](smb-local-serve.md) · [网盘支持表](cloud-storage/provider-scope.md)。
- 升级前先停机，保留匹配版本的程序与备份。若文件夹库使用独立文件盘，不能只备份应用数据目录。不要清空数据目录来重设账号。

### 独立文件盘的冷备份与恢复

- 先确认 Happy 已停止且不会在备份期间自动启动。保留原应用数据和原文件盘，分别从已核对的原位置取同一停机时段的备份，并记录与这对备份匹配的程序版本。文件盘断挂、只读或身份不清楚时，保持停止并核对原挂载；挂载点下暂时看不到文件，不能当成空库或完整备份。
- [受管 Linux 安装](native-linux-systemd.md)的 `happy-native backup-app` 要求服务停止并已禁用开机启动。它只备份应用数据（当前已登记独立文件盘的实例不采用这个备份命令）。结果中的 `scope: application-only`、`status: verified` 和回执均不包含用户文件，也不等于已恢复。
- 已有这类应用备份时，保持服务停止，运行 `happy-native check-app-backup --backup-id "$BACKUP_ID" --receipt-sha256 "$RECEIPT_SHA256"`。使用生成备份时独立保存的原 ID 和回执摘要，不从待核验的备份重新取摘要。此命令只验这一份副本和原清单，既不修复，也不代表独立文件盘已备份。
- 若该受管安装首次登记时保存了原始登记摘要，按受管 Linux 手册运行 `happy-native check-enrolled-media`：它仅核对登记、当前挂载及目录索引中的文件名和大小，不逐个重算文件摘要，也不证明物理盘身份、备份副本完整或已经恢复。没有原始摘要时，不要用现场文件的摘要代替。普通原生安装的 `folders-enrollment-inspect` 只查看登记项是否存在，不检查文件盘；[登记检查说明](files/owned-folders.md)列出了结果边界。
- 回滚前，另行核对同一批次的应用备份、用户文件备份及匹配的程序版本。不要混用批次，不要覆盖现有目录、改写登记或重新登记；配对不能核实时保持停止。现有受管命令不执行原生文件盘恢复，也不会因为校验通过就启动服务。详见[回滚指南](rollback.md)。


### 验证本机 MCP 只读授权

这条路径只适用于 Linux 原生版的本机 IPv4 回环 HTTP 管理实例，不适用于管理 HTTPS、Docker 或远程入口。以管理员身份打开 MCP 面板，预览并确认 **1–32 个**不同的服务别名。把一次性凭证原样保存为新建的本人独占 `0600` 文件；不要把令牌放在命令参数、环境变量或聊天中。

请在已核对校验值的 Linux 便携包解压目录中，用本机 Python 3 运行随包提供的检查器。它与 `happy` 位于同一目录，不会自动运行。替换凭证文件路径和已审核的别名：

```sh
python3 ./happy-mcp-read-check.py \
  --credential /absolute/private/mcp-credential.json \
  --expect-service alpha --expect-service beta
```

检查器通过匿名管道调用同目录的 `happy`，在本机检查授权并列出工具，然后最多调用 `happy.services.read` 一次，不签发、续期或撤销授权。每个已审核的别名都对应一个 `--expect-service`（单个服务时只写一次）。仅当返回的服务名与指定名单完全一致时输出 `mcp_read_check_ok`；不打印凭证或服务内容。出现 `mcp_read_check_unconfirmed` 时，请检查别名、授权期限、文件权限及管理实例是否仍在运行。

同一实例与配置中，保留的已到期或已撤销记录可用「按原范围审阅新授权」重新核对同一份名单。此操作只创建新审阅，不恢复旧凭证。原记录一次只能保留一项替换审阅；取消或等未提交的审阅到期后，可明确重新审阅。一旦确认已进入提交，即使结果未知也不要再次使用原记录申请；先核对这次新授权的原始回执。

对接其他客户端时，Happy 仍只接受实际 FIFO。部分运行时中名为 `pipe` 的选项会创建套接字，得到 `mcp_stdio_unavailable`；需要能向 Happy 传入实际匿名管道的启动方式。此检查器不为其他 MCP 客户端提供兼容性保证。

本手册不适用于 NAS、OpenWrt 或 Docker。想用容器部署，请看 [Docker 指南](docker.md)。
