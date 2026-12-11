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
- 升级前先停机，备份整个数据目录，保留旧版本；需要时按[回滚指南](rollback.md)操作。不要清空数据目录来重设账号。


### 验证本机 MCP 只读授权

这条路径只适用于 Linux 原生版的本机 IPv4 回环 HTTP 管理实例，不适用于管理 HTTPS、Docker 或远程入口。以管理员身份打开 MCP 面板，预览并确认**一个**服务别名。把一次性凭证原样保存为新建的本人独占 `0600` 文件；不要把令牌放在命令参数、环境变量或聊天中。

从可信的同版本源码中，将 `scripts/happy-mcp-read-check.py` 放到可信 `happy` 可执行文件旁。用本机 Python 3 运行，替换凭证文件路径和已审核的别名：

```sh
python3 ./happy-mcp-read-check.py \
  --credential /absolute/private/mcp-credential.json --expect-service alpha
```

检查器通过匿名管道调用同目录的 `happy`，只发现并调用 `happy.services.read` 一次，不签发、续期或撤销授权。仅当结果恰好是指定的一个服务时输出 `mcp_read_check_ok`；不打印凭证或服务内容。出现 `mcp_read_check_unconfirmed` 时，请检查别名、授权期限、文件权限及管理实例是否仍在运行。

对接其他客户端时，Happy 仍只接受实际 FIFO。部分运行时中名为 `pipe` 的选项会创建套接字，得到 `mcp_stdio_unavailable`；需要能向 Happy 传入实际匿名管道的启动方式。此检查器不为其他 MCP 客户端提供兼容性保证。

本手册不适用于 NAS、OpenWrt 或 Docker。想用容器部署，请看 [Docker 指南](docker.md)。
