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

本手册不适用于 NAS、OpenWrt 或 Docker。想用容器部署，请看 [Docker 指南](docker.md)。
