# FRP：分开运行中继端和连接端

[三个独立 Linux 虚拟机的 TCP/STCP 验收记录](evidence/frp-isolated-linux-roles.md)覆盖实际转发、中继停机恢复及访问凭据撤回。虚拟网络不是客户或生产网络。

Linux 上用 `happy frp-peer` 分别启动两个角色。中继端只在明确指定的私网 IPv4 地址上监听控制端口；用来访问目标服务的 TCP 端口只绑定中继端自己的 `127.0.0.1`。连接端只连接相同的指定地址和端口，目标只允许连接端自己的 `127.0.0.1`。不启动控制台，不开放公网，也不读取通用 FRP 配置。先在两台由你管理、网段与防火墙已经隔离的设备上准备好配置。回环地址仅用于同机联调。

每台设备分别准备对应的官方 FRP v0.72.0 二进制（中继端用 `frps`，连接端用 `frpc`）及从可信来源核对的 SHA-256。准备各属本机当前账户的 0700 目录，内含 0600 普通文件：

- `ca.pem`：同一套专用、尚有效的自签 CA 证书。不要复制 CA 私钥到两台设备。
- `role-cert.pem` 和 `role-key.pem`：本设备的叶证书和独立私钥。中继端使用只含 serverAuth 的证书，IP SAN 必须匹配指定中继 IPv4；连接端只用 clientAuth。由专用 CA 直接签发，两端不可互换。
- `token`：两端相同的随机 32 字节，以 64 位小写十六进制保存。不要把私钥或令牌写入命令行、日志、共享目录或聊天。

中继端：
```sh
happy frp-peer --role=relay --binary=/opt/private/frps \
  --sha256="$VERIFIED_FRPS_SHA256" --control-ip=192.168.10.3 \
  --control-port=17441 --relay-port=17442 --credentials=/opt/private/relay
```

连接端：
```sh
happy frp-peer --role=connector --binary=/opt/private/frpc \
  --sha256="$VERIFIED_FRPC_SHA256" --control-ip=192.168.10.3 \
  --control-port=17441 --relay-port=17442 --target-port=17443 \
  --credentials=/opt/private/connector
```

“进程已启动”不代表连接或转发成功。请在中继端访问 `127.0.0.1:17442`，核对连接端目标服务的实际响应。双方通过双向 TLS 和令牌验证；连接端进程会按 FRP 的退避机制重连，不会重放中断前的应用请求。正常结束会关闭子进程并清理临时副本。系统崩溃或强制杀进程不等同于正常清理。

TCP 示例不使用 Visitor。跨设备生产环境、XTCP Visitor、面向其他客户端的发布、管理界面、NAS/软路由和公网均未验收。用下列命令验证同机两个独立角色进程的实际转发，测试使用两个回环地址和两套合成凭据：

```sh
python3 scripts/test-frp-separate-peers.py /path/to/happy /path/to/frps /path/to/frpc
```

## 撤回当前 FRP 角色的私有凭据

移走某个角色实际使用的私有凭据文件（例如 Visitor 的 `visitor-secret`）时，
下次检查会停止该角色的 FRP 子进程并关闭已有连接。该角色不会自动换成新凭据。
同样内容的原子替换不会停止；内容变化或文件不再私有会停止。其他角色进程继续运行，
但依赖被撤回角色的转发会中断。恢复需要核对私有凭据，再显式启动该角色。
这是本机对已启动进程的撤回，不是远程证书吊销、跨设备验收或固定时限保证。

## STCP：由独立访问端提供本机入口

三个角色都加 `--mode=stcp`。沿用同一控制地址和端口，**全部去掉 `--relay-port`**。连接端保留 `--target-port`；访问端用 `--role=visitor --visitor-port=17444`，二进制使用 frpc，并使用独立签发的 clientAuth 证书和私钥。访问者从其自己的 `127.0.0.1:17444` 访问，不从中继 IP 访问业务端口。

连接端和 Visitor 的各自凭据目录额外放入一个 0600 普通文件 `visitor-secret`，两份内容相同，使用另一份随机 32 字节的小写十六进制，不能复用 token。中继无需此输入文件；但它参与 STCP 会话认证与转发，必须受信。不要把 STCP 转发理解为不信任中继时的端到端加密。

这套独立 STCP 配置固定使用 FRP 的默认用户命名空间。连接端注册 `happy-peer-stcp`，访问端也在默认命名空间查找它。不要单独改 `user`、`serverUser` 或 `allowUsers`；它们与 Happy 账号无关，也不替代双向 TLS、令牌和访问密钥。

STCP 中继不分配业务端口。它通过本机随机地址路径上的管理回调，只放行指定的 STCP 注册，并拒绝普通 TCP／UDP 注册，即便请求者通过了控制连接认证。回调仅监听中继自己的回环网卡，不是业务服务，地址路径不写入运行日志。启动不表示流量已经通，需用真实请求核对。

三角色同机验收：`python3 scripts/test-frp-stcp-peers.py /path/to/happy /path/to/frps /path/to/frpc`。它验证正确密钥、错误密钥、已认证的普通 TCP 注册被拒绝，以及中继重启后的新请求。独立主机之间、网络故障以及 XTCP 直连／回退仍需单独验收。

## 静默断链检测

独立角色默认使用 `--link-health=fast`，底层 TCP 多路复用每 2 秒发送一次保活。若高延迟链路在负载波动时频繁重连，可以在同一部署的各角色统一指定 `--link-health=standard`，使用固定 FRP 版本的原生保活参数。此选项不关闭双向 TLS、令牌或 STCP 访问密钥。2 秒是保活间隔，并不是断线判定或恢复 SLA；重新握手和重连退避也需要时间。

链路恢复后，用**新请求**检查目标实际返回内容。Happy 不重放断线期间的请求。已有的 HTTP 请求可能失败，客户端应按业务情况决定是否重试。下面的同机测试用两个回环端口之间的测试管道丢弃双向数据，不终止 Happy 角色进程，不改变操作系统路由；这不能替代两个独立主机上的实测：

```sh
python3 scripts/test-frp-peer-link-health.py /path/to/happy /path/to/frps /path/to/frpc
```

## XTCP 直连和 STCP 回退：仅 Linux 同机联调

为三种角色明确传入 `--mode=xtcp-local --control-ip=127.0.0.1`，沿用各自的证书、令牌和可执行文件校验。中继角色不指定数据端口；连接端指定 `--target-port`，访问端指定 `--visitor-port`。连接端和访问端均须通过 `--stun-port` 指定本机 **由操作者控制并信任** 的 UDP STUN 服务，不会使用默认公网 STUN。该服务报告的备用地址也必须是同一台联调机上由操作者控制的地址；FRP 会访问该备用地址，请勿指向来源不明的应答器。

连接端的 XTCP 和 STCP 指向同一目标服务。访问端只监听一个回环端口；单次请求在 3.5 秒内无法建成直连时转走 STCP，不另开回退监听端口。不支持在此模式下接入公网或跨主机使用。

验证脚本在本机临时启动三角色、独立 STUN 应答器和目标服务。它核对直连和 STUN 不可用时的回退字节，并检查目标端没有收到重复请求：

```sh
python3 scripts/test-frp-xtcp-local.py /path/to/happy /path/to/frps /path/to/frpc
```
