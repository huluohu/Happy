# FRP：本机受限联调

Happy 的原生 CLI 可以在本机启动一个 FRP 服务端与客户端，在三个明确的回环端口之间转发 TCP 或 UDP。此纵切只监听 127.0.0.1。它不安装 FRP，不接受外部域名或其他网络，也没有公网地址、多实例控制台或跨主机恢复。默认 `--mode=tcp`；`--mode=udp` 通过服务端 UDP 代理转发。选用 `--mode=stcp` 或 `--mode=sudp` 时，会启动第三个本机 Visitor 进程，由 Visitor 绑定转发端口。控制连接始终为 TCP；数据协议由模式决定。

需事先准备经过可信来源核对的 Linux `frps`、`frpc`，以及两份独立保存的 SHA-256。Happy 只使用路径指定且内容匹配的私有临时副本，不从 PATH 查找工具。不能只从未知二进制现场算摘要并称其来源已核实。请用不同的高位端口，目标必须是本机已经运行的服务。

```sh
happy frp-local \
  --frps-binary=/private/frps --frps-sha256="$VERIFIED_FRPS_SHA256" \
  --frpc-binary=/private/frpc --frpc-sha256="$VERIFIED_FRPC_SHA256" \
  --control-port=14441 --relay-port=14442 --target-port=14443
```

每次启动即时生成独立的一对双向 TLS 凭证和随机访问令牌。STCP 和 SUDP 还用一份随机服务密钥和独立的 Visitor 客户端证书。它们只保存在 0700 临时目录的 0600 文件中。FRP 只会接受指定的转发端口，不继承环境中的代理。进程退出或收到 SIGTERM 时关闭两端，清理临时材料；强制 SIGKILL 或系统崩溃不等同于正常清理。请允许 Happy 的专用临时目录执行已校验的二进制，不使用 Docker 默认 noexec 临时挂载来试这个原生模式。

同一次启动内，Happy 会重新启动异常退出的客户端或 Visitor，每个角色最多三次，依次等待 250、500、750 毫秒。重启复用当前会话已核验的二进制和临时凭据，不更换地址或转发目标。FRP 服务端退出或超过重试次数会停止整组进程；中断中的连接需要重新发起请求。

“子进程已启动”不表示隧道已能使用。请向转发端口发送真实的目标请求。此证据不等同于公网 FRP、跨设备 Visitor、XTCP、图形化配置、NAS 或软路由验收。当前真实云端证据是官方 FRP v0.72.0 源码构建的两个进程与一个合成的本机 HTTP 目标。

验收 fixture 可执行 `python3 scripts/test-frp-local-witness.py /path/to/happy /path/to/frps /path/to/frpc`；添加第四个参数 `stcp` 走 Visitor。测试仅使用随机高位回环端口及一次性工作目录，在保持 Happy 进程不变时终止对应客户端子进程，并确认新进程恢复真实请求。

UDP 验收执行 `python3 scripts/test-frp-local-udp.py /path/to/happy /path/to/frps /path/to/frpc`，依次检查 UDP、SUDP 的本机数据报往返和关闭后的端口释放。不能据此判定公网 UDP、跨设备 SUDP 或 STUN 穿透。

本机联调可选 `--link-health=fast`，将 TCP 多路复用保活间隔设为 2 秒；默认不变。检测和恢复时间仍取决于通信超时、重连退避和实际链路，不能用 2 秒作为承诺。若要分别启动 [Linux 中继端和连接端](frp-peer.md)，请使用独立的 `frp-peer` 命令和各自的证书。
