# STUN TCP 本机诊断

在运行了受信任的本机 STUN TCP 服务之后，用 Happy 发起一笔独立的 Binding 请求：

```sh
happy stun-tcp-local 127.0.0.1:3478
happy stun-tcp-local '[::1]:3478'
```

命令只接受明确的 IPv4 或 IPv6 回环地址和高位端口，无需启动 Happy 管理服务，不读取或写入业务状态。成功输出一行 JSON，包含传输方式、STUN 对端观察到的源地址端口、事务耗时和响应中是否存在并通过校验的 FINGERPRINT。该字段不是身份认证。两秒内只发送一次 Binding 请求，不在 TCP 上重传，不跟随重定向，不提交认证信息。畸形或超长消息不会产生成功结果。

这是有界的本机诊断，不是公网 STUN 探测、外部客户端可达性证明、NAT 映射保活，也未加入管理页或任务历史。现有 UDP 管理探测行为未改动。

开发验收使用 `python3 scripts/test-stun-tcp-local.py /absolute/path/to/happy`，仅创建一次性本机监听，分别验证 IPv4／IPv6 分段回复、长度拒绝、超时及不写生产状态。

## 对指定地址做一次 TCP 或 UDP 诊断

`stun-diagnose` 单独运行，不依赖或改变管理页、定时任务及上述回环命令。
只选你有权使用的一个已知 STUN 服务。把 `TRUSTED_STUN_IP_PORT` 设置为该服务的
实际数字 IP 和端口（IPv6 使用 `[地址]:端口`），再显式选择范围：

```sh
happy stun-diagnose --scope=public --transport=udp --server="$TRUSTED_STUN_IP_PORT"
```

`--transport=tcp` 改为走 TCP；`--scope=private` 只接受私有 IPv4 或 IPv6 ULA，
`--scope=loopback` 只接受 `127.0.0.1` 或 `::1`。`public` 不接受私网、回环、
链路本地、组播、CGNAT、文档地址等保留范围，但通过地址格式检查并不表示已分配、
已获授权、按公网路由或可达。只接受规范数字地址和 1024 至 65535 端口，不解析
主机名，不查找候选服务器，不接受凭据或跟随重定向。

此命令最多 2 秒，只发一笔 Binding 请求，UDP 和 TCP 都不重试。结果为该对端报告的
映射 IP、源端口、耗时以及 FINGERPRINT 校验标志，不代表 STUN 服务已认证，不是
公网可达性、NAT 类型、映射保活或穿透成功的证明。连接会在返回时关闭，不能用返回
映射继续传输。应用不会保存结果，但你联系的服务会看到这次请求的源地址。
仓库测试只访问自己建立的本机 TCP/UDP 服务，不作为公网或跨设备验收。

## 保持同一个 UDP 套接字，连续观察映射

对自己的或获准使用的指定 STUN 服务，在单次诊断的参数后同时加
`--count`（2 至 6 次）和 `--interval`（2 至 30 秒，整数）：

```sh
happy stun-diagnose --scope=private --transport=udp \
  --server="$TRUSTED_STUN_IP_PORT" --count=4 --interval=10s
```

整个观察期间复用同一个本地 UDP 套接字。每个采样时刻只发一个 Binding 请求，
使用新的事务 ID，最长等两秒，没有丢包重试。一次超时记作 `timeout`；下一次仍按
原间隔采样。响应只与上一次成功观察比较：`initial` 为首个有效映射，
`same` 为未变化，`changed` 为映射 IP 或端口变化。观察完成后输出汇总及逐次结果，
不会把超时当作映射改变，也不会把所有超时当作映射稳定。取消、收到不受支持的认证或
重定向、发生协议错误时停止，不输出完整结果。TCP 仍只支持单次诊断。

周期性请求可能保持该特定 UDP 路径有流量，但此观测不证明公网设备能回连，
也不识别 NAT 类型或完成穿透。退出会关闭套接字，不后台驻留、不保存状态。

## 多地址设备：选定诊断使用的源 IP

在指定服务的参数后加 `--source=本机IP`，可让 TCP、UDP 单次探测或 UDP 连续观察固定从该本机地址发出。地址必须属于本机，且与服务的 IP 版本一致。除标准回环地址外，如果系统不允许读取本机地址列表，命令会拒绝；不会尝试绑定其他地址。不可用时命令直接失败，不会改用另一个源地址。

```sh
happy stun-diagnose --scope=private --transport=udp \
  --server="$TRUSTED_STUN_IP_PORT" --source="$LOCAL_IP" --count=3 --interval=3s
```

如果只是想确认系统路由实际选了哪个源地址，不必固定源 IP。在 TCP／UDP 单次探测或 UDP 连续观察中加 `--show-local`，就能查看本机实际使用的 IP 和端口：

```sh
happy stun-diagnose --scope=private --transport=udp \
  --server="$TRUSTED_STUN_IP_PORT" --show-local
```

使用 `--show-local` 或指定 `--source` 后，JSON 另有 `local`（本机实际套接字的 IP 和端口）；`mapped` 仍是服务端观察到的地址。连续观察的 `local` 对应整次复用的套接字，即使未收到任何映射结果。两者不同只表示该对端观察到的地址或端口不同，不表示公网能回连。选定源 IP 不等于强制某块网卡，流量仍按系统路由发送。
