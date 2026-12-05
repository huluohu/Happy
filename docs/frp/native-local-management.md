# 随原生大喜启动本机 FRP

`--frp-native-local-profile=/absolute/private/frp.json` 用于已初始化的 Linux 原生管理 HTTPS，
默认关闭。配置文件由本机所有者放在私有目录（0700）的 0600 文件中。示例字段：

```json
{"version":1,"serverBinary":"/opt/owned/frps","serverSHA256":"<64位小写十六进制>","clientBinary":"/opt/owned/frpc","clientSHA256":"<64位小写十六进制>","controlPort":14450,"relayPort":14451,"targetPort":14452,"mode":"tcp","fastLink":true}
```

只能使用三个互不重复的本机高位端口，不得与大喜管理端口或其本机 SMB 端口冲突。
使用新建的临时认证材料、校验后的确切二进制和既有的本机受控运行方式。不读取 PATH
中的替代 FRP，不接受网页命令、任意地址或公网暴露。退出大喜时，受监督的子进程和两端
监听都停止。

管理接口只返回本机监督程序状态，不宣称流量可用。原生 Linux 主程序同机实测覆盖真实 FRP
子进程、指定目标字节和监听清理。相同监督器另测模拟连接器退出后重新转发相同字节。仅为 TCP 同机验收；
不代表跨机、访客、公网 STUN、路由器或正式安装已经完成。
