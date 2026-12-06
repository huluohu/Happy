# 三台 Linux 的 FRP 私有 Compose 部署

只适用于你控制的 IPv4 私网。中继只发布指定私网 IP 的 TCP 17441；连接端和访问端不映射宿主机端口。业务只在各自容器网络空间的回环地址可用。此配置不接入公网，不替代主机的网络隔离。

## 准备

- 三台机器分别运行中继、连接端、访问端。各自本地载入可信的 Happy 镜像，记录完整 `sha256:…` 镜像 ID，并准备相应的 frps 或 frpc 文件及其完整 SHA-256。
- 按 [FRP 凭据说明](../frp-peer.md) 准备各自的目录，UID 10001 所有，目录权限 0700，文件权限 0600。中继证书的 IP SAN 须同时包含中继私网 IP 和容器的固定地址 `172.29.89.11`。不要把私钥、令牌或 STCP 密钥放进命令、Compose 文件或环境变量。
- 要求 Linux Docker Engine 28+、Compose、Python 3.8+。每台主机仅支持一个同名角色项目。中继使用 Docker 的 iptables 后端，并保留 `FORWARD` 首条规则对 `DOCKER-USER` 的调用。保留 `172.29.89.0/24` 供中继桥使用；若与宿主网络或已有 Docker 网络冲突，不要安装。

## 依次启动三台

每台执行下面命令并保留参数，以便查看或停止。示例地址和路径请替换成你的私网值。中继填三台机器的实际私网 IPv4，并指定持有中继 IP 的网卡；其他两台只填中继 IP。

```bash
# 中继：另准备 CONNECTOR_IP、VISITOR_IP 和 IFACE
opt=(--relay-ip "$RELAY_IP" --role relay --image "$HAPPY_IMAGE_ID" \
     --binary "$FRPS_PATH" --sha256 "$FRPS_SHA256" --credentials "$CREDENTIALS_DIR" \
     --interface "$IFACE" --connector-ip "$CONNECTOR_IP" --visitor-ip "$VISITOR_IP")
python3 scripts/frp-private-compose.py firewall "${opt[@]}"
```

中继上由防火墙管理员审阅输出的命令，按顺序安装这组专用规则，并纳入已有防火墙管理。规则只保护这个中继端点；不会清空其他规则。首次部署须使用未被占用的 `HAPPY_FRP_PRIVATE` 链。不要在中继运行时删除或重排这组规则。启动脚本只检查现有规则，不会替你修改防火墙。

```bash
# 下面的 opt 只在连接端和访问端设置；中继沿用上一段。
opt=(--relay-ip "$RELAY_IP" --role "$ROLE" --image "$HAPPY_IMAGE_ID" \
     --binary "$FRPC_PATH" --sha256 "$FRPC_SHA256" --credentials "$CREDENTIALS_DIR")
# ROLE 为 connector 或 visitor。中继用 relay 的 opt 并以防火墙管理员权限执行。
python3 scripts/frp-private-compose.py check "${opt[@]}"
python3 scripts/frp-private-compose.py up "${opt[@]}"
python3 scripts/frp-private-compose.py ps "${opt[@]}"
```

用 `render` 查看当前参数生成的 Compose，只用 `up` 命令启动中继，避免绕过防火墙检查。连接端目标应用与连接端容器共用网络空间，在其 `127.0.0.1:17443` 监听；访问端的客户端在访问端容器的网络空间使用 `127.0.0.1:17444`。通过 `docker ps -q --filter label=com.docker.compose.project=happy-frp-connector --filter label=com.docker.compose.service=peer` 或对应访问端项目取得容器 ID；由操作者给专用应用或客户端指定 `--network container:容器ID`。不要映射业务端口。容器显示运行，只表示启动，不代表目标可达。先从获准访问端发一个真实请求，核对目标响应。

停止时先执行 `down`（同一组参数）并确认中继容器已退出，再由防火墙管理员按原流程清理本部署的规则。换钥和显式重启见 [FRP 私有访问](../frp-peer.md)。中继的两条来源规则与双向 TLS、令牌、STCP 密钥配合使用，不能互相替代；它们不保护同一宿主机上的特权用户，也不保证外部防火墙变化后持续有效。
