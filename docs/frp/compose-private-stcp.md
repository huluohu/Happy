# Docker Compose：本机隔离的 FRP 私有访问

这份配置在一台 Linux Docker 主机上启动三个独立容器：中继、连接端和访客。它是单独的 Compose 项目，不启动大喜管理台，不发布宿主机端口，不启用主机网络，也不绑定 Docker 套接字。需要三台主机、公网中继或 XTCP 时，不要把这份配置视作已经支持。

## 准备并启动

1. 准备已核对的本地 Happy 镜像 ID 和 [FRP v0.72.0 对应二进制、校验和与角色凭据](../frp-peer.md#stcp由独立访问端提供本机入口)。测试网固定用 `172.29.89.0/24`，中继证书的 IP SAN 必须是 `172.29.89.11`；如果已有网段重叠，不要直接启动。
2. 在私有目录保存配置，权限设为 `0600`。填写想使用的本地镜像 ID、经独立核对的二进制哈希和绝对路径。凭据只填目录路径；不要将令牌、密钥私值写进此文件。每个目录独立，目录为 `0700`，凭据文件为 `0600`，容器用户 `10001:10001` 必须能读取；使用映射 UID 的宿主环境需按实际映射管理权限。

```dotenv
HAPPY_FRP_IMAGE=sha256:你的本地镜像ID
HAPPY_FRPS_BINARY=/私有目录/frps
HAPPY_FRPC_BINARY=/私有目录/frpc
HAPPY_FRPS_SHA256=核对过的frps哈希
HAPPY_FRPC_SHA256=核对过的frpc哈希
HAPPY_FRP_RELAY_CREDENTIALS=/私有目录/relay
HAPPY_FRP_CONNECTOR_CREDENTIALS=/私有目录/connector
HAPPY_FRP_VISITOR_CREDENTIALS=/私有目录/visitor
HAPPY_FRP_TARGET_PORT=17443
```

3. 在仓库根目录运行。已有部署请保留原项目名（示例为 `happy-frp`）、原私有环境文件和现有数据路径，不要用大喜主项目名：

```sh
docker compose --project-directory "$PWD" --env-file /私有目录/frp.env -p happy-frp \
  -f docker/standalone/frp/private.yml config -q

docker compose --project-directory "$PWD" --env-file /私有目录/frp.env -p happy-frp \
  -f docker/standalone/frp/private.yml up -d --no-build
```

目标服务必须在连接端的网络命名空间监听 `127.0.0.1:17443`（或所选端口）。访问程序必须在访客的网络命名空间连 `127.0.0.1:17444`。可通过自己的短 Compose 补充文件给可信目标和访问程序分别设 `network_mode: service:frp-connector` 和 `network_mode: service:frp-visitor`，不要给它们挂入 FRP 凭据目录。共享网络命名空间的程序拥有对应角色的回环访问能力，只接入你信任的程序。不能从宿主机、普通桥接容器或其他局域网设备直接访问这两个端口。

## 验收、撤权和再次启用

- 用实际访问程序发一个新请求，确认收到指定目标的响应。`docker compose ps` 显示容器运行，只说明进程已启动，不表示隧道已连通。
- 要撤回本访客时，从宿主移走其凭据目录中的 `visitor-secret`。原访问应中断，容器退出且不自动重启。文件还原也不会使它自行启动；重新授权应由操作者显式启动该角色。
- 要排除所有仍持有旧密钥的访问端，按[连接端换钥流程](../frp-peer.md#用新密钥排除仍持有旧密钥的访问端)换钥并显式启动连接端和获准的访客。旧密钥必须无法读取目标。只撤回自己的访客凭据不能排除别处的旧密钥副本。
- 使用同一项目名和文件执行 `stop` 或 `down`。停止后删除的是运行时临时空间，宿主的私有凭据目录不会被 Compose 删除。

这个入口只覆盖本机隔离 STCP，未在 NAS、软路由、Docker Desktop、跨主机或公网环境验收。
