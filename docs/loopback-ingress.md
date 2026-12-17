# Happy 宿主回环业务入口（可选）

本方案将宿主`127.0.0.1`的一个TCP端口，经固定HAProxy适配器转发到**已批准的Happy私网服务**。支持TCP、HTTP与受限WebSocket；HTTP可连接经过证书验证的HTTPS上游。不是公网入口，不提供下游HTTPS/WSS/ACME，也不支持通用UDP发布。默认Compose和管理口不变；不创建默认业务服务或默认账号。

## 配置和启动

要求已有Docker Engine28+、Compose2.33.1+、Python3；未安装/启动Docker服务。先确认172.30.86/87/88/89四个/24网段与现有网络不冲突。当前预检只接受这一经审查的固定示例；自定义拓扑须重新设计和验收，不能简单放宽CIDR。

在完整源码目录设置`.env`中的`HAPPY_INGRESS_PORT=18085`，或使用默认18085；这个高端口不能等于管理端口。宿主、适配器和Happy业务监听必须用同一端口，浏览器才能满足严格Host/Origin规则。`HAPPY_PORT`仍单独控制管理口。

```sh
python3 scripts/check-ingress-profile.py
docker compose --profile loopback-ingress --project-directory "$PWD" -f docker/compose/source.yml -f docker/compose/compat/network-demo.yml -f docker/compose/compat/ingress.yml build
docker compose --profile loopback-ingress --project-directory "$PWD" -f docker/compose/source.yml -f docker/compose/compat/network-demo.yml -f docker/compose/compat/ingress.yml up -d --wait
```

预检是只读配置/版本检查，不创建资源或批准业务。启动适配器也不会批准服务；后续须在Happy界面预览并确认。适配器无管理API/管理凭据/数据卷，只从固定入口连接Happy固定地址；不是绕过账户/审批的第二控制面。

已有实例先停机冷备，保持原项目名（同一`-p`或`COMPOSE_PROJECT_NAME`），避免误用新卷。网络IPAM变化可能要求先用原文件执行`docker compose down`，**不加`--volumes`**，再用三文件启动。不要删除身份/卷/事务标记来解决配置错误。首次管理员初始化继续按[docker.md](docker.md)自行准备和确认密码，不在聊天、环境变量或镜像中保存密码。

## 在Happy批准真实业务

管理界面仍为`http://127.0.0.1:16666`（或已配置管理端口）。操作者须将自己有权使用的真实后端明确接入项目business网并设置实际固定地址；示例不会连接其他容器，也不内置假后端。

以你已配置的后端`172.30.88.3:8080`为例，在服务配置中填：

| 字段 | 示例值 |
|---|---|
| 类型 | HTTP反代；若是纯TCP协议则选TCP |
| 监听 | `172.30.86.2:18085` |
| 目标 | `172.30.88.3:8080` |
| 私网模式 | `private-v1` |
| 来源CIDR | **`172.30.86.3/32`**（适配器实际传输源） |
| 目标CIDR | `172.30.88.3/32` |
| HTTP authority | `127.0.0.1:18085`；TCP留空 |
| HTTPS上游 | 按真实后端选择，填写公开根/服务器名；不要上传私钥 |
| WebSocket | 需要时显式开启并设置会话寿命 |

预览检查差异，再批准启用。批准前/取消后，宿主入口不会访问真实后端；TLS验证失败产生失败回执，须修正配置并重新预览批准，不能换key重放旧批准。启用服务要改目标/网络/协议，先批准停用。

然后在Docker主机浏览器访问`http://127.0.0.1:18085`及你的真实业务路径。端口配置不同则统一替换示例。若人在远程，只能用已有且获准的SSH/VPN通路；例如自行执行`ssh -N -L 18085:127.0.0.1:18085 your-user@your-docker-host`，本地和远端仍用同一端口。这里不创建远程入口或配置新凭据。

当前私网profile监听/目标端口均为1024..65535，标准低端口目标及更广网络策略仍在后续完整范围内，不把此阶段限制作为最终规格。浏览器→适配器→Happy仍是HTTP/ws；只选HTTPS上游并不等于全链TLS。

## 来源和隔离边界

入口桥87只发布宿主127；**关闭该新桥的source masquerade**，避免跨桥来源被改写成管理网网关。这是逐项目网络选项，不是修改全局Docker守护进程或主机防火墙。不得去掉该选项或将来源/管理CIDR放宽来解决连接失败。预检拒绝重新打开伪装、非127发布、协议/端口不一致、管理/后端桥加入适配器、额外卷/命令/环境等未审查配置。

适配器87.2接收本机映射，只允许实际网关87.1来源；其内部传输地址86.3只连接Happy86.2同一端口。它不加入管理89或后端88网；Happy仍用自己的88网地址连接已批准目标。Happy按真实socket来源与目标网段检查，不相信X-Forwarded-For、PROXY协议或客户端指定地址。

**NAT和适配器IP不是用户身份。** 本机获准进程共享这一路径；敏感业务仍需自己的认证。此固定适配器只能转发到Happy已批准监听，不能代理请求指定的其他目标或管理API。Docker/VM路由过滤、其他容器网络、后端自身访问控制不属于Happy用户态防火墙；不能承诺任意容器都无法绕开Happy直连后端。测试中的后端TCP拒绝也可能依赖其没有返回路由，不能推广到多网卡/另有默认路由的后端。真实后端应自行限制可接受来源/认证；此方案不替你修改其安全设置。

初版默认伪装测试曾发现跨网来源折叠和管理只读mode可达，因此未交付该配置。当前已验证的逐网保留来源版本，在本机OrbStack/Docker29上实际通过宿主正向、适配器侧探针对后端与三管理接口的拒绝，以及重启回归。其他引擎/NAT设置必须重新检查；不要把配置检查或容器Running当正向验收。

## 停用、升级、回退

在Happy预览批准停用业务会关闭流，即使适配器还在监听；停止`ingress`容器只关闭宿主入口，不等于停用Happy私网服务。WebSocket寿命独立生效。Happy重启令旧会话和待批准计划失效，仅恢复已批准配置；适配器重启不能授予任何业务权限。

升级前按部署说明冷备，保留源码、镜像ID和配置。移除profile/传输网前，先在Happy批准停用对应服务，否则已保存的86.2监听可能因地址消失而无法恢复。不要为回退删除卷。此profile不改变核心身份schema或授权模型。

官方HAProxy3.4.7 LTS固定摘要和许可证见`docker/ingress/`；单独OS包扫描和实际平台界限见`docs/evidence/loopback-ingress/`。Happy原43High风险仍保留，新组件不能套用旧镜像报告。没有签名公证、公共镜像发布或原生NAS资格声明。完整27模块及其他平台计划继续保留。
