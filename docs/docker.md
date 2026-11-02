# Happy / 大喜 Docker 开发预览

这是当前已实现功能的可部署预览，不是27模块完整版。包内提供完整源码、Dockerfile、docker-compose.yml和锁文件；使用本地构建，**没有已发布的Happy镜像地址**。macOS、Windows、Linux原生及其他设备计划和原有CI矩阵继续保留。Logo候选A/B/C仍待选择，此包沿当前可用资源，不代表正式定标。

## 本轮版本与验收边界

本轮新增按服务批准的可选私网IPv4业务入口；默认Compose仍只发布宿主127.0.0.1管理口，原Compose文件不变。按需使用[业务网络指南](business-network.md)和docker-compose.network-demo.yml，后者是隔离内部网络示例，不会自动开放宿主业务端口。用户显式配置来源/目标网段及批准后才启动监听，不包含公网DNS/真实凭据/主机网络修改。

Dockerfile运行底座升级到锁定官方Debian13，修复构建期minimatch并兼容迁移ESLint10。ARM64完整归档解压源码构建、真实初始化/登录、持久化、TCP/HTTP/UDP及管理隔离已测。当前 ARM64 私网 HTTPS/WebSocket 组合已实测。新版AMD64已使用原锁定索引的已核验平台子manifest跨构建，并在ARM宿主模拟运行合成初始化/持久化/私网TLS/WS；本机classic镜像库存储索引冲突的等价子manifest测试限制见evidence/private-secure/README.md，不宣称原样索引跨架构构建或原生x86/NAS已验。可选[受限宿主入口profile](loopback-ingress.md)现已完成ARM64宿主127正向TCP/HTTP→验证HTTPS/WebSocket、拒绝/停用/重启实测；使用完整新版源码和显式三文件profile。该新适配器尚未做AMD64本地端到端或原生NAS验收，普通直接映射的旧负向探针不算此新功能证据。77前端测试和Docker Node24普通构建通过。

新镜像OS包rootfs扫描仍有164项（Critical0/High43/Medium60/Low60/Unknown1），不是镜像配置/归档扫描；完整npm审计0仅指npm范围。无无漏洞或正式发布承诺，详情见[evidence/business-network/risk-review.md](evidence/business-network/risk-review.md)。镜像tar导出在本机引擎超时，本包提供完整源码本地build，不包含预构建tar或已发布镜像。

本机另有3个旧隔离测试peer未确认可删除；不包含在源码包、默认Compose和新成功验收资源内。没有重启OrbStack或停止既有MySQL/Redis。其他平台、四主题六语言和27模块最终范围均保留；当前27模块完整验收0项。

## 快速启动

需要已有且运行中的Docker Engine与Docker Compose v2（支持`up --wait`）；构建需访问官方Docker、npm和Go依赖源。这里不安装、启动Docker系统服务或改防火墙。

解压完整源码包并进入包含Dockerfile的目录：

```sh
docker compose config -q
docker compose build
docker compose up -d --wait
docker compose ps
```

在Docker主机本机浏览器打开`http://127.0.0.1:16666`。首次空卷采用本机引导访问，不自动创建正式管理员，也没有默认密码。只在你自己的终端读取本卷生成的引导令牌，然后手动输入登录页：

```sh
docker compose exec -T happy /bin/cat /var/lib/happy/access-token
```

不要把令牌或新密码发到聊天。此文件在持久卷内，首次启动后不会每次重建都换新；正式初始化成功后，旧引导令牌不再获得登录权限。首次管理员步骤见下一节。

如果你在远程，以上localhost属于Docker主机，不是可公开访问链接。可使用你已有且有权使用的SSH入口，从自己电脑建立临时转发：

```sh
ssh -N -L 16666:127.0.0.1:16666 your-user@your-docker-host
```

然后在自己电脑打开同一URL。这里不替你执行连接或配置新访问。需要换端口时，在Docker目录的`.env`写`HAPPY_PORT=16667`，重建容器，并让浏览器与SSH转发两端都使用16667。Host/Origin只接受`127.0.0.1:对应端口`；`localhost`、其他端口或域名不等价。

## 首次管理员初始化

这是对**空白或有效未登记schema2实例**的本地首次登记，不是忘记密码恢复。已有账号、损坏状态、待定事务或旧schema1会拒绝；不要删除卷、身份标记或日志来绕过。

1. 用自己的本地编辑器准备私有`owner-input.json`，字段为`username`、`displayName`、`newPassword`、`confirmPassword`。可参考`docker/owner-input.example.json`的空模板；必须自行输入和确认密码，不存在预设值。账号名为3–48位小写ASCII字母/数字/下划线/连字符，首位字母或数字；密码规则和本地拒绝列表见[password-policy.md](password-policy.md)。不要在命令行参数、环境变量或Docker build args里写密码。
2. 准备你有权使用、来源和许可明确的本地`password-policy.json`。格式见上述文档；项目不把测试用小列表冒充生产泄漏密码库。两个输入文件由你保管为0600，不提交源码或放进镜像。
3. 停止服务，使用标准输入把文件写入卷。容器以UID/GID10001运行，接收脚本先创建0600临时文件，成功后同目录原子替换，使既有0644输入也变成同属主0600文件；传输失败不截断旧输入；不会遇到宿主bind mount属主不匹配，也不需要root启动容器：

```sh
docker compose stop happy
docker compose run --rm --no-deps -T --entrypoint /bin/sh happy -c "$(cat docker/receive-private-file.sh)" -- password-policy.json < /your/private/password-policy.json
docker compose run --rm --no-deps -T --entrypoint /bin/sh happy -c "$(cat docker/receive-private-file.sh)" -- owner-input.json < /your/private/owner-input.json
docker compose run --rm --no-deps -it happy -data /var/lib/happy -identity-action initialize -identity-input /var/lib/happy/owner-input.json -password-policy /var/lib/happy/password-policy.json
```

4. 亲自检查终端公开计划并输入其**本次完整plan ID**确认；三分钟到期、取消、源变化或占用锁会拒绝。此CLI不启动管理监听或生成引导令牌。成功会保留已配置服务但令其停用，需要之后正常预览批准重启。
5. 仅在明确成功后删除卷内明文临时输入，启动服务，以新账户登录：

```sh
docker compose run --rm --no-deps -T --entrypoint /bin/rm happy -f /var/lib/happy/owner-input.json
docker compose up -d --wait
```

确认账户登录成功后，可用同样的显式一次性命令删除卷内已无登录作用的`access-token`。宿主原输入文件由你自行安全保管/清理。保留password-policy.json供已登记管理员后续创建/改密使用；政策更换须重启才加载。

若结果不确定，保留卷及身份待定文件，停止写入并检查原回执/只读诊断；**不要重跑初始化或用recover/resume强行接管**。生产恢复仍fail-closed，独立恢复证明/认证备份演练不是可用生产恢复。真实新凭据GUI人工验收仍未冒充完成。

## 持久化、权限与健康

- 命名卷`happy_data`挂在`/var/lib/happy`，保存状态、身份、审计及受管资源。默认新卷根为UID/GID10001、0700，秘密/状态文件0600；运行用户不是root。已有错误属主/权限的卷会拒绝，应用不偷偷放宽权限。不要把任意宿主家目录挂进来，也不要用`chmod 777`。
- `docker compose stop/start`和普通`down/up`保留卷；不要加`down -v`，它会删除持久数据。一次部署固定目录/项目名，改项目名会选择另一卷，看起来像新实例但不是原数据被迁移。
- 根文件系统只读，临时目录有界tmpfs；无privileged、host network、docker.sock或新增Linux capabilities。`init:true`和10秒停止宽限用于信号转发/收尾。
- `GET /health/ready`仅返回管理台就绪/不可用，不返回账号、代次或登录nonce，不创建会话。关闭、身份缺失或写入隔离状态报告不就绪。它不代表所有业务服务或27模块健康。
- 内置`happy -healthcheck`只探测回环，拒绝代理/重定向/混用初始化参数，并限制时间、响应大小。Compose以此做真实healthcheck。

```sh
docker compose exec -T happy /usr/local/bin/happy -healthcheck -listen 127.0.0.1:16666
docker compose logs --tail=100 happy

# 自定义HAPPY_PORT时，上面的-listen也须改为对应端口。
docker compose restart happy
docker compose ps
```

## 升级与回滚

本地构建不依赖某个不存在的registry tag。升级前保留旧源码包和镜像，并停止业务写入：

```sh
docker image tag "$(docker compose images -q happy)" happy-local:before-upgrade
sh docker/cold-backup.sh
```

脚本先停服务，以唯一新文件名和0600权限保存tar.gz内容；失败会删除本次未完成输出，不覆盖旧备份。无论成功还是失败，服务保持停止，操作者决定升级或重新启动。

冷备份含私有配置和密码校验器，应按秘密离线保护；这不是已实现的认证/加密备份产品功能。新源码仍用**同一目录/项目名和卷**，执行`docker compose build && docker compose up -d --wait`。先检查health与日志，再验证账号及配置。

回滚前先停服务、保留出问题的数据卷。仅当旧代码兼容当前schema时，建立`rollback.yml`：

```yaml
services:
  happy:
    image: happy-local:before-upgrade
    pull_policy: never
```

```sh
docker compose -f docker-compose.yml -f rollback.yml up -d --no-build --wait
```

这只选择你保留的本地旧镜像，不覆盖身份数据。跨schema回退、损坏卷恢复、身份丢失或备份来源未验证时，不提供自动tar覆盖/重置命令；须保留原卷并单独验证恢复方案，不能把宿主管理权限当Happy独立恢复证明。Docker镜像/卷快照并不自动撤销已经泄露的秘密。

## 实际范围与验证边界

本候选包含精修四主题、六语言、分组导航、账号菜单及当前实际API。已有TCP/UDP、HTTP/HTTPS上游/WebSocket/静态站、日志、离线IP库、公开证书等子链路；DDNS仍是明确模拟供应商，AI是只读测试适配器，外部MCP未开放。未实现入口会说明，27模块仍0完整验收。

默认业务监听/目标仍为容器内部127.0.0.1；显式private-v1可在已批准的来源/目标CIDR与真实私网接口上启用，详见业务网络指南。容器回环不是宿主回环，管理口映射也不会自动发布业务。宿主127业务入口仅限已验的固定适配profile，不能改用host网络、特权或0.0.0.0绕过边界。部署Happy本身不等于M27受控Docker管理功能完成。

架构以[evidence/docker/README.md](evidence/docker/README.md)实测表为准，严格区分构建、模拟执行和原生执行。macOS/Windows/NAS/OpenWrt及其他平台仍在总体计划；Docker优先不删除它们。基础镜像锁定官方多架构摘要，升级应先核实公告/新摘要并跑构建与运行门禁；不把固定摘要当作永远无漏洞。

## 开发主线新增：短期前端 HTTPS/WSS（9aac86c）

当前源代码已验证完整的短期进程内提供方链路：先在“服务与访问”建立停止状态的HTTP业务规则并指定明确业务域名；在证书页导入覆盖域名的公开证书；回到“服务与访问”的“前端HTTPS”，选择共享监听/公开证书，通过原生文件选择器明确暂存配对PEM私钥，然后查看全部受影响规则、证书指纹、短期限制并批准。若规则仍停止，按普通配置审批启用后才接受业务连接。此处不是自动签发或系统信任设置。

私钥文件上限4096字节，本阶段接受未加密的PKCS8/PKCS1/SEC1及Ed25519、P256/P384或RSA2048–4096；文件选择本身不会发送，点击暂存才验证配对。仅在HTTPS或本机安全上下文中提供该入口；不要为远程导入将管理面直接开放公网或关闭安全检查。证书/域名/文件错误应修正后重新暂存，不能通过忽略证书校验来冒充部署有效。

密钥仅AES256GCM密封暂存于当前Happy进程，暂存/审批2分钟；批准后只在证书效期与本进程内有效，不写入数据卷。容器重启、重建或密钥不可用时，已持久化的HTTPS要求保持锁定，**不恢复明文监听**；管理员重新登录并明确导入/批准后才恢复。停止HTTPS关闭该监听全部规则连接；额外“销毁缓存”只清当前进程密钥副本，不删除原文件。换证先验证候选，失败保留已确认旧策略；票据恢复已关闭，新连接需核验现行材料。

首次批准将主状态升级为Schema4，旧二进制必须拒绝该格式，不能靠删掉TLS字段/标记来降级启动。跨版本回退须先保留原卷，验证兼容备份/版本及恢复授权，不能自动覆盖身份或解除加密要求。生产持久密钥托管/解锁/备份恢复、SNI多证书与显式HTTP+HTTPS同端口等仍未完成。

9aac86c完整干净源码的ARM64镜像与内部隔离网络HTTPS/WSS、来源拒绝、停用/重启锁定/重新导入已实跑；不代表公网、原生x86/NAS或新增宿主TLS端口已验收。本轮无新增下载包/公开镜像，历史v4物料不变。最新证据见[evidence/m02-frontend-tls](evidence/m02-frontend-tls/README.md)。上文旧轮次OS43High报告不是本轮b5c31075镜像的重新扫描；当前未宣称OS风险清零。

### Current M02 wildcard/schema compatibility boundary

The current source supports approved single-label `*.example.test` rules and explicit exact/wildcard SNI sets, with same-port HTTP/HTTPS and selected expression-specific allow/redirect policy. This supersedes older paragraphs saying SNI/mixed transport are unimplemented; the full M02 module and persistent production custody remain partial. Only one child label matches, never apex/deep names; exact rules reserve their host even stopped/path-missing. A wildcard SAN must cover the complete expression, concrete SNI and Host must agree, and plaintext permission does not inherit from a wildcard to an exact rule. Changing a match shape on a wildcard listener cancels its old requests/WS/WSS; review and cancel first when appropriate.

Saving a wildcard upgrades data and snapshots to Schema8. Older binaries cannot read it: keep a compatible backup before upgrade, and do not delete fields/identity markers or rewrite the schema number to force rollback. Short-term protected material is process-local; restart remains locked and needs fresh authorized pairing/approval. No synthetic test certificate or test trust root is a production certificate or a recommended persistent secret. No production trust/ACME/public exposure/device installation qualification is implied.

### Approved backend hostname boundary (M02 / Schema9)

Opt into backend DNS on an HTTP proxy rule, enter fixed hostname:port and an explicit IPv4 UDP DNS resolver. Enrolled full administrator required, including removal; loopback defaults remain. Service preview queries that resolver but does not make a backend TCP connection. Review the server-observed complete IPv4 set, resolver, port/scheme and existing target CIDR before approval. TLS verifies the original target name; identity override is refused. Empty AAAA needs supported valid SOA/TTL proof. Current IPv6/mapped/mixed/CNAME/truncation and public targets remain explicitly unsupported, not silently filtered or resolved through container/OS DNS.

Changed/failed answers revoke old requests/WS/WSS and require explicit business stop/fresh approval; unlocking frontend TLS does not heal or reauthorize DNS. Stop still works when DNS is down. Runtime same-set TTL renewal is allowed; unresolved persisted service jobs stay closed after restart, while confirmed persisted success may resume only after fresh same-set verification. Frontend RAM key restart lock remains independent. This is verified only on own Mac loopback and isolated LinuxARM64 container, not native NAS/router/Windows or public deployment.

First DNS save requires Schema9, including retained snapshots. Preserve compatible backup before upgrade; older binaries refuse9. Do not delete DNS fields, identity markers or rewrite the schema to force downgrade. No new mount, privileged mode, host networking, Docker socket or real secret is required by this feature.

## 内部M02 CNAME/TCP资格（未外发新包）

91bf248干净完整源码ARM64镜像6f102e4…的自建内部DNS/HTTPS/WSS和既有M02生命周期通过；DNS专项验证别名同IP改变撤销、同服务器TCP、分步链与重启新址拒绝。管理面只127发布；旧M02回归按既有显式127业务适配器，无公网/防火墙/真实DNS变更。含当前/历史别名链使用Schema10，直接DNS仍9；旧9拒10、兼容备份回滚，不手工降级。无需新挂载/常驻Node/cgo。IPv6和原生设备资格待，不将43High历史OS告警算新镜像扫描，也不称清零。用户暂不需要物料，本轮仅内部源代码和证据。
