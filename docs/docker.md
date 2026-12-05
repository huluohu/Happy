# Happy / 大喜 Docker 开发预览

**2026-12-02 验收更新：** [Linux x86-64 离线 Compose 候选](evidence/docker-engine28-compose-lifecycle.md)已在隔离环境的真实 Docker Engine 28.5.2 上跑通首装、升级与冷恢复。只覆盖默认部署路径，未取得客户网络、NAS 或 Happy 整体验收。下文旧版证据是历史记录。

这是当前已实现功能的可部署预览，不是27模块完整版。包内提供完整源码、Dockerfile、docker-compose.yml和锁文件；使用本地构建，**没有已发布的Happy镜像地址**。macOS、Windows、Linux原生及其他设备计划和原有CI矩阵继续保留。Logo候选A/B/C仍待选择，此包沿当前可用资源，不代表正式定标。

## 当前私有试用镜像交付准备（2026-11-17，尚未执行）

当前新增的只是CI成功尾部交付链：原checks和Docker生命周期门禁全部成功后，才按构建时记录的不可变image ID导出`happy-docker-check:amd64`，核对linux/amd64、源码仓库/完整revision标签及导出前后ID。只保存原始镜像，不使用container export或运行后commit，不带卷、身份、密码、测试policy或测试工作目录。固定产物为`happy-image.tar`、`manifest.json`、`SHA256SUMS`、`LOAD.md`；清单绑定完整源码revision、镜像ID、平台、归档SHA256及CI run/attempt。

官方固定commit的upload-artifact只保留上述四个显式文件1天，不覆盖旧artifact、不收隐藏文件，缺文件报错；名称含revision/run/attempt。此为仓库/Actions权限下的短期下载产物，不是registry或公开发行，也不是加密备份。访问权限、存储费用/配额须由仓库所有者确认，成功后需及时下载。

**此工作区没有Docker Engine；本轮只有无引擎命令合同、失败清理和workflow静态回归，尚未执行CI、镜像构建/导出/下载/加载。** 既有完整Go测试仍未获当前版本通过资格，tiny-window EOF未解决；针对性通过不能替代全套门禁。本节以下ARM64/AMD64实跑、扫描和镜像导出超时等叙述均为所注明旧源码的历史证据，不代表当前源码或未来artifact已验收。没有当前可下载镜像或新包，不能把fake Docker测试算作真实Docker验收；原生x86/NAS、目标卷/cgroup及真实账号GUI资格仍待验证。

授权CI实际成功并取得产物后，按`LOAD.md`操作：先将manifest源码revision和run URL与可信CI核对，再检查`SHA256SUMS`全部通过，才`docker image load`，并核不可变image ID。哈希只证明完整性，不证明发布者身份。加载按ID保存的镜像可能没有tag，须明确tag为`happy-private:trial`，再次核ID，并在**同revision完整源码**中用只引用该tag、`pull_policy: never`、`platform: linux/amd64`的Compose override执行`up -d --no-build --wait`，不得意外重建或拉取其他镜像。按LOAD设置`COMPOSE_FILE=docker-compose.yml:trial-image.yml`，后续初始化/停止/重启的每次Compose调用都须沿用此override；新终端需重新设置。默认仍只发布宿主127.0.0.1管理口，不启用可选业务入口profile。

镜像不是已登记实例。真实首次管理员初始化仍须遵循下文流程：用户自行在本地准备0600的`owner-input.json`及合法来源的`password-policy.json`，显式确认本次plan；不提供正式默认密码，不将测试小列表或bootstrap令牌当正式账号。保留已有卷和schema/身份标记，不能删卷重置绕过。其他平台与27模块范围不因本链而完成或删除。

## 历史轮次版本与验收边界

本轮新增按服务批准的可选私网IPv4业务入口；默认Compose仍只发布宿主127.0.0.1管理口，原Compose文件不变。按需使用[业务网络指南](business-network.md)和docker-compose.network-demo.yml，后者是隔离内部网络示例，不会自动开放宿主业务端口。用户显式配置来源/目标网段及批准后才启动监听，不包含公网DNS/真实凭据/主机网络修改。

Dockerfile运行底座升级到锁定官方Debian13，修复构建期minimatch并兼容迁移ESLint10。ARM64完整归档解压源码构建、真实初始化/登录、持久化、TCP/HTTP/UDP及管理隔离已测。当前 ARM64 私网 HTTPS/WebSocket 组合已实测。新版AMD64已使用原锁定索引的已核验平台子manifest跨构建，并在ARM宿主模拟运行合成初始化/持久化/私网TLS/WS；本机classic镜像库存储索引冲突的等价子manifest测试限制见evidence/private-secure/README.md，不宣称原样索引跨架构构建或原生x86/NAS已验。可选[受限宿主入口profile](loopback-ingress.md)现已完成ARM64宿主127正向TCP/HTTP→验证HTTPS/WebSocket、拒绝/停用/重启实测；使用完整新版源码和显式三文件profile。该新适配器尚未做AMD64本地端到端或原生NAS验收，普通直接映射的旧负向探针不算此新功能证据。77前端测试和Docker Node24普通构建通过。

新镜像OS包rootfs扫描仍有164项（Critical0/High43/Medium60/Low60/Unknown1），不是镜像配置/归档扫描；完整npm审计0仅指npm范围。无无漏洞或正式发布承诺，详情见[evidence/business-network/risk-review.md](evidence/business-network/risk-review.md)。镜像tar导出在本机引擎超时，本包提供完整源码本地build，不包含预构建tar或已发布镜像。

本机另有3个旧隔离测试peer未确认可删除；不包含在源码包、默认Compose和新成功验收资源内。没有重启OrbStack或停止既有MySQL/Redis。其他平台、四主题六语言和27模块最终范围均保留；当前27模块完整验收0项。

QNAP Container Station 3 的独立导入候选见 [NAS 安装与验收指南](nas-qnap-compose.md)。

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

### 用已验证的本地镜像做 Compose 首装

如已将可信的 Happy 镜像加载到同一台 Docker 主机，可以按完整镜像 ID 首装，
不构建、不拉取、不接管已有实例。先确认 Docker 上下文、镜像来源和架构，
选择未使用的 Compose 项目名与回环端口：

```sh
python3 docker/install-local.py --project "$PROJECT" --port 16666 --image "$IMAGE_ID"
# 核对计划后，在同一条命令追加 --apply
```

不加 `--apply` 只核对计划。执行时只建一个新的 `happy_data` 命名卷，核对
卷归属、镜像与回环端口之后才启动。现有项目、卷或同名覆盖文件都不会被接管
或覆盖。失败会保留过程生成的文件和 Docker 资源以便核对，不会自动清理。
`install_container_ready` 表示容器健康，不代表正式管理员已登记或登录。

若程序核对新容器后、首次启动时中断，保留该项目的
`docker-install.local-$PROJECT.json` 和镜像覆盖文件。仅当安装助手已保存启动回执时，
可在原主机使用相同项目、端口和镜像 ID 恢复启动：

```sh
python3 docker/install-local.py --project "$PROJECT" --port 16666 --image "$IMAGE_ID" --resume-start
# 核对回执中的容器完整 ID；确需继续时追加 --apply
```

预览不改资源。执行只允许启动该已核验、仍处于 `created` 状态的容器；若它已经运行，
只复验健康，不重启。不会新建容器和卷，不覆盖任何文件。镜像、回执、卷属主、挂载、
回环端口不符，或另有容器占用卷时会拒绝；不能用来接管已有部署。若早于回执保存就中断、
容器已退出或启动不健康，先保留资源核对，不盲重试。此路径还不证明管理员登录。

后续使用同一个项目名、端口和工具保存在项目目录的镜像覆盖文件，再按下文
完成管理员登记：

```sh
export COMPOSE_PROJECT_NAME="$PROJECT" HAPPY_PORT=16666 COMPOSE_DISABLE_ENV_FILE=1
export COMPOSE_FILE="docker-compose.yml:docker-compose.local-$PROJECT.yml"
```

保留覆盖文件，避免后续 Compose 重建时回到默认构建配置。安装助手已通过
实际 Compose 配置解析及模拟 Engine 流程，首次安装和登录仍需在真实引擎验证。

### 核对首装管理员登记状态

使用包含 `owner-enrollment-status` 的同版本镜像时，可从原宿主重用安装回执，
核对仍在运行的原容器，无需读取持久卷文件、提供密码或查看引导令牌：

```sh
python3 docker/install-local.py --project "$PROJECT" --port 16666 --image "$IMAGE_ID" --check-owner-status
```

- `owner_enrollment_required`：仍在本机引导模式，按下一节登记正式管理员。
- `owner_enrolled_login_not_checked`：正在使用正式账号模式；仍须用自己的账号实际登录。
- `owner_recovery_required`：实例报告恢复模式；保留数据和回执，不要当作空卷重跑登记。

该命令不启动、重启、重建容器或修改卷；不与 `--apply` 或 `--resume-start` 同时使用。
凭据和登录响应均不读取；在原容器内通过回环检查公开登录模式，不保存回传的登录意图
cookie。容器、镜像、卷和端口不匹配、未健康运行或旧镜像不支持探针时拒绝，不输出
推测状态。此结果不能替代真实管理员登录、升级或恢复验收。

### 首装完成后验证管理员能登录

完成下节登记、临时的 Compose 登记容器已退出且原服务已恢复健康后，在安装助手记录的
同一容器上验证新管理员。启动原容器用 `docker compose start happy`，不要为这一步
重建容器。镜像需支持 `owner-login-check`：

```sh
python3 docker/install-local.py --project "$PROJECT" --port 16666 --image "$IMAGE_ID" --check-owner-login
```

仅支持原宿主本地 Unix Docker socket；先无凭据核对安装回执、容器、镜像、数据卷、
回环端口、健康和已登记状态，再通过控制终端输入管理员账号与不回显的密码。凭据仅经
标准输入送入该容器；程序登录，验证完整管理员身份，退出并确认本次会话失效。输入前、
发送前和返回后核对同一启动时间。若容器重启、已有其他容器挂载同一卷、凭据错误或不
能确认退出，则不报成功，不自动重试。不要并发更换同一部署。此检查不创建账号、
不重启、不验升级或恢复，也不代表浏览器已登录。

## 首次管理员初始化

这是对**空白或有效未登记schema2实例**的本地首次登记，不是忘记密码恢复。已有账号、损坏状态、待定事务或旧schema1会拒绝；不要删除卷、身份标记或日志来绕过。

### 可选：不创建密码输入文件的本地终端登记

准备下述合法来源的私有 `password-policy.json` 并停止服务后，可使用：

```sh
docker compose run --rm --no-deps -it happy -data /var/lib/happy -identity-action initialize-interactive -password-policy /var/lib/happy/password-policy.json
```

此模式只从控制终端 `/dev/tty` 读取用户名、显示名及两次不回显的密码，不创建 `owner-input.json`，也不接受 `-identity-input`（包括空值）或额外运行参数。原生同样可用 `happy -data DATADIR -identity-action initialize-interactive -password-policy POLICYJSON`。输入阶段总限时三分钟；按提示逐项输入，不一次粘贴多行。每个字段会丢弃排队输入，避免残留密码被当作批准或返回 shell。

随后仍须核对公开计划、输入本次完整 plan ID 才真正登记。密码不写入参数、环境或公开结果；内存清理不保证物理擦除。EOF、超长、密码不一致、终端操作/恢复失败或取消均停止。INT/TERM/HUP/QUIT/TSTP 走取消和终端恢复，不能防止 SIGKILL/SIGSTOP 或终端物理断开。已登记、pending 或不可信状态不能用此方式重置；recover/resume 仍不可用。此入口不自动启动监听、复制密码策略或绕过保管检查。当前 Docker 命令仍需真实 Engine 验收；本地 PTY 资格不能代替容器。

### 保留的私有 JSON 输入文件方式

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

维护窗口前可先运行 `sh docker/cold-backup.sh --check`。它只读核对当前项目、
完整容器 ID、卷是否独占及启停状态，不停止服务、不创建归档。核对输出的项目和容器，
再在维护窗口运行正式备份。若要固定检查时记录的实例，正式备份可加环境变量
`HAPPY_BACKUP_EXPECT_CONTAINER`，值为该完整容器 ID；实例更换则拒绝。预检不创建
备份，也不保留对卷的占用，正式备份仍会独立重查。

本地构建不依赖某个不存在的registry tag。升级前保留旧源码包和镜像，并停止业务写入：

```sh
docker image tag "$(docker compose images -q happy)" happy-local:before-upgrade
sh docker/cold-backup.sh
```

脚本要求当前项目恰有一个已启动过的既有Happy容器。先只读核对完整容器ID、不可变镜像ID、10001运行身份、Compose归属及唯一预期数据卷；当前目录/项目没有对应实例、多个实例、附加挂载或读取失败都会拒绝，不自动新建容器或空卷。若曾执行`down`删除容器，先找回并核实原部署方案，不要为了备份盲目启动另一实例。

脚本停止捕获的确切容器ID，并再次核对身份和停止状态；备份使用该容器的`--volumes-from ID:ro`，而非重新解析Compose卷名。仅使用已存在的同一镜像、禁止pull、无网络、非root和只读卷。容器在导出前被删除会失败，不按名称新建卷。只允许默认无来源的非持久 `/tmp` 内存文件系统；额外的数据卷、宿主挂载或其他挂载会被拒绝。停止前后及导出后核对原StartedAt和状态，发现重启或身份变化则丢弃本次输出；归档验证和同步结束后还会再核对一次。

脚本在停机前、停机后、归档后和最终校验后核对卷是否只被这个容器使用。它检查 Docker 当前记录的运行中和已停止容器；同名卷、其他容器通过宿主挂载指向同一目录或其父／子目录、源挂载路径变化、容器清单无法完整核对，都会拒绝。当前最多检查 256 个容器；某类挂载无法核对时也会拒绝。若在停机后拒绝，只清理本次未完成的归档，不触碰旧备份，也不会自动重启服务。该检查以 Docker 当前可见的挂载为准，不能监控宿主上的写入，不能发现两个检查之间瞬时出现又消失的挂载，不能替代停写和排他维护窗口。

脚本需要 Linux、Python 3 和 `sha256sum`。成功前会检查压缩包能否被冷恢复工具识别，并要求存在普通文件 `state.json`；损坏、缺少状态文件或超出下述归档格式范围会失败。成功前同步归档文件、备份目录及其上级目录；任一步无法确认落盘都不打印成功。成功以唯一新文件名、0600 权限保存 tar.gz 内容，并打印 SHA-256；请将摘要与归档分开保管。失败只清除本次未完成输出，不覆盖旧备份；失败时不要继续升级。停止失败或结果不确定时不能假设服务已停止，须先核对实际状态；默认模式在停止确认后不会自动重启。脚本针对当前Compose项目，不能判断你是否选错了另一个真实部署；执行前须核对目录及项目名。整个备份期间不要并发重启、重建或修改该项目/卷；这些检查不是针对拥有Docker管理权限的恶意并发操作者的原子快照。当前只有真实shell与合成Docker CLI的编排回归，真实Docker冷备份/恢复验收仍未完成。

只做维护备份、不紧接着升级时，可以显式运行：

```sh
sh docker/cold-backup.sh --resume-after-backup
```

该模式需要 `timeout`。它只接受起初正在运行且健康的实例；先按常规流程停写、备份、校验并落盘，再启动原来的完整容器 ID，不创建容器、不换镜像或卷。确认原容器进入新的启动代次且 Docker 报告健康后才返回成功。如果归档验证失败则不启动；如果启动或健康无法确认，脚本返回非零，但已验证的归档和 SHA-256 会保留并输出。此时先用 `docker compose ps` 核对实际状态，不要把脚本失败当成服务已停止，也不要盲目重试。Docker 健康只检查管理端就绪，不代表业务流量已恢复。升级前仍使用默认命令，让原服务保持停止。

如果在创建冷备份时已通过可信流程计算 SHA-256，并将摘要与备份分开保存在受信的离线记录中，可以在 Linux 用 Python 3 核对后来保留的文件。用脚本实际输出的归档文件名（无需添加扩展名），并提供原先独立保存的 64 位十六进制摘要：

```sh
python3 docker/verify-cold-backup.py ./backup/happy-volume.ABC123 --sha256 "$EXPECTED_SHA256"
```

核对程序只能读取明确选择、当前用户所有、权限为 0400 或 0600、1 字节至 16 GiB 的普通文件，拒绝带符号链接或 `..` 的路径。它不接触 Docker，也不解包或读取归档中的条目。退出码 0 为压缩文件的字节与预期摘要一致，1 为不一致，2 为无法验证或参数无效。摘要须在文件复制前从可信来源记录（例如在创建完成且原件仍受信时用 `sha256sum` 计算）；不要对待验证副本重新计算摘要后把它当预期值。这只核对字节完整性，不证明来源、归档格式、应用数据完整性或可恢复性。

如果还要在升级前检查这份副本是否可识别为当前 Happy 冷备份归档，可在同一命令末尾加上 `--inspect-layout`。仍须先使用原先独立保存的 SHA-256；只有匹配才读取同一个已打开文件的归档结构：

```sh
python3 docker/verify-cold-backup.py ./backup/happy-volume.ABC123 --sha256 "$EXPECTED_SHA256" --inspect-layout
```

退出码 0 和 `backup_layout_inspected` 仅表示受支持的归档结构已读完。结果只列出普通文件／目录数量（不含归档根）以及根目录中状态文件、身份标记和待处理日志项是存在、缺失或不是普通文件；既不输出文件名清单或内容，也不验证状态、凭据、标记内容、历史一致性或附属对象。退出码 1 仍表示摘要不一致；2 表示无法验证、结构损坏或超出可识别范围。本模式限制为单段 gzip、最多 1 GiB 解压数据、16384 个成员、32 层普通目录，仅识别所支持的 GNU/USTAR 常规文件和目录（不解释扩展头、长文件名、链接或特殊文件）；超范围不代表已损坏。不会解包、写文件、启动 Docker、检查当前数据卷或执行恢复，不能据此判定归档可恢复、来源可信或兼容某版本。

需要先将已验证冷备份恢复到一个全新的 Linux 私有目录，可用[冷备份离线恢复](docker-cold-restore-stage.md)。这一步不接触 Docker 数据卷；不要直接覆盖线上卷。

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

### 默认 Compose 项目：固定本地镜像升级

如果已经在同一台 Docker 主机上准备好可信候选镜像，可以用仓库的
`docker/upgrade-local.py` 先核对再升级。它只支持未改动的默认 Compose
项目、标准命名卷和宿主回环管理口；不适用于 NAS、恢复实例、可选业务入口
或自定义挂载。需要 Linux、Python 3、`sha256sum`，以及支持 `!reset` 的 Docker Compose v2。先核实当前 Docker 上下文，
候选的来源、架构和完整镜像 ID；不要把未经信任的镜像交给已有数据卷。
保持同一 Compose 项目，确认没有其他进程并发写入、启动或改动该部署。

```sh
# PROJECT、SOURCE_ID、CANDIDATE_ID 必须来自你已核实的这台主机。
# SOURCE_ID 为正在运行且健康的完整容器 ID；CANDIDATE_ID 为 sha256:…。
python3 docker/upgrade-local.py --project "$PROJECT" --port 16666 \
  --source-container "$SOURCE_ID" --image "$CANDIDATE_ID"
```

不加 `--apply` 只核对现有容器、命名卷、候选镜像和 Compose 配置，不停服务。
升级前会检查运行中及已停止容器的挂载；其他容器引用同名卷，或挂载该数据目录、
其上级或子目录时拒绝继续。备份后、替换容器启动前和健康检查后会再核对；如果已
启动后才检测到冲突，不更新镜像固定文件、不发升级回执，也不会擅自停容器或回滚。
Docker 的挂载记录不能识别宿主机直接访问或路径别名，也不能锁住并发的外部操作。
确认实际项目、停机窗口和镜像 ID 后，给同一条命令加 `--apply`。工具先停止
指定容器并完成冷备份。替换容器之前，工具重新读取磁盘上的私有归档，
核对 SHA-256、文件身份和 `state.json` 是否都符合预期，验真后输出路径和摘要。
归档异常时不会创建或启动替换容器。原容器可能已停，请核对现场后再处理。
若希望在这一步拒绝升级后恢复原服务，可明确同时使用 `--apply` 和
`--restart-source-on-backup-refusal`。仅当原容器已停，且容器 ID、镜像、数据卷与
回环管理口仍匹配、数据卷仍未被其他容器挂载时，才按原容器 ID 尝试启动并检查健康状态。即使原容器恢复健康，
升级命令仍以失败退出。请用原管理员重新登录确认；此选项不适用于重建已经开始、
备份组件本身中断或容器身份改变的情况。
只有这一步通过后，才以**本地不可变镜像 ID**
创建替换容器，既不拉取也不构建。原命名卷按外部现有卷引用，禁止自动补建
空卷。核实新容器仍为同一卷及同一回环端口后才启动。随后直接检查 Docker
报告的健康状态，不依赖 Compose 的 `start --wait` 选项。

如果升级在替换容器创建后、首次启动前中断，且已经输出
`upgrade_created_receipt_saved`，先核对本机仍选中该完整容器 ID，再用原参数继续：

```sh
python3 docker/upgrade-local.py --project "$PROJECT" --port 16666 \
  --source-container "$SOURCE_ID" --image "$CANDIDATE_ID" --resume-created "$TARGET_ID"
```

继续时重新核验私有创建回执、冷备份的 SHA-256、原镜像固定文件、容器、卷及回环端口。
只会按完整 ID 启动原先创建且仍处于 `created` 的容器，不会重新备份、重新创建或回滚。
同一份回执不会同时运行两次。回执不存在（例如刚创建即中断）、容器已启动或检查失败
时不要直接重跑 `--apply`，先检查现场。此步骤不代替管理员登录及业务配置验收。

如果替换容器已在运行且健康、只有收尾回执没落盘，不用再次启动。核对当前 Docker
上下文与完整容器 ID，再读取该实例的精确启动时间：

```sh
STARTED_AT="$(docker container inspect --format '{{.State.StartedAt}}' "$TARGET_ID")"
python3 docker/upgrade-local.py --project "$PROJECT" --port 16666 \
  --source-container "$SOURCE_ID" --image "$CANDIDATE_ID" \
  --finalize-running "$TARGET_ID" --expect-started-at "$STARTED_AT"
```

仍须有可信的创建回执和原冷备份。收尾只接受当前健康且启动时间匹配的同一容器；
不启动、不停止、不重建，也不登录。若先前只写好了正确的镜像固定文件，会保留它；
不会覆盖其他改动过的配置。它核对的是此次观察到的运行状态，不能证明中断期间没有发生重启。
若匹配失败或已有最终回执，工具拒绝续跑，先核对现状，不要删除回执重试。

`upgrade_container_ready` 只表示容器运行、健康和卷身份已核实，不代表已登录。
升级工具会在输出该结果前保存一份权限为 `0600` 的回执。两版镜像均须可信；如候选
镜像包含 `owner-login-check`，可以在原宿主用原管理员凭据做一次登录和退出验证：

```sh
# TARGET_ID 是上述升级输出所列的新容器完整 ID，不是 SOURCE_ID。
python3 docker/upgrade-local.py --project "$PROJECT" --port 16666 \
  --source-container "$SOURCE_ID" --image "$CANDIDATE_ID" --check-owner-login "$TARGET_ID"
```

核验限定同一台主机的本地 Unix Docker socket。核对回执、容器、镜像、原数据卷、
回环端口和本次启动时间，确认已登记后才通过控制终端输入密码，密码不回显。
默认只验证原凭据能以完整管理员身份登录并退出。要同时核对一条既有 TCP 转发配置，
升级前单独记录该规则的 `kind`（`tcp`）、`name`、`listen`、`target` 和布尔值 `enabled`，
将 JSON 保存为当前操作者所有的私有文件（`0600`），再给上面的命令加
`--expect-tcp-rule /private/before-upgrade-tcp-rule.json`。不要从升级后的实例制作对照。
它只读回配置，不启用规则也不发送转发流量。无论是否核对规则，都不会重启、重新升级或恢复备份。
升级后的容器被替换或重启、回执或规则不匹配，或无法确认登录退出时，不会报成功。
其余业务配置和实际转发须另行验收。失败后保留备份和卷，先核对实际状态；除上述明确启用的原容器
恢复外，不自动重试、回滚、启动旧镜像或覆盖数据。把旧镜像和归档保留到升级与恢复验收结束。

若项目由 `docker/install-local.py` 安装，升级工具会核对已有的
`docker-compose.local-$PROJECT.yml` 是否为原镜像的安装器配置。在替换容器
健康后才更新该文件，输出 `upgrade_override_saved`；归档拒绝或替换不健康时
不更新。后续重建继续显式使用安装时的两个 Compose 文件、同一项目名和端口。
若操作在替换期间中断，容器和配置文件可能处于不同版本。先核对实际运行镜像、
冷备份和配置文件，再考虑重建；不要拿旧配置直接运行 `up`。不要并行编辑配置
或操作 Compose。非安装器管理的项目不会新建覆盖文件，必须自行保存新版的完整
镜像 ID 覆盖配置（`pull_policy: never`）。单纯 `restart` 不换镜像。
回归使用模拟 Docker 生命周期与实际 Compose 配置解析；首次实际使用前仍需在
同类型独立引擎上演练升级和恢复，不能把这两项当作 Docker Engine 验收。

### 启动独立恢复副本（不接管原项目）

宿主机需要 Python 3 和 GNU tar（用 `tar --version` 核对）；BusyBox tar 不支持
写入新卷步骤所需的 `--format=gnu`。先补齐再开始，不要把未验证的恢复卷启动为实例。

先按可信 SHA-256 用 `docker/restore-cold-volume.py` 校验备份，并写入一个新的
`happy-restore-…` 命名卷。保留原卷和备份；不要编辑还原卷或将它挂到别处。
确认原容器完整 ID、原卷名、已加载的镜像 ID 和一个未使用的本机端口后，先预览：

```sh
python3 docker/start-restored-local.py --source-container "$SOURCE_ID" \
  --source-volume "$SOURCE_VOLUME" --restore-volume "$RESTORE_VOLUME" \
  --image "$RESTORE_IMAGE_ID" --project "$FRESH_PROJECT" --port "$RESTORE_PORT"
```

只在预览与预期一致时给同一条命令加 `--apply`。工具不操作原容器，不拉取或构建，
只在不同项目用已校验的回环端口启动一个容器；发现恢复卷已被其他容器挂载、
实际挂载与预期不同、或健康检查未通过时拒绝成功。预览、创建后和开始运行后都会
核对 Docker 可见的挂载。恢复卷与原卷目录不得包含彼此；有容器通过宿主目录或另一个
卷挂到恢复目录、它的父目录或子目录，也会拒绝。此检查不能识别 Docker 未呈现的
宿主路径别名或宿主进程写入。主机操作需独占，
请不要并发修改项目、镜像或卷。

建议在预览和应用时都加 `--archive "$COLD_ARCHIVE" --sha256 "$TRUSTED_SHA256"`。
预览校验私有归档本身；应用在启动前从目标卷只读导出清单和逐文件摘要，对照已知归档。
如果文件字节、大小、路径或私有权限不一致，保留恢复卷和备份，不启动实例。
核对成功时输出 `restore_prestart_archive_bytes_verified`。这不读取原容器数据，不会
联网或往恢复卷写入；核对期间需独占该恢复卷，不能阻止主机外部程序事后修改。
省略两个参数仍可按旧流程启动，但该次启动不重新核对归档内容。

若首次启动中断，保留备份、两个卷和项目目录中的私有回执
`docker-restore-start.local-$FRESH_PROJECT.json`。回执只在恢复容器已创建、
挂载核对通过后才写入；可以用同一条命令加 `--resume-start` 预览：

```sh
python3 docker/start-restored-local.py --source-container "$SOURCE_ID" \
  --source-volume "$SOURCE_VOLUME" --restore-volume "$RESTORE_VOLUME" \
  --image "$RESTORE_IMAGE_ID" --project "$FRESH_PROJECT" --port "$RESTORE_PORT" \
  --resume-start
```

核对预览后再加 `--apply`。它只继续启动回执记录的那个未启动容器；
若回执已绑定归档摘要，恢复启动和检查登记都须传入原归档参数；仍未启动时重新读回核对。
若该容器已经运行，只复验健康、不重启，也不将运行后变化的数据与冷归档强行比较。配置、镜像、源容器、恢复卷身份或挂载
发生变化，或目标已退出、存在其他卷使用者时拒绝。不会重建容器、覆盖归档或操作
源容器。缺回执或早于回执保存时中断，保留原资源人工核对，不重跑覆盖。

`restore_container_ready` 不代表原管理员登录成功；是否在本次启动前核对归档，以单独的核对回执为准。运行稳定后，
可在预览命令上仅加 `--check-owner-status`，确认副本仍识别已登记的账号。
镜像需包含 `owner-enrollment-status`。检查前后核对同一回执、镜像、恢复卷、
回环端口和容器启动时间；不做登记、登录、启动或重建，也不操作源容器。
该检查只有在输出 `owner_enrolled_login_not_checked` 时才返回成功；
`owner_enrollment_required` 或 `owner_recovery_required` 都表示应保留数据、
核对恢复来源，不要在副本上重新初始化。即使检查通过，仍须用原管理员账号
实际登录恢复副本，并确认恢复后的业务配置正确。

要验证原管理员能登录，可在恢复启动命令上改用 `--check-owner-login`（不加
`--apply` 或 `--resume-start`，回执如已绑定归档仍需传原归档参数）。请在运行本地
Docker 的那台机器上，从终端输入原管理员用户名和密码。密码不回显，不写入参数、
环境变量、日志或回执。只支持本机标准 Docker Unix socket 或本机标准 rootless socket，
不支持通过 `DOCKER_HOST`、`DOCKER_CONTEXT` 覆盖或远程 Docker。
它只在回执钉住的健康副本容器内尝试一次本地登录，验证未受限的管理员身份，
随后退出该测试会话并确认会话不再有效。若容器在检查期间重启、身份不符或无法确认退出，
不会输出成功。不操作源容器；不加其他参数时只核查登录。

若已从备份前另行保存一条预期 TCP 规则，可以附加
`--expect-tcp-rule=/path/to/known-tcp.json`。文件必须是当前操作者所有的 0600 普通文件，
不能是链接。内容例如：

```json
{"kind":"tcp","name":"intranet","listen":"127.0.0.1:18080","target":"127.0.0.1:18081","enabled":false}
```

检查只读回这条规则的名称、类型、监听、目标和启用状态，不会启用规则或尝试向目标转发。
规则缺失或不匹配时仍退出测试会话，但不会输出成功。成功只证明这条配置读回一致，
不是其他业务配置、网络连通或完整部署验收。
后续 Compose 操作显式沿用新项目名、端口、镜像和恢复卷，用
`-f docker-compose.yml -f docker-compose.restore.yml` 禁用任何默认镜像构建。
此路径的真实 Docker Engine 验收仍待完成。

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

### 默认 Compose 的验收入口

在已授权的测试主机上运行
`python3 scripts/check-docker-deployment.py --exact-default-compose`。它用当前源码的
`docker-compose.yml` 构建并启动一个全新、独立的测试项目，不加载镜像、网络或挂载覆盖文件。
它检查运行容器只有核心数据卷（`/tmp` 为非持久内存文件系统）、管理口仅监听本机，
并验证首次管理员登记、登录、配置读回和重建后保留数据。脚本只使用合成账号，并在结束时移除
该测试项目的资源。它不操作已有项目，也不把独立的预建卷恢复测试算作首次安装。

### 两个实际镜像之间的升级验收

在已授权的本机 Linux Docker 测试环境中，从两个干净且不同的 Happy 源码修订
各构建一个同架构镜像。各次在对应源码根目录执行下面的构建命令，将第一行镜像标签
分别设成 `happy-previous:local` 和 `happy-candidate:local`：

```sh
TAG=happy-previous:local
docker build --label "org.opencontainers.image.revision=$(git rev-parse HEAD)" -t "$TAG" .
```

由候选修订执行：

```sh
python3 -B scripts/check-docker-deployment.py \
  --upgrade-from-image happy-previous:local --image happy-candidate:local
```

脚本不开启公网端口、不拉取镜像，只操作新建的临时项目和该项目的数据卷。它要求
两个镜像 ID 与源码修订均不同，检查实际运行的旧、新镜像 ID，再验证已登记的管理员
可重新登录、原会话与初始化令牌无效、管理员确认过的禁用配置在同一个数据卷中保留。
该入口不证明从冷备份恢复、新设备兼容性或所有历史版本的升级。

验收实际交付的操作员入口时，增加 `--operator-upgrade`。这会在测试专用的
临时项目内先运行 `docker/upgrade-local.py` 预检，再运行其备份和应用步骤，
最后验证真实容器 ID、旧会话失效和原管理员重新登录。不会执行第二次覆盖升级。

如需同时验收从升级前的冷备份恢复，在上述命令追加 `--verify-cold-restore`。 和 `--operator-upgrade` 可同时使用。
它用正式冷备份脚本停止并备份测试实例，通过正式恢复工具校验并写入新卷，用
`docker/start-restored-local.py` 在不同 Compose 项目检查挂载并启动，然后验证原管理员重新登录、准确读回升级前数据，且旧会话
与初始化令牌无效。只有真实 Docker 输出这些成功证据才说明整条路径跑通。
