# M02 可关闭验收清单

## 最新串行检查点：M02 受控 IPv6 后端与 DNS · 2026-11-02

运行源码 aafa1f2；本轮仅 M02，其他模块暂停。旧乱序 CNAME Minor 已由真实乱序内联/跨报文唯一链专项闭合。原生 ::1 / 显式 fd00::/8 私网目标、IPv6解析器、纯AAAA与显式双栈、完整地址集绑定、确定性所选地址及原Host验证TLS贯通GUI预览/审批/启用/失败说明/停用恢复/重启锁定。连接失败不自动换族；集合或别名变化撤销，映射/作用域/链路本地/特殊及未批准地址拒绝。IPv6仅本轮后端，前端监听/来源管理面仍IPv4；更广IPv6配置仍在完整M02范围，未假称完成。

一轮独审发现 pending DNS/TCP/TLS 预检可在取消后继续网络活动，已用有界可取消上下文及关闭等待修复；退出/身份配置/TLS版本撤权均取消未提交预检，既有已提交业务不回滚。完整配置或历史含IPv6需Schema11，旧4..10兼容；旧73136f4读取器实测拒绝11，必须兼容备份回滚，不能删字段降级。

最终运行源码的真实浏览器IPv6+IPv4两流程、24主题语言组合/窄屏、干净源码ARM64镜像 `6f3c649957f8a690fe3ac0c42b378881b492090ff25970400b747abfb211e821` 的ULA IPv6专项、IPv4 DNS及旧M02容器全流程通过，自有资源已清理。离线18+2编译仅编译资格；Go公告0可达/0导入包、另1未导入模块公告。npm外部依赖元数据提交因自动审批拒绝，本轮未执行，不冒称新扫描通过；历史OS43High未重扫。151前端测试与构建通过，664.02kB单块警告保留。最终完整格式/静态检查/race通过：core375.220s、server22.207s；strictUI自动审计0问题。详见本轮证据。

M02/M05仍部分；全27模块仍0完整/9部分/18计划。NAS/软路由等原生设备、其他OS真实运行、远端CI、独立语言/视觉/辅助技术及生产私钥托管/真实证书/公网均未资格验证。M04 stash和3旧peer、MySQL/Redis未动；不上传交付、不推送发布。下一步仅M02多目标/健康检查/显式故障策略完整流程，不跳模块。[本轮证据](evidence/m02-dns-ipv6/README.md)。


## 当前唯一主线：M02完整闭环（2026-11-01 23:54UTC用户纠正后）

其他模块停止新增开发，已有成果不删除。M04保全状态见[PAUSED-M04-2026-11-01.md](PAUSED-M04-2026-11-01.md)。此前并行排期、完成子功能后切模块、M03/M12等下一模块建议均作废。M05只处理M02实际需要的证书/私钥/TLS依赖；不单独扩张。当前M02仍部分实现，不由测试数量或局部通过升级为完整。

**完成定义**：M02功能矩阵所有必需行有真实产品代码、GUI/API完整用户流程、持久化/失败/恢复/权限/隔离验收和明确目标平台结果；参考中尚不明确的字段必须核实，不能凭空删去。生产部署或真实凭据未获批准，只限制对应真实动作，不阻止隔离环境实现/测试完整产品能力。依赖项或资格未闭合时诚实保留，不将占位接口算完成，不通过换模块回避。

顺序固定：完整字段/差距核对 → **受保护证书密钥与实际前端HTTPS/WSS链路** → 域名/目标/路由与完整跳转 → 业务认证/请求响应策略 → 静态站/文本/IP与邮件接口等Web类型 → M02所需日志/防护/导入导出及恢复 → 协议/容量/平台/六语四主题综合验收。每步完成后仍继续M02，串行审查与测试，不再分派并发实现。

第一步闭环目标：同一产品内完成证书材料登记/受保护私钥引用、解锁/锁定→监听级预览/批准→真实业务HTTPS和WSS→证书替换失败保旧→停用/重启与未知回执。沿用现有配对/事务/共享模型/内存TLS代码，但不能再把模型/内存握手当实际监听已完成。先明确并实现可配置的受保护材料提供方（默认未配置拒绝）；用短期合成材料、自建高位回环/隔离容器完成真协议和真GUI。真实用户材料、持续解锁因素、ACME账户/签发、系统信任/公网监听等，在具体动作发生前另行授权，不预配置、不读取用户秘密。完整缺口表及依赖见[m02-completion.md](m02-completion.md)。

## 当前完整差距矩阵

状态“部分”只指表中已测子范围。代码依据Spec/types.go、shared_http/proxy/upstream_tls/proxy_host/proxy_path/http_redirect/response_headers/cors/static_site/access_log及shared_tls_model/shared_tls_memory。参考为[官方Web说明](https://lucky666.cn/docs/modules/web/)本次实际重读；该页没有冻结build或全部专家字段，完整字段核验仍是开放项，不声称已获取参考程序全部界面。

| M02能力组 | 已实现/已有真实证据 | 缺失或未验 | 依赖与授权边界 |
|---|---|---|---|
| 配置与完整用户生命周期 | 创建/编辑/复制、预览取消、逐规则批准、幂等、停用/重启、未知原回执；共享规则隔离 | 删除/归档、完整导入导出/批量与兼容迁移、最终全字段矩阵 | 产品代码与隔离测试继续；不改真实配置 |
| 监听与网络 | Mac回环、Docker私网IPv4与宿主127受限入口、管理面隔离；显式精确域名同端口HTTP/WS+HTTPS/WSS已通过真实GUI及干净ARM64容器 | IPv6/双栈、监听类型/低位端口/显式发布全部组合、同端口按规则协议/重定向全部组合 | 同端口混合协议是参考要求，不能永久用“冲突拒绝”删掉；真实主机开放/防火墙另授权 |
| 前端TLS/WSS | Actual AES256GCM process-only source, strict pairing, shared HTTPS/WSS, all-rule typed approval/GUI, rotation/failed-candidate preservation/stop/restart lock. Real Mac workflow; exact SNI sets/Schema5 and explicit mixed-domain HTTP/WS+HTTPS/WSS/Schema6 plus exact-domain/path HTTP-to-HTTPS308/Schema7 complete approval, rotation, all unknown windows, expiry/tunnel closure and actual restart lock through GUI and clean-sourcee599474 ARM64 container passed | Persistent protected source/recovery, remaining multi-domain/deeper/expert fields, remaining upgrade/expert fields and production qualification | M05仅提供此依赖；合成临时材料/隔离高位监听可实施，真实私钥/持久解锁/CA签发/系统信任另授权 |
| 域名与路由 | 精确Host/端口、最长分段前缀、多规则共享与停用不回落；受限精确IDNA及单层通配原稿/规范审批/SNI/具体Host/跳转/旧配置闭环；精确域优先保留整域，停用/路径未中不回落，Schema8 | 剩余多域/深层通配专家语义与兼容、剩余IDNA专家兼容；剩余IPv6/混合族及严格子集以外DNS兼容、多目标选择/故障、默认规则全部语义 | 可在自建DNS/隔离对端实现；不改公网DNS |
| 上游与协议 | 固定HTTP/验证HTTPS、受限WS、来源/目标约束、可信转发头；新增指定DNS的IPv4地址集审批绑定/原名TLS/TTL-SOA/撤权/未知与重启受限闭环 | HTTP2/3与完整WS互通、协议/超时/连接池/大上传下载/压缩/流式参数；专家兼容开关 | 自建HTTP/HTTPS/WS/协议对端；不将忽略验证默认开启 |
| 重定向/跳转 | 固定目标五状态码、受控末尾路径、查询策略与管理目标保护 | 其余变量/条件/模板、HTML跳转、完整方法/错误页/环路语义 | 不把请求可控host变成无限制目标；无需真实外部请求验证 |
| 业务访问认证 | 管理账户/对象ACL不等于业务站点认证 | 多用户BasicAuth、路径包含排除、认证Cookie与上游Authorization共存、限速/会话/退出、第三方认证接入 | 假身份可全流程实现；不创建用户真实凭据。M07独立模块暂停，其未实现依赖必须显式保留 |
| 请求/响应/CORS | 固定公开响应头、受控精确Origin无凭据CORS、可读公开头名单及上游尾部保护 | 请求头定制/隐藏、路径条件、变量/多值、跨域凭据与专家字段/兼容语义 | 逐规则批准；敏感头不因功能对齐而任意泄漏 |
| 静态文件 | 受管快照、路径/符号链接边界、部分缓存/Range/停用恢复 | 完整参数、目录/首页/错误页/缓存条件、大站点/容量/跨平台文件系统验证 | 仅自建测试文件；真实目录导入需用户明确选择 |
| 文本/IP输出 | 独立IP库查询存在，不是Web文本服务 | 文本输出类型、请求/路径/域名/时间/IP变量、安全编码及库缺失错误 | M09已有只读能力可调用；不扩大该模块开发。STUN类变量缺真实依赖时不得冒充有效映射 |
| 邮件Web接口 | 未实现（此次重新核对发现此前M02清单漏记） | 请求校验/授权/异步结果/重试/防滥用/秘密保护/界面 | 本地合成SMTP对端可实现；真实SMTP凭据与真实邮件发送另授权 |
| 日志/过滤/防护 | M02真实访问元数据与审计、作用域/保留/轮转 | 业务诊断全部选项、IP/安全组/连续404及认证失败限制、WAF/相关Webhook等完整集成 | 只在M02使用既有依赖；其他模块暂停，未完成集成是未完成，真实外部通知另授权 |
| 证书自动化联动 | 无M02可用签发/续期/部署链 | M02需要的选证/更新失败保旧、ACME结果联动与续期部署回滚 | M05依赖限M02必需；本地合成ACME可做代码验收，真实账户/域名验证/持续权限另授权 |
| 整体体验和资格 | 四主题六语基础、Mac/ARM64隔离容器已测子集 | 全部功能错/空/忙/取消/未知/键盘/AX/长语言；AMD64原生/NAS/Windows/远端CI/性能耐久 | 交叉编译不能替代运行；OS43High/模块公告仍独立保留 |

**首个执行包状态**：实际短期源、Mac完整GUI/API、HTTPS/WSS、失败保旧/未知重登录/停用重启和精确9aac86c干净ARM64容器均验收通过，独审修复及全量门禁完成。详见[evidence/m02-frontend-tls](evidence/m02-frontend-tls/README.md)。仅此闭环关闭，M02仍部分，后续继续本模块SNI/多证书及显式混合监听等矩阵。

**首个执行包的验收出口**：可配置受保护提供方及公共元数据边界明确并有代码；真实回环HTTPS客户端验证主机/证书与加密HTTP，真实WSS消息；GUI从选证/锁定态到预览批准/运行/更新失败保旧/停用/重启；秘密不入公有状态/审批/日志/工具。使用合成材料的实际监听不是生产部署。此出口完成后进入本表下一组，仍不将M02标完整。

## 历史阶段记录（以下并行/跨模块建议已由上文取代）


以公开[Web服务功能说明](https://lucky666.cn/docs/modules/web/)、已读产品评审0.3与完整模块台账为依据。此清单是收敛任务包，不替代定制字段逐项对照；不能将本地子流程通过写成M02完整。当前已可实际使用Docker私网/宿主回环的单上游代理流程，不再以“还缺底层”为由否认它已可用。

| 可关闭任务包 | 当前状态与关闭条件 | 平台验收范围 |
|---|---|---|
| 单上游基本流程 | v4已交付：创建/预览/批准/实际HTTP80与验证HTTPS443/路径/WS/停用/重启/未知回执核实；每次改动保持回归 | ARM64 OrbStack/Docker29与Mac回环已测；新路径AMD64、原生x86/NAS等未资格 |
| 业务域名及路由 | **本轮已验证**精确域名+端口+路径及转发头子流程；同监听独立规则已实现并通过本机/ARM64隔离容器核心链路（精确Host、最长分段前缀、重复拒绝、停用503保留、不回落、各自审批/停用）；最终界面回执复测及已提交源码干净构建/完整烟测均通过。后续独立关闭多域/通配、多目标路由与定制字段对照 | Mac隔离回环与干净源码ARM64 Docker既有宿主127流程已测；其他平台分别实跑 |
| 重定向与URL跳转 | 固定目标子链路已实现：5状态码、URL与字面Target绑定、查询丢弃/保留、编码/凭据/正文/管理Cookie主机/已知环路保护、独立审批停用及真实GUI/客户端跟随；默认127管理拒绝同主机目标，私网已验。已验单个末尾受控路径变量、转义/8192上限、真实中文跟随/坏编码拒绝；待：其他模板变量、任意域名/HTML跳转和完整错误页/方法策略，不让变量选任意管理目标 | Mac隔离合成不同realm与干净ARM64 Docker私网/宿主127响应已验；原生select popup手工和外部平台另验 |
| 业务认证与请求策略 | **部分子能力已验**：受控固定公开响应头，保留头拒绝、单值替换、流式/尾部/压缩/101、独立审批/停用/重启和实际GUI；新增精确Origin的无凭据CORS、本地预检/方法/请求头/Vary/缓存/尾部接管/实际跨域浏览器与ARM64HTTP/HTTPS/重启已验；新增显式公开响应头读取名单、敏感/保留头拒绝和实际浏览器可读性/关闭恢复上游已验；完整BasicAuth/跨域凭据与其他Expose专家字段/IDNA/其他请求响应头等定制能力未完成，角色/对象权限及M07/M20接入各有明确流程；不以本次代理头规则替代 | 合成身份与策略先测；真实供应商接入另行授权 |
| 前端TLS与证书 | 未实现；依M05安全私钥/部署能力，监听TLS、证书选择/更新/失败保旧、同端口协议行为、HTTPS跳转与ACME联动分别验 | 先隔离证书与回环；公网签发/真实部署另验 |
| 静态站完整能力 | 已有受控快照/路径边界；补大站点/缓存/范围请求及完整定制参数对照，保留错误/停用/恢复 | Mac回环子集已测；文件系统/容器/NAS分别验 |
| 协议与运行容量 | WS已部分；IPv6/跨栈、业务低位监听/显式外部端口映射、HTTP2/3、超时/连接/大流量和性能可靠性目标按明确负载验，不用交叉编译替代 | Linux/macOS/Windows实际运行，原生NAS/路由设备另列硬件证据 |
| 日志、集成与交付 | 被动计数与审计已有；补Web访问日志、IP库/过滤/WAF/计划任务集成、完整导入导出/回滚/升级；最终字段矩阵与所有目标平台验收后才关闭M02 | CI保留多平台；OS风险/远端CI/生产资格单独记录 |

固定响应头子链路证据见evidence/response-headers；仅此受限子集，不代表完整header定制。精确Origin无凭据跨域子链路见evidence/cors。显式公开响应头读取子链路见evidence/cors-expose；IDNA/凭据/全CORS互操作仍待，先停止零碎拆分，按下列整块优先级推进；业务认证及剩余header字段另分阶段。继续字段核对，不再扩通用网络底层。依赖私钥/真实授权的TLS任务可并行规划，但生产提供方未配置仍拒绝，不能以等待凭据永久阻塞其余任务。所有27模块、其他部署平台与专家能力保持在最终范围。


## 后续按整块能力推进

| 顺序 | 任务包 | 可关闭条件与依赖边界 |
|---|---|---|
| P1 已验现有子集 | 现有M02能力合并验收 | 本轮实际综合流程已通过（evidence/m02-journey）：新建/多规则/Host路径/HTTPS上游/固定头/CORS读取/取消未知/故障修复/角色边界/真实重启/停用恢复；对照完整字段清单写清支持与差距，集中修交互/错误/性能问题，不再逐个增加CORS小开关。不能把该子集验收当M02全完成。 |
| P2 下一可执行 | M05→M02前端TLS与安全私钥链路 | 先定受保护私钥输入/存储/权限/备份/销毁/日志与模型隔离契约，再以隔离合成证书验证监听TLS、证书选择/更新失败保旧/停用恢复；真实账户、ACME签发、信任库和生产部署仍须对应授权，不靠明文硬编码默认。 |
| P3 | Happy账号剩余安全与体验闭环 | 维护已有登录/角色/范围/会话/初始化成果；集中核验迁移、损坏恢复/认证备份与独立可信恢复证明，生产提供方未配置继续fail-closed；新凭据GUI人工提交、语言/AX/平台等缺口单列，不因目录/TTY持有而允许接管，也不让等待人工步骤阻断其他模块。 |
| P4 | M02剩余业务能力成组实现 | 业务认证与M07接入、完整域名/多目标/其他跳转模板、静态站大数据/缓存范围、Web访问日志与M08联动分别有关闭条件；字段/协议/容量与HTTP2/3/IPv6等按明确负载/平台验，不围着一个HTTP头无限细分。 |
| P5（已停用） | 其他模块暂停 | 按全27台账推进M08保留轮转/Web日志、M06受控计划任务、M09规则联动及后续网络/文件/设备模块；允许独立合成/隔离实现，真实DDNS/隧道/凭据/系统服务另审批。其他部署平台和原生CI仍保留。 |

发布资格另行：OS历史43High与模块公告不清零；AMD64/NAS/Windows等真实运行、远端CI、原生下拉、完整语言/AX/性能证据不能以编译/截图替代。当前不制作上传物料、不公开推送部署、不操作真实账号网络或旧服务。

实际代码盘点及A/B/C分步计划：[M05→M02TLS/key计划](superpowers/plans/2026-11-02-m05-m02-tls-key-chain.md)。本轮只有计划，真实提供方仍未配置即拒绝；先做配对/引用/安全暂存的合成契约测试，不启动真实签发/凭据/前端TLS部署。共享监听变更必须绑定全部受影响规则权限与引用版本。

配对合成契约现已落代码，仍非完整PackageA/前端TLS；见evidence/signer-pair。下一先做合成暂存/审批/未知事务，不创建真实凭据。

合成引用事务（暂存/单次审批/未知只读核对）已实现，未持久化/接生产托管/激活TLS；下一补非秘密合成日志的故障重启核对，见evidence/signer-reference。M02仍部分，不将RAM证明当生产可用。

合成日志已覆盖SIGKILL后历史只读核对，无旧审批/会话恢复或发布；独立反回滚锚点未配置，重开禁止新发布。生产TLS仍未启用，下一是合成共享监听绑定/失败保旧契约；见evidence/signer-journal。

共享监听TLS模型契约已验：全规则用途审批/候选替换/旧模型租约/未知与回滚边界；actualTLS:false，不包含真实前端TLS、握手或WS scheme集成。下一仅内存传输/合成材料协议验证，生产提供方仍关闭。证据evidence/shared-tls-model。

内存连接实际TLS协议已验证TLS1.2/1.3及Ed/P256/RSA、标准测试根/主机/时间验证、真实加密往返、轮换/撤销/关闭；无前端监听/生产信任，不代表本表前端TLS关闭。达到真实托管/部署配置边界后，下一优先M08 Web日志与轮转，不无限扩合成层。见evidence/memory-tls。

## 当前SNI闭环检查点（2026-11-02）

1338a73实际代码支持显式完整证书集合/精确SNI，无默认或未知回落；Schema5、全组审批/更新/失败保旧/停用重启锁定与GUI已通过本机实际双域HTTPS/WSS和旧单证书回归。最终1d491d0精确干净源码ARM64镜像e4d09573…完整构建、真实容器生命周期和严格设计审计0问题已通过，自有临时资源清理确认；仅此SNI受限闭环关闭，见evidence/m02-sni。下一闭环仅M02显式HTTP/HTTPS同端口组合，安全设计后实施；不再转其他模块。生产持久托管/ACME/通配/IDNA/认证/所有定制参数/协议容量及跨设备安装资格仍是完整M02缺口，不因SNI子流程通过消失。

原生NAS/软路由及其他设备安装、服务管理、升级回滚、卸载数据保留与CPU/OS/libc/资源要求见platform-installation-matrix.md。没有指定实体型号；Docker/交叉编译并不等于原生设备通过。当前核心不新增Docker路径/网络/权限假设；真实设备访问安装未授权。


## 同端口显式HTTP/HTTPS闭环已验收（2026-11-02）

最终运行源码256cfb4（业务源码4ec5acf，风险提示避让标记修补）（后端0fcbe33、GUI06f4ea0、独审修复029bfce）；完整门禁133前端/core314.476s/server20.817s race、真实浏览器含持有WS撤权、精确干净源码ARM64镜像0c8becb3…完整构建/生命周期、实际证书到期关闭WSS并拒绝HTTP/TLS均通过，严格设计审计0问题。只关闭精确域名明文许可这一同端口组合，不代表所有协议/重定向/平台组合已完成。证据[evidence/m02-mixed](evidence/m02-mixed/README.md)，其中保留一项失败后编辑草稿状态Minor。

下一只在M02内完善明确HTTP→HTTPS/同端口重定向与后续完整路由语义，不转其他模块；不把TLS失败降级或任意Host当重定向目标。真实持续托管/用户凭据/ACME/信任/公网动作未执行，原生NAS/软路由资格仍待。


## 2026-11-02 M02 same-port HTTPS upgrade closure

Runtime e599474 (application3793903) is qualified for explicit exact-domain HTTP-to-HTTPS308 and per-path inherit/deny/redirect/query policy with Schema7. Final full gate136frontend/core331.147s/server23.528s race, actual legacy+SNI/mixed/upgrade browser24preferences/narrow and clean full-source ARM64 imagec62f618a lifecycle including8second expiry and own cleanup pass. One fresh review found2P2; nullable legacy Spec and misplaced helper probes fixed in one pass. Mounted failed-receipt authoritative reload/retry fixes prior draft-confusion Minor; not claimed as injected actual server-failure browser qualification. Full evidence/rulings/remaining: [m02-upgrade](evidence/m02-upgrade/README.md).

M02/M05 remain partial;27total0complete/9partial/18planned. Only M02 continues, next remaining domain/target/routing (canonicalization/IDNA/wildcard safety first), then business authentication; no other module resumed. Persistent custody/ACME/real credentials/trust/public access and native NAS/router/OS/libc/CPU/low-resource/device qualification remain open.18+2compile/scans/design checks do not replace those runtimes. Go0reachable/0imported+1unimported-module advisory/npm0, old OS43High not rescanned/cleared; Vite624kB warning remains. No deliverable upload/push/release/real account/network/device/old-service operation. M04 stash bb5792fc08dc5b0769ec9c822642439102c057a9 unchanged; own Docker cleanup confirmed, known old3peer/network untouched.


## 2026-11-02 M02 exact-IDNA bounded closure

Runtime cb35619, application flow151c7f2/review fixes10c9b3f + real legacy TLS compatibility. Exact U-label/case/one-dot input -> authoritative canonical ASCII preview/digest/save/conflict/certificate coverage/SNI/Host/own308; raw GUI request spelling preserved, browser estimate never authority. New numeric/hex IP-like/invalidACE/wildcard inputs rejected. Whole normalized TLS set preflights conflicts before material; server canonical/retained-legacy/unverified labels distinguish validation. Old state domains not silently migrated, same-object literal legacy compatibility and ASCII-case real TLS retained; Schema7 unchanged and rollback limits remain.

Final full gate140frontend/core330.334s/server20.742s race; real final GUI IDNA and legacy workflows24preferences/narrow/cancel/unknown/stop/restart plus synthetic old-record label,18+2compile/scans/design checks; exact clean full-source ARM64 image893811e3... actual IDNA/SNI/308/HTTPS/WSS/source rejection/expiry/restart/fresh approval/stop and own cleanup pass. One fresh review3P2+1P3 regradedImportant, all fixed in one pass with observed RED/GREEN; additional real legacy421 fixed in same pass. See [m02-domain evidence](evidence/m02-domain/README.md) and CHECKPOINT rulings/costs. No new deferred Minor.

M02/M05 remain partial,27total0complete/9partial/18planned. Next ONLY M02 single-label wildcard full flow (exact precedence, apex/deep-label/management boundaries, certificate/SNI/concrete redirect authority and approval/lifecycle/UI), then safe backend DNS/rebinding/multi-target/default/failure, remaining redirects and business authentication. Wildcards remain explicitly rejected today, not completed or deleted. Current restricted IDNA/Unicode compatibility, HTTP2/3, platform/AX/native-popup/language/production protected custody/ACME and full M02 fields remain open. Native NAS/router install/service/upgrade/uninstall/data/CPU/OS/libc/low-resource qualification not replaced by Docker or compilation. Go0reachable/0imported+1unimported module advisory/npm0; old OS43High not rescanned/cleared; Vite632kB warning. No real credentials/trust/public/network/device/old-service or delivery/upload/push/release operation; M04 stash/backup untouched. No current execution/approval blocker.

单层通配是下一有界闭环，不代表全部通配层级/字段已对齐；后续按权威参考核实其他层级、专家语义与兼容范围，未核实项保留为完整M02缺口，不能永久删去。


## 最新M02串行：单层通配完整受限闭环 · 2026-11-02

运行源码 **f0504cd**（主实现af0488b），单层 `*.例.test` 原始输入→规范ASCII审批/Schema8保存→精确优先SNI/Host路由/具体域名跳转→取消、未知原回执、停用、更新和重启锁定/新配对批准已闭合。只匹配一个子标签，根域/深层/公共私有后缀/管理域拒绝；精确域保留整域，停用或路径未中不回落，来源与明文权限不从通配继承。改匹配范围撤销同监听旧请求/WS/WSS，兄弟重连代价已在精确规则审批中提示；取消预览不影响连接。

最终143前端、完整race core343.092s/server22.066s、真实GUI四主题六语/窄屏及旧单证书回归、干净源码ARM64镜像22b75f5a…的实际HTTPS/WSS/308/精确来源零接触拒绝/Schema8重启/最终停用与自有清理全部通过；独审2Important已一轮RED→GREEN修复，严格设计审计0问题。证据[evidence/m02-wildcard](evidence/m02-wildcard/README.md)。18+2仅编译不算NAS/软路由/其他设备实机；Go0可达/0导入包另1未导入模块公告/npm0，历史OS43High未重扫不清零，Vite638.50kB警告保留。Schema4..7兼容，首次通配保存8后旧版不能读取/直接降级，须兼容备份。

M02/M05仍部分，全27仍0完整/9部分/18计划。下一唯一M02项依次为受控固定后端域名解析与重绑定/缓存失败边界→多目标/故障/默认路由→剩余跳转→业务认证与后续完整字段。深层/专家/多域兼容不因本子流程而删除。生产持续托管/ACME/真实凭据/信任/公网、物理设备/安装服务/升级卸载/数据/OS-libc低资源、远端CI/人工AX/语言/原生下拉仍未验。无当前阻塞，无物料上传/推送发布或真实账号网络设备旧服务变化，M04 stash/备份保留。


## 最新M02串行：受控后端域名与重绑定防护 · 2026-11-02

最终运行源码 **72f1fbe**（主实现529f9f0、GUI23864fd、独审安全修复6b5833c）已闭合受限 IPv4 A/AAAA 流程：指定私网/回环 DNS→服务端地址集合与 SOA/TTL 预览→绑定批准→原域名验证 TLS、实际仅拨批准 IP→变化/失败撤销请求及 WS/WSS→停用、未知原回执、重新批准与重启。DNS 预览不连后端 TCP，不用系统解析。客户端地址不作授权；IPv6/映射/混合/CNAME/截断/越界拒绝，无记录回答须有效 SOA 期限。服务级拒绝跨 TLS 重建保留，旧审批、换键重放及前端 TLS 解锁不能复活未决或失败规则；正常兄弟规则不受牵连。慢 DNS 下状态读取不再等待查询锁。

最终146前端、完整race **core351.507s/server20.448s**、真实GUI四主题六语/窄屏与 HTTPS/WSS/失败恢复、干净源码 ARM64 镜像76b6ede1…的 DNS 专项及旧 M02 全链路容器回归、自有资源清理全部通过。独审2P1+3P2和作者实测状态阻塞均有失败复现及一轮修复；严格设计审计0问题。证据[evidence/m02-backend-dns](evidence/m02-backend-dns/README.md)。18+2为编译，不是NAS/软路由/实体平台通过。Go0可达/0导入包另1未导入模块公告、npm0；历史OS43High未重扫不清零，Vite652.51kB警告保留。

Schema9含当前规则及历史快照，4..8兼容；旧版不能读取9或强制降级。确认已保存成功的服务可在重启后重新核对同址集再恢复；未决作业保持关闭，须停用再批准；TLS材料RAM锁独立。M02/M05仍部分，全27仍0完整/9部分/18计划，其他模块暂停。下一仅M02先补受控 CNAME/TCP回退及地址族等剩余DNS兼容，再多目标/健康/故障/默认路由、剩余跳转与业务认证；完整M02清单不缩水。生产持续托管/真实凭据/信任/公网、设备安装服务升级卸载/OS-libc低资源、远端CI/人工AX/语言资格仍待。无当前阻塞，无物料上传/推送发布、真实账号网络设备或旧服务操作；M04 stash/备份保留。

## 本轮M02串行：CNAME 链与同解析器 TCP 回退 · 2026-11-02

运行源码 **91bf248**（协议9ca5373、GUI1221fc7、一轮独审修复91bf248）。已贯通最多8跳内联/分步 CNAME、同一显式解析器的截断 TCP 回退、每跳/终值与负答SOA最短TTL、A/AAAA链一致性；地址集与别名链共同绑定审批，IP不变而链变也撤销请求及WS/WSS。原Host/TLS身份不改为别名终点。超深/循环/冲突/越界、畸形截断问句、TCP半前缀/不完整/超长帧/错事务/超时均拒绝；UDP消耗计入共享750ms期限，整体1600ms，无系统DNS/外部探测。

独审4Important已修复或补验：当前或历史别名链强制**Schema10**，直接DNS仍9；原0b454e3旧读取器实测拒绝10，不能删字段降级。审批意图先持久化，再释放全局锁进行DNS/目标预检；回来复核取消/到期/版本/身份/原作业/失败栅栏，并按ID更新回执，慢解析不再占管理锁，取消、其他配置/身份、关闭及并发原回执均有实测。TLS重批仍不能清DNS拒绝。4..9兼容，所有身份/日志/恢复编码保留10，需兼容备份回滚。

最终147前端、真实GUI24主题语言组合/窄屏/HTTPS/WSS/别名同IP撤销与停用恢复、干净源码ARM64镜像**6f102e4ecc557a904bbdae10b171ca6b49166faa19bfd8b0b48b4b59cc36ada1**、DNS专项及旧M02全生命周期容器回归通过。完整格式/静态检查/未缓存race通过：core373.209s、server22.098s；18+2仅编译非实机，strictUI审计0问题。Go0可达/0导入包另1未导入模块公告、npm0；历史OS43High未重扫不清零，新前端653.87kB构建警告保留。证据[evidence/m02-dns-cname-tcp](evidence/m02-dns-cname-tcp/README.md)。自有容器/卷/网络已清理，3旧peer/旧网络和M04stash未动。

M02/M05仍部分，全27仍**0完整/9部分/18计划**，其他模块暂停。DNS功能仍缺IPv6/混合族的受控端到端资格，以及超出当前严格解析器子集的兼容；DNSSEC、通用递归/DNAME/referral不因本轮而宣称支持。下一仅M02先收束IPv6目标与解析/CIDR/管理隔离/原身份验证的完整流程，再多目标/健康/故障/默认路由、剩余跳转与业务认证，依完整清单串行。生产托管/真实凭据/系统信任/公网、NAS软路由安装服务与OS/libc/资源实机、远端CI/人工AX语言验收继续待。无新物料交付/上传/推送/发布或真实账号网络设备操作。
