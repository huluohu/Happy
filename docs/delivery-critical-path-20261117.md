# 完整交付关键路径（2026-11-17）

硬期限：北京时间 2026-11-20 15:51。目标保持完整 Happy，不以源码包、静态校验或降级试用替代交付。

## 判定口径

已完成须同时有功能、持久化/恢复、鉴权/审批/审计、可用界面、真实协议端到端和适用平台验收。隔离协议库或通过测试不等于整个模块完成。当前已核对正式模块分类仍为 **0 完成 / 24 部分实现 / 2 计划 / 1 冻结**；下表另记本批实码进展，避免把旧“计划”误读为无人开发。

| 模块 | 当前分类 | 本批关键路径与未闭合点 |
|---|---|---|
| M01 DDNS | 部分 | 真实提供商、完整配置/资格验收 |
| M02 Web/反代 | 部分 | 慢传输原门禁、安全撤销、完整浏览器/平台验收 |
| M03 TCP/UDP | 部分 | 原协议实现保留，最终平台与整体验收 |
| M04 STUN | 实验冻结 | 不借期限擅自启用或外联 |
| M05 SSL/ACME | 部分 | ACME 真实发行/续期与凭据托管链 |
| M06 调度 | 部分 | 完整任务/恢复与最终组合验收 |
| M07 OIDC | 部分 | 协议、持久账户映射/审批/会话和 HTTP 已接通，真实合成 HTTP/TLS 全流程通过且独审；管理/登录 UI 已合入并修复多回执未知态边界，四模块统一界面已实际接入，冻结版本完整前端1877项通过；真实浏览器/提供方待验 |
| M08 日志 | 部分 | 原进程启用与持久化已验，完整日志与压力门禁仍待 |
| M09 IP 数据库 | 部分 | 完整来源/更新/平台资格 |
| M10 图标 | 部分 | 最终功能和界面资格 |
| M11 嵌入界面 | 部分 | 27 模块入口、4 主题/6 语言、真实浏览器/可访问性 |
| M12 存储管理 | 部分 | 已有纵切，完整平台/并发边界 |
| M13 FTP | 部分 | 官方维护库FTPS与schema26/HTTP已中央集成，真实TLS1.2/1.3 explicit/implicit读写、独立控制会话绑定、六持久窗口/撤权/原owner回执已验；implicit监听漏洞及失败退出取消已修；专用UI与原owner恢复回执已接统一App，严格transport/schema26边界及mounted流程已验；LAN/客户端完整资格待 |
| M14 WebDAV | 部分 | 已合入共享 TLS/业务身份/稳定主体私有资源及审批持久化；初始化失败终态与 HTTP 已修正合入，真实 TLS PUT/GET 已验；统一 UI 已接初始化/独立回执/资源/共享TLS流程；锁事务拒绝回滚及同资源 PUT 的单 token+strong content ETag AND 已修、独审、合入，真实共享TLS已验；持久锁/完整 If 语义与客户端验收待 |
| M15 WoL | 部分 | 真实目标设备/平台验收待 |
| M16 终端 | 部分 | 固定可信程序PTY、单次原session票据、core/schema31/HTTPS/WSS/native正式账号纵切已独审并中央集成；FIFO阻塞已修，中央四包race通过。xterm组件独审及统一App已安装，完整前端2070/2070通过；execute409/receipt404仍保持unknown而不伪造完成；非任意shell、OS sandbox、真实浏览器或跨平台验收 |
| M17 Passkey | 部分 | 官方WebAuthn真实ES256仪式、正式账号/schema27/HTTP及native localhost开发模式已中央集成，真实main子进程初始账户→注册审批→注销→Passkey登录已验；原actor投影与session来源缺陷已修。专用UI与schema27已接统一App，严格拒绝证明/真实负COSE wire缺陷已修并独审；原native生产HTTPS链已实测，统一界面旧2009/2011的两schema断言随后已修；9cc426b同字节完整前端2070/2070通过；更新M18后的完整前端待统一重跑，浏览器硬件资格仍缺 |
| M18 自有身份/设备等价能力 | 部分 | 候选私钥fresh断言、schema32独立设备grant、正式owner审批、独立会话与撤销已中央安装；HTTP独审及实际production run三启停验证，默认off/正式账号/native HTTPS明确激活；匿名候选与owner统一App已安装，状态类型和固定凭据/绝对到期漂移缺陷原RED→GREEN、独审38/38；非Lucky私有账号兼容/硬件或浏览器资格。撤销单grant不递归撤其它独立grant |
| M19 Coraza WAF | 部分 | 官方 Coraza phases1–4 引擎、审批/私有版本/HTTP已合入；真实并发停用及关闭绕过已RED→GREEN；schema25与五模块持久化组合已验。统一App已接严格transport与恢复回执，真实原CLI正式账号/native HTTPS→Coraza benign200/SQLi403及实际DTO解码已验；重启锁闭须新审批；每服务终身16次/总128次有界账本，无长期额度维护流程；完整CRS/平台/最终验收待 |
| M20 gRPC | 部分 | 官方客户端入口/上游双 TLS、四流型、取消、证书替换/停用/重开锁闭已实测并合入；专属模型保留 TLS 字段，完整路由/浏览器/平台待验 |
| M21 DLNA | 部分 | 流式媒体/SOAP/GENA/受控网卡机制及 Gateway 文件审批纵切已合入，重启默认锁闭；HTTP 与独立 UI 已合入；无执行密钥的 detached 恢复已中央 race 验证，统一 App 已接；真实 LAN/设备/平台验收待 |
| M22 cloudflared | 部分 | 已中央安装经审查的受限.2组件固定HTTP源、密封凭据/CA、显式审批/原回执与HTTP/native纵切；跨设备撤销同步关闭owned子进程、prepare/live原回执命名空间与可用性投影已修。专用UI及公共App/schema28严格transport、原owner回执恢复已合入并独审，最终联合完整前端2265/2265通过；只有owned子进程和原生取消流程，不声称真实provider连接或公网隧道 |
| M23 FRP | 计划 | 官方0.72.0真实自有loopback TCP/TLS传输、错误trust/token拒绝、关闭与custody修正已验；独立审查被审核阻止，未绕过或重试；core/HTTP/UI及公网平台资格尚缺 |
| M24 SMB | 计划 | 官方Samba组件及prepared-only schema30分支已留存，真实smbd启动受环境限制；认证/文件IO/live/UI和平台验收尚缺 |
| M25 文件浏览 | 部分 | 原下载慢窗口门禁保留；整体验收未通过 |
| M26 rclone | 部分 | 已取得并核验官方 v1.76.0 源构建；真实 copy/crypt、Gateway 文件审批/双日志与 HTTP 已合入，未知终态窗口已修；生产启动三参数已接线，真实进程首次账户/HTTP 文件上传/组件 copy 已 race 验证；统一UI已接真实审批与独立owner回执，外部远端/FUSE待 |
| M27 Docker 受控管理 | 部分 | 已中央安装固定Engine API1.53/mTLS、原owner批准的既有opaque容器start/stop、持久化unknown fence与原回执、HTTP/native；安全标签漏绑已修并独审。显式privateCIDR+双端socket admission+HTTPS下容器部署兼容已独审，仍仅owned协议fixture；专用UI及公共App已中央安装，原5处边界和六语配置/模块版本错标已修并独审；最终59项独审、中央31项实际App通过，仍无真实Docker daemon/container验收。create/pull/exec/任意socket与高权限容器未支持，不是完整Docker管理模块 |

## 执行次序

1. 并行实现协议包与真实受控组件，交叉安全审查；共享 Spec、状态模式、Gateway、HTTP 和 UI 入口集中集成，不以孤立 demo 收尾。
2. 首先接通 OIDC 账户映射/会话、WebDAV 私有事务和业务身份、DLNA 受控分享、rclone 审批/日志；保留 gRPC 官方互操作为显式独立 CI 门禁。
3. 工作槽释放即推进尚缺核心模块。针对变更运行相关测试和独立审查，避免反复跑不受影响全套；集成冻结点再做组合和完整门禁。
4. 安装、首次账户、日志、恢复、Docker 镜像构建/启动/下载、浏览器和平台验收属于交付链，不能由静态测试替代。

## 必须保留的交付阻碍

- 当前云环境没有可运行 Docker engine；没有实际镜像构建/启动/save/load 结果。私有 artifact 工作流仅本地准备并审查通过。
- 旧源码上传被自动审核拒绝的范围尚未解除。未上传 GitHub、未触发 CI，未用 Mac；已有只读 Actions runs=0 不证明 CI 权限/额度可用。
- 已有全 Go 压力运行有失败和超时，后续聚焦修正通过不等同整套转绿。慢窗口原约束未弱化。
- 新协议实码不自动满足真实第三方、LAN 设备、浏览器或跨平台资格。缺项继续实施和记录，不因期限抹除。

## 最新组合门禁

M16统一App对应369前端文件字节未变，完整前端2070/2070、0失败/跳过；type/lint/format/build采用冻结9cc426b同字节通过证据。实际浏览器及原严格Premium textarea问题不因此消失。中央M18混合终端core race28.517s、HTTP9.141s；最终native/独立HTTP测试合入后server8.601s/cmd8.932s。没有完整Go最终通过声明。

Docker recipe本地FTP replacement缺失已复现并修正。4dc66e0的linux/amd64本地镜像候选实际构造并校验52文件、配置和静态ELF，包含35实际链接模块root notices；未执行Docker load/run，非Dockerfile完整阶段构建，非交付验收或完整许可证法律审查。

## 联合质量状态（ae7d6ae基线）

M16/M18/M22/M27联合主源码已安装，0完成分类不变。一次原样完整Go尝试已终态：797根通过、2根失败、5跳过，另1根在core包既定20分钟总超时中未终态；core尚有997根未启动，不能称完整覆盖。文件下载进度截止窗口unexpected EOF未解决，4KiB候选已失败撤回，不重复同假设。测试clock注入race已以原g.mu同步修复，原断言/生产未变，3次隔离及中央6.216秒race通过。长尾根本身通过但耗605.08秒，正有界定位序列化性能。上述focused修正不等于整套转绿。原浏览器socket EPERM只有较早转述、缺本轮原始日志，未修改沙箱或换通道规避。原Docker运行及SMB认证/IPC平台限制仍未闭合。

镜像装配器独审已补固定base内容pin、全部tar成员闭合集（含links/special/whiteout拒绝）、实际二进制链接模块notice交叉检查。独立真实正样本/恶意成员策略race8.974秒通过；普通真实重组10.660秒通过并与旧候选manifest一致，原完整重组race60秒gzip超时保留。仍不是实际容器运行资格。两个textarea严格规则缺陷已按canonical类修正，专用strict/31项与中央3项通过，全站strict仍需最终统一复验。

本批 M27 公共入口：原78e34输入204 focused及type/lint/format/build/全站Premium strict通过；20b490显示修正后39 focused及type/changed lint/format/build通过，独审final59/59。中央157生产文件逐字节相同，31实际App重验通过。尚未跑M18/M22/M27最终联合完整前端套。

Spec不可变schema元数据缓存已独审并中央集成；所有输入strict/union检查保留，330个旧新语义差分及并发检查通过，中央race1.353秒。微基准仅证明固定输入少52次分配，不推算整套/生产收益。新增8个原未覆盖存储/会话/撤权根补覆盖race6.638秒通过；其余989未启动集及原未完成根、原下载/20分钟总门禁仍保留。

## 后续整合资格（036d2d2 前端冻结）

在上述历史跑次后，中央 `036d2d27e4972f78c31a8fc9ce5f3612bf046e68` 合入最终 M22 App，397个跟踪前端文件与已审作者 `3ac1c64904de3e1b0e20d334fea5cfe81976e86d` 逐字节一致。隔离克隆的一次完整前端运行2265/2265通过，0失败/取消/跳过，285.645秒；运行前后源码不变。最终作者同字节type/lint/format/build及全站Premium strict均退出0，旧textarea限制已在该范围关闭。原raw adapter与旧App的2214通过跑次不是此最终资格。仍未做真实浏览器、硬件或provider验收。

WebDAV已合入独立审查通过的两项修复：拒绝UNLOCK/refresh不发布锁状态变更，以及同资源PUT一个正token与一个strong content ETag的AND；GET/HEAD/PUT/PROPFIND/Range使用内容hash。独立完整service46根race通过，其后新增独立预算/短读4根通过，真实共享TLS原身份/轮换/条件写通过。Content ETag不是持久mutation revision；等内容写入可保留原tag，不声称完整RFC、持久锁或OS客户端互操作。最终中央组合重验另行记录，不把作者/独审跑次冒充中央全套。

Spec每调用raw-view复用已独审合入，不缓存权限或输入结果。原未改MonotonicTail单根在fd7600d隔离源码通过374.59秒，运行前后源码相同；这不是20分钟完整Go门禁已解决，也不能以与旧并发跑次605.08秒直接比较推算速度。Job tag fold候选仍待独审整合，未计入交付。原下载EOF、完整Go未覆盖、真实Docker执行及SMB资格限制保持。

恢复档v82已实际取回验证：对应主源码fd7600d，3696跟踪文件、5570清单项一致且恢复克隆干净；它不代表之后036d2d2最终整合已经持久保存。当前实际本地OCI候选仍为旧4dc66e0，新候选尚未构建，不能把新前端/源码资格移植给旧镜像。

## 最新固定交付候选与终态

最新实际镜像、独立内容核验、原生首次正式账户链及完整Go失败终态见[1b2b258候选资格](evidence/release-candidate-1b2b258.md)。这是Docker-save/schema2归档，不是完整容器验收。完整前端2265通过；原完整Go842根通过/1失败/5跳过且core20分钟超时，1011入口尚未启动。0完整验收分类和原下载门禁均不变。新的ACME协议与可选组件包装只在隔离候选中开发，尚不属于此已审主线/镜像。
