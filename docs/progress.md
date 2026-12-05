> 2026-11-17 最新状态入口：[完整 27 项交付关键路径](delivery-critical-path-20261117.md)。当前为 **0 完成 / 20 部分实现 / 6 计划 / 1 冻结**，不是完整交付。下文保留较早阶段的计划、验收要求和历史证据，不作为本轮实现状态；FTPS、Passkey及四模块统一界面的新结果和未验收限制以最新入口为准。

**历史阶段文档，非当前状态入口。** 当前27模块功能、技术、已实现／剩余与精确源码质量结果统一见[当前项目进度与质量](current-status.md)。以下所有“当前”“本次”“最新”“下一步”、旧计数、schema／原生包装上限以及 Mac／SSD／串行或暂停要求，均只描述各自所列日期和源码，不是2026-11-14的实现结论或新执行指令。原始测试、平台事实、数量和证据链接保留，不移作本轮新结果；旧18上限不改写成未经验证的20升级承诺。

<a id="development-progress--2026-10-29-continuation"></a>

# Development progress history — 2026-10-29 continuation

<a id="当前网络唤醒资格与完整范围--2026-11-09"></a>

## 历史网络唤醒资格与完整范围 · 2026-11-09

**完整验收 0 项，部分实现 10 项，计划中 16 项，另有 1 项 STUN 实验代码冻结。** 不计算总完成百分比；原生 Linux 为横切交付能力，不另增第 28 项。

实际受测／构建源码为 `1f720fa8de0cc3652d149ad433387ab53de62a2e`，源码树 `de12357e83c9f886f81626318d9331e68c105f17`，检查及打包期间工作区均 clean。产品修正源码929fb14经独立复审批准，1f720fa仅记录该结论；后续证据／文档提交不替换上述二进制身份。首次 a77b575 完整门禁真实失败及其 RED/GREEN 已保留，未掩盖为一次全绿。

修正后完整 `scripts/check.sh` 一次通过（1838.108 秒），含访客11项、管理前端323项、全部产品 Go 静态与竞态检查、8项合成打包回归，以及原生适配器普通676项／196顶层、竞态676项／196顶层（均0失败／0跳过）。保留20分钟Go及45分钟CI门限，没有额外重复原生总门禁。独立 trimpath 产品构建、六目标18个仅编译产物、实际四个传统包加两个原生包及严格校验／确定性原生归档重建均通过。包版本为 `controlled-wol-20261109-1f720fa`；两个原生包逐字节复用对应 Linux 传统包中的产品二进制。

最终 Go 来源重新构建实际 Gateway／Server 浏览器夹具后，10组流程、六语言×四主题24种组合通过：桌面1440×1000、窄屏390×720，144个内容几何样本均无导航遮挡，另有24个头部位置样本。保存／编辑／停用零发送、显式刷新、预览取消与键盘焦点、一次批准发送、重复点击、丢失响应、显式对账、unknown读取→确认→新预览、退出重登只读恢复、延迟导航与旧名称／同MAC历史均有受限实测。六个发送场景总计六个独立比对的102字节数据报，每次均观察500毫秒无第二包。逻辑192.168.44.3:7或:9仅由构造器合成适配器映射到自有127.0.0.1临时接收器，不是网卡／LAN／设备唤醒证据，未调用生产Interfaces。

最终来源 Premium 严格静态审计0问题；最终 Go 漏洞扫描0可达、0导入包问题，但保留未导入OpenPGP的模块级公告GO-2026-5932，不称全部公告为零。actionlint及npm审计复用a77b575上的已执行结果，已逐字节核验工作流、依赖清单和4064个已安装前端文件完全不变，未谎称重新执行；npm报告0漏洞。832.04kB构建块警告保留，未通过改阈值或改代码掩盖。

WoL因此只从计划中调整为部分实现。真实网卡选择／LAN广播／硬件唤醒、实际Linux安装／权限／终端初始化／服务启停／开机启动及新旧升级兼容均未运行（NOT RUN）。原生声明准确支持1–12/16/17/18，写上限18，CLI profile仍为happy-060bf561-v1；`upgradeFrom`为空，历史unknown即使已确认也仍阻止升级，不宣称支持未来19。严格业务HTTPS浏览器、原生AX／屏幕阅读器、原生弹出菜单、IME、真实浏览器缩放、触摸／真实设备、专业翻译及其他既有资格缺口继续保留。文件浏览器设计在另一个独立工作区，不合并、不计实现；M25仍计划中。

[当前27项完整中文矩阵](overall-progress.md#当前完整-27-项功能与技术矩阵--2026-11-09) · [本轮证据](evidence/mac-rebuild-20261107/controlled-wol/README.md)

<a id="当前完整-27-项功能矩阵"></a>

## 历史完整 27 项功能矩阵

| 编号 | 模块 | 状态 | 技术／协议（区分实际与拟采用） | 已做 | 剩余 | 验证界限 |
|---|---|---|---|---|---|---|
| M01 | 动态域名 DDNS | 部分实现 | 已用：Go 标准库 HTTP、地址解析、JSON、A／AAAA 字段、独立回环模拟接口、统一审批和持久回执、Vue 与 TypeScript；拟用：真实提供商 HTTPS 接口，具体开发包待选 | 被动配置、单次模拟更新预览与审批、原回执和独立记录核验、未知结果及重启保护、六语管理界面 | 真实提供商与凭据托管、地址来源、自动更新、更多记录、有效期与限额、重试回调及互操作 | Mac 隔离回环接口、浏览器及竞态测试已过；不是公共 DNS 或真实提供商验收 |
| M02 | Web 服务与反向代理 | 部分实现 | 已用：Go HTTP／反代、HTTP/1.1、WS／WSS、TLS／SNI、X.509、短期 AES-GCM 材料、受控 DNS 的 A／AAAA／CNAME／SOA 与有界 TCP 回退、国际化域名、私有静态快照、HTTP Basic 基础认证与独立业务会话、配置格式版本 17；生产托管及 HTTP/2、HTTP/3 待完成 | 精确域名与单层通配、同监听多规则和路径匹配、来源与管理面隔离、固定跳转与路径变量、公开响应头和受限跨域策略、实际前端 HTTPS／WSS；原生 IPv6 后端及显式双栈 DNS 绑定审批与变化撤权；2–4 个后端的仅主目标、优先级及健康轮询选择、HEAD 探活、逐成员诊断，不作透明重放且已建立流不迁移；静态索引、目录、单页应用回落、缓存与范围请求；每服务 1–8 组仅存内存的业务凭据、整组替换、独立访客退出与重启锁定；访客六语四主题、受限原路径与原始查询返回；可选普通 HTTP 有界长传输、取消撤权、未知保存关闭保护及原回执核对 | 生产密钥托管与恢复、完整域名／默认路由／跳转／静态导入与专家字段、IPv6 前端与来源配置、更广 DNS 和多目标互操作、完整业务认证资格、HTTP/2 与 HTTP/3、性能及全平台验收 | 多目标、认证／静态、访客返回、长传输及多用户专项有分层程序／管理 HTTP 浏览器证据；当前源码完整门禁通过。严格业务 HTTPS 浏览器及其目标返回、到期、重复提交、多标签会话隔离未验；浏览器断响应两例仍为有限资格。纯内核最终尾部持续阻塞 5 秒未证明，不等于无限流、完整双工或客户端签收。见下方证据索引 |
| M03 | 端口转发 | 部分实现 | 已用：Go TCP／UDP、连接与会话预算、每服务私网 IPv4 和来源网段审批、可选宿主回环固定 TCP 适配；IPv6 与跨栈待扩展 | 回环与受控私网转发、隔离、空闲回收、资源上限、停用和故障恢复 | IPv6／跨栈、端口范围、完整访问控制与统计、更大合法 UDP 报文、通用 UDP 宿主发布及原生平台验收 | Mac 回环、ARM64 原生容器和 AMD64 模拟容器私网 TCP／UDP 已测；8 KiB 为阶段边界，不是最终规格 |
| M04 | STUN | 实验代码冻结（未完整验收） | 已用：Go UDP、受限 STUN 绑定请求编解码与事务、超时取消、类型化审批和 Vue 界面；其他协议能力待做 | 保留至 4c717a7 的实验提交；最终未提交测试、浏览器与证据检查点另行暂存备份 | 外部服务器、保活、映射变化、真实网络地址转换与完整生命周期；本模块实验代码仍冻结 | 只有此前隔离回环子集证据；见[冻结记录](PAUSED-M04-2026-11-01.md)，不声称真实网络地址转换通过 |
| M05 | SSL／ACME 证书 | 部分实现 | 已用：Go 1.27.3 的 X.509／PEM／DER、SHA-256、私有版本化 JSON、审批网关、Vue 与 TypeScript、浏览器加密接口和短期下载；拟用：ACME 与持久私钥托管，具体组件待选 | 公开 PEM 与单张 DER 导入、库存、检查、停用、重启与历史恢复、指纹绑定导出及导入前检查；拒绝私钥混入公开库存；短期受保护配对、实际前端 TLS／SNI／混合协议与跳转子流程；合成受信根下真实 Go TLS 认证与返回回归 | 持久受保护私钥托管与恢复、PKCS7／PFX／路径导入、自动签发续期、部署、信任与撤销 | 公开证书接口、真实管理界面、竞态与模糊测试，以及合成短期材料的实际 TLS 已验；不等于严格业务 HTTPS 浏览器、用户私钥或生产部署资格 |
| M06 | 计划任务 | 部分实现 | 已用：Go 定时器、内嵌时区、可取消上下文、独立私有原子 JSON、逐次配置审批与限时只读授权；拟用的 cron 组件未选定 | 内置服务状态快照；UTC 间隔与 IANA 每日计划、夏令时及错过处理、并发与超时、停用重启、运行记录及六语四主题界面 | cron／事件、其他受控任务、写动作逐次批准、重试补偿、删除归档、容量与多平台资格 | 完整竞态、十轮专项、真实十秒调度与浏览器偏好检查通过；不执行通用命令或无限制 Shell，非完整调度模块 |
| M07 | 第三方认证 | 计划中 | 拟用：按提供商核实 OAuth 2.0／OpenID Connect、HTTPS 会话及相关开发包 | 已有本机管理登录与独立业务基础认证／会话，但不计为第三方认证实现 | 提供商接入、会话、退出、异常恢复与互操作 | 尚无第三方提供商认证运行证据 |
| M08 | 日志中心 | 部分实现 | 已用：Go 白名单 HTTP 处理链、异步有界队列、独立原子 JSON 快照与保留轮转、对象授权、AES-GCM 游标及审计导出 | 默认关闭的审批采集、分页、服务／方法／状态／时间过滤、敏感字段省略、错误及中断回执、六语四主题界面 | 全类型及第三方原始日志、归档索引与容量扩展、更多导出格式、完整账户／作业列表和原生平台资格 | 定向与完整竞态、十轮专项、真实流式／WS／重启、浏览器及隔离容器证据保留；非完整日志中心 |
| M09 | IP 地址库 | 部分实现 | 已用：固定版本的官方 ip2region Go XDB 绑定、防御性索引校验、受限文件根、SHA-256、版本化 JSON、每地址族顺位和审批恢复网关；其他解析器待选 | IPv4／IPv6 合成标准 XDB 导入校验、版本化查询、空结果回落与停用轨迹、绑定审批的单库历史恢复、对象权限及真实界面 | 其他格式、数据来源与许可核验、自动更新、留存清理、日志与规则联动、大库性能及原生多平台 | Mac 界面／接口／重启、恶意文件、故障、竞态和模糊测试已测；无真实地理数据全兼容结论，Windows 导入不可用 |
| M10 | 图标库 | 部分实现 | 已用：独立 Go 图标目录、保守被动 SVG 子集、PNG／JPEG 校验后统一重编码为 PNG、哈希寻址、私有 HTTP 接口与原子快照、Vue 与 TypeScript；不远程抓取资源 | 24 个只读内置图标；本地搜索与分类过滤；自定义导入、预览审批、查看、名称标签编辑、软删除与恢复；最多 64 个自定义记录、单件 128 KiB；身份隔离、脏草稿处理和原未知回执只读核对 | 更广格式及容量、完整跨平台运行和模块验收；原生文件选择、弹出菜单、输入法、屏幕阅读器与专业语言资格仍待 | 源码／竞态／实际组件测试及首里程碑真实浏览器导入、渲染、编辑、回收站、恢复、身份切换与六语四主题窄屏子集已过；不是仅品牌 SVG，也不冒称完整图标库验收 |
| M11 | 嵌入式管理界面 | 部分实现 | 已用：Vue 3、TypeScript、Vite、Go 内嵌资源、HTTP／JSON 接口、CSS 语义令牌；访客端为服务端 HTML 与原生表单，无需常驻 Node 或 Electron | 真实管理登录、账户菜单与会话入口、预览审批及精确回执、四主题六语和品牌精灵球；已接后端池、图标、静态、受控WoL与 1–8 组业务凭据编辑；访客登录、继续、退出、偏好与原位置返回页面 | 全模块界面、完整账户与角色权限管理、全面辅助技术／专业语言／真实设备验收；真实浏览器缩放、往返缓存、密码管理器与脚本加载失败注入仍待 | 当前访客前端 11 项与管理前端 323 项通过；新增WoL真实管理浏览器10组／24偏好组合、144窄屏内容遮挡样本及键盘焦点检查；既有管理 HTTP 浏览器与访客页面呈现证据保留来源标签。静态审计、模拟页面和管理浏览器不替代严格业务 HTTPS 认证、原生输入法或完整无障碍资格 |
| M12 | 存储管理 | 计划中 | 拟用：Go 受限路径与卷接口、各平台文件系统和挂载适配；驱动及成熟组件待选 | 未实现 | 挂载、路径与凭据权限、容量和重连 | 尚无实现或运行验收 |
| M13 | FTP | 计划中 | 拟用：FTP／FTPS、TLS、主动与被动数据通道；成熟服务端组件和隔离方式待选 | 未实现 | 服务、主被动传输、认证及隔离 | 尚无实现或运行验收 |
| M14 | WebDAV | 计划中 | 拟用：HTTP(S) 上的 WebDAV、认证、锁和流式文件接口；成熟组件待选 | 未实现 | 读写、锁、认证、大文件及互操作 | 尚无实现或运行验收 |
| M15 | 网络唤醒 | 部分实现 | 已用：Go IPv4 UDP 102字节魔术包、纯策略校验及Linux／Darwin适配、类型化审批、耐久意图与单次幂等、条件Schema18、Vue／TypeScript；实际平台网卡与硬件资格待完成 | 被动配置新增／编辑／停用与保存零发送；显式接口刷新、owner会话绑定预览／批准、精确结果、取消及重复点击保护；未知结果显式读取／确认／新预览、丢失响应与只读恢复；最终实际管理浏览器六语四主题及构造器合成回环102字节证据 | 真实网卡／广播／设备唤醒验证、更多平台和网络互操作、远程角色、设备状态及事件集成、完整模块验收；删除／归档和未知历史恢复策略须另行设计 | 纯策略、生产Darwin自有回环和合成适配器浏览器分层记录；生产Interfaces未调用、无LAN或硬件动作，不把socket accepted视为设备在线；历史unknown继续阻止原生升级 |
| M16 | Web 终端 | 计划中 | 拟用：WebSocket、PTY／ConPTY 平台适配及隔离工作进程；终端组件待选 | 未实现，未开放无限制 Shell | 隔离会话、固定权限、生命周期及审计 | 尚无终端运行证据 |
| M17 | 通行密钥 Passkey | 计划中 | 拟用：WebAuthn／FIDO2、浏览器凭据接口与安全上下文；服务端组件待选 | 未实现 | 注册认证、设备、恢复及域名迁移 | 尚无实现或运行验收 |
| M18 | LuckyID 对应能力 | 计划中 | 拟用：自有身份与设备授权、HTTPS 接口；具体协议待核实公开行为 | 未实现，未承诺专有账号兼容 | 自有身份、跨设备能力、公开行为对齐及互操作差距 | 无私有账号兼容证据 |
| M19 | Web 应用防火墙 | 计划中 | 拟用：Coraza 成熟组件与版本化规则；版本和嵌入／隔离方式待验证 | 未实现 | 规则版本、检测阻断、例外、资源预算及回滚 | 尚无实现或运行验收 |
| M20 | gRPC 反向代理 | 计划中 | 拟用：gRPC、HTTP/2、Protobuf、流式转发与 TLS；Go 适配组件待选 | 未实现 | 路由、流式、截止时间、请求头和载荷验证 | 尚无实现或运行验收 |
| M21 | DLNA | 计划中 | 拟用：DLNA／UPnP、SSDP 发现、HTTP 媒体传输；成熟组件及索引方案待选 | 未实现 | 发现、索引、组播及客户端互操作 | 尚无实现或运行验收 |
| M22 | Cloudflare Tunnel | 计划中 | 拟用：官方 cloudflared 连接器的受管生命周期与 Go 适配；版本、隔离及账号授权待验证 | 未实现 | 官方组件集成、认证、配置、健康及账号限制 | 尚无实现或运行验收 |
| M23 | FRP | 计划中 | 拟用：成熟 frp 组件、客户端／服务端／访问者协议与 TLS；版本和进程适配待选 | 未实现 | 受管进程、认证、TLS、重连及互操作 | 尚无实现或运行验收 |
| M24 | SMB | 计划中 | 拟用：SMB 2／3、成熟平台组件、受限访问控制及文件锁适配；组件待选 | 未实现 | 平台集成、访问控制、文件锁、用户映射及互操作 | 尚无实现或运行验收 |
| M25 | 文件浏览器 | 计划中 | 拟用：Go 受限文件接口、统一 Vue 界面及流式传输；是否复用成熟后端待选 | 独立设计已审，未合并或实现，不计设计完成信用 | 浏览搜索、上传下载、重命名／移动／分享、权限及可恢复删除 | 尚无实现或运行验收 |
| M26 | Rclone | 计划中 | 拟用：rclone 成熟组件、命令行或受限远程控制接口、各存储后端协议；版本和调用方式待选 | 未实现 | 后端、复制同步、挂载、进度、加密过滤及凭据保护 | 尚无实现或运行验收 |
| M27 | Docker 受控管理 | 计划中 | 拟用：Docker Engine 接口、Compose 适配及 Go 受限操作代理；开发包与版本待选 | 产品未开放管理套接字或容器管理 | 受控代理、容器／镜像／网络／卷／Compose、终端日志及导入导出 | 开发中用 Docker 运行 Happy 不算本模块实现，不直通无限制管理套接字 |

## 历史集成 StageB：78e4dc6

实际受测源码 `78e4dc6fb5410b71d256587fdd252b7635509926`／源码树 `4a351716cb07889e543268e40d4dac864277b0fb` 完成一次完整 `scripts/check.sh`（1790.296 秒）。访客前端 11 项、管理前端 251 项、产品静态与竞态检查、8 项合成打包回归通过；原生适配器普通与竞态测试各 658 项（192 项顶层，0 失败、0 跳过）通过。六目标 18 个仅编译产物、独立产品构建、四个传统包及两个原生包的严格复验通过；原生包逐字节复用对应 Linux 产品二进制。

工作流语法与 Premium 严格静态检查通过。获明确授权后 npm 审计为 0 漏洞，Go 为 0 可达、0 导入包漏洞；未导入 OpenPGP 包的 GO-2026-5932 模块公告仍保留。前后 1,264 个跟踪文件哈希及源码身份一致；后续文档提交不替换产物身份，本次未重跑长门禁或重建产品。

[当前完整 27 项功能与技术矩阵](overall-progress.md#当前完整-27-项功能与技术矩阵--2026-11-09)已按集成源码和受审、受测报告补入多目标与健康策略、静态服务、业务多用户认证、访客返回、有界长传输及图标搜索／导入／编辑／软删除恢复。仍为 **0 项完整验收、9 项部分实现、18 项计划或冻结**；网络唤醒仍仅规划。原生 Linux 是横切交付，不增第 28 项。

两架构原生安装、权限、终端初始化、服务启停与开机启动、新旧兼容均未运行（NOT RUN），可升级来源列表为空；OpenWrt procd／Synology／QNAP 未实现。严格业务 HTTPS 浏览器、辅助技术、原生输入法、往返缓存、真实设备、专业语言及长期性能资格仍缺，纯内核最终尾部持续阻塞 5 秒未证明。构建输入替换为管道的已审轻微问题仅对稳定私有构建输入暂存，库级非规范归档限制仍保留。详见 [StageB 证据](../packaging/native/linux-systemd/evidence/task6-stage-b/REPORT.md)。

当前已恢复在 Mac mini 独立 SSD 路径自主并行开发，公共文件合成与接受依检查点推进。下方旧日期的串行、仅 M02 或其他模块暂停要求保留为历史，不是当前调度指令。本次只更新本文件最新摘要与完整进度表，不改执行源码、历史原始证据、其他工作副本或原 Happy，不推送、部署或操作真实设备与安全设置。

<a id="最新串行检查点m02-受控-ipv6-后端与-dns--2026-11-02"></a>

## 历史串行检查点：M02 受控 IPv6 后端与 DNS · 2026-11-02

运行源码 aafa1f2；本轮仅 M02，其他模块暂停。旧乱序 CNAME Minor 已由真实乱序内联/跨报文唯一链专项闭合。原生 ::1 / 显式 fd00::/8 私网目标、IPv6解析器、纯AAAA与显式双栈、完整地址集绑定、确定性所选地址及原Host验证TLS贯通GUI预览/审批/启用/失败说明/停用恢复/重启锁定。连接失败不自动换族；集合或别名变化撤销，映射/作用域/链路本地/特殊及未批准地址拒绝。IPv6仅本轮后端，前端监听/来源管理面仍IPv4；更广IPv6配置仍在完整M02范围，未假称完成。

一轮独审发现 pending DNS/TCP/TLS 预检可在取消后继续网络活动，已用有界可取消上下文及关闭等待修复；退出/身份配置/TLS版本撤权均取消未提交预检，既有已提交业务不回滚。完整配置或历史含IPv6需Schema11，旧4..10兼容；旧73136f4读取器实测拒绝11，必须兼容备份回滚，不能删字段降级。

最终运行源码的真实浏览器IPv6+IPv4两流程、24主题语言组合/窄屏、干净源码ARM64镜像 `6f3c649957f8a690fe3ac0c42b378881b492090ff25970400b747abfb211e821` 的ULA IPv6专项、IPv4 DNS及旧M02容器全流程通过，自有资源已清理。离线18+2编译仅编译资格；Go公告0可达/0导入包、另1未导入模块公告。npm外部依赖元数据提交因自动审批拒绝，本轮未执行，不冒称新扫描通过；历史OS43High未重扫。151前端测试与构建通过，664.02kB单块警告保留。最终完整格式/静态检查/race通过：core375.220s、server22.207s；strictUI自动审计0问题。详见本轮证据。

M02/M05仍部分；全27模块仍0完整/9部分/18计划。NAS/软路由等原生设备、其他OS真实运行、远端CI、独立语言/视觉/辅助技术及生产私钥托管/真实证书/公网均未资格验证。M04 stash和3旧peer、MySQL/Redis未动；不上传交付、不推送发布。下一步仅M02多目标/健康检查/显式故障策略完整流程，不跳模块。[本轮证据](evidence/m02-dns-ipv6/README.md)。


<a id="最新m02串行cname-链与同解析器-tcp-回退--2026-11-02"></a>

## 历史M02串行：CNAME 链与同解析器 TCP 回退 · 2026-11-02

运行源码 **91bf248**（协议9ca5373、GUI1221fc7、一轮独审修复91bf248）。已贯通最多8跳内联/分步 CNAME、同一显式解析器的截断 TCP 回退、每跳/终值与负答SOA最短TTL、A/AAAA链一致性；地址集与别名链共同绑定审批，IP不变而链变也撤销请求及WS/WSS。原Host/TLS身份不改为别名终点。超深/循环/冲突/越界、畸形截断问句、TCP半前缀/不完整/超长帧/错事务/超时均拒绝；UDP消耗计入共享750ms期限，整体1600ms，无系统DNS/外部探测。

独审4Important已修复或补验：当前或历史别名链强制**Schema10**，直接DNS仍9；原0b454e3旧读取器实测拒绝10，不能删字段降级。审批意图先持久化，再释放全局锁进行DNS/目标预检；回来复核取消/到期/版本/身份/原作业/失败栅栏，并按ID更新回执，慢解析不再占管理锁，取消、其他配置/身份、关闭及并发原回执均有实测。TLS重批仍不能清DNS拒绝。4..9兼容，所有身份/日志/恢复编码保留10，需兼容备份回滚。

最终147前端、真实GUI24主题语言组合/窄屏/HTTPS/WSS/别名同IP撤销与停用恢复、干净源码ARM64镜像**6f102e4ecc557a904bbdae10b171ca6b49166faa19bfd8b0b48b4b59cc36ada1**、DNS专项及旧M02全生命周期容器回归通过。完整格式/静态检查/未缓存race通过：core373.209s、server22.098s；18+2仅编译非实机，strictUI审计0问题。Go0可达/0导入包另1未导入模块公告、npm0；历史OS43High未重扫不清零，新前端653.87kB构建警告保留。证据[evidence/m02-dns-cname-tcp](evidence/m02-dns-cname-tcp/README.md)。自有容器/卷/网络已清理，3旧peer/旧网络和M04stash未动。

M02/M05仍部分，全27仍**0完整/9部分/18计划**，其他模块暂停。DNS功能仍缺IPv6/混合族的受控端到端资格，以及超出当前严格解析器子集的兼容；DNSSEC、通用递归/DNAME/referral不因本轮而宣称支持。下一仅M02先收束IPv6目标与解析/CIDR/管理隔离/原身份验证的完整流程，再多目标/健康/故障/默认路由、剩余跳转与业务认证，依完整清单串行。生产托管/真实凭据/系统信任/公网、NAS软路由安装服务与OS/libc/资源实机、远端CI/人工AX语言验收继续待。无新物料交付/上传/推送/发布或真实账号网络设备操作。

<a id="最新m02串行受控后端域名与重绑定防护--2026-11-02"></a>

## 历史M02串行：受控后端域名与重绑定防护 · 2026-11-02

最终运行源码 **72f1fbe**（主实现529f9f0、GUI23864fd、独审安全修复6b5833c）已闭合受限 IPv4 A/AAAA 流程：指定私网/回环 DNS→服务端地址集合与 SOA/TTL 预览→绑定批准→原域名验证 TLS、实际仅拨批准 IP→变化/失败撤销请求及 WS/WSS→停用、未知原回执、重新批准与重启。DNS 预览不连后端 TCP，不用系统解析。客户端地址不作授权；IPv6/映射/混合/CNAME/截断/越界拒绝，无记录回答须有效 SOA 期限。服务级拒绝跨 TLS 重建保留，旧审批、换键重放及前端 TLS 解锁不能复活未决或失败规则；正常兄弟规则不受牵连。慢 DNS 下状态读取不再等待查询锁。

最终146前端、完整race **core351.507s/server20.448s**、真实GUI四主题六语/窄屏与 HTTPS/WSS/失败恢复、干净源码 ARM64 镜像76b6ede1…的 DNS 专项及旧 M02 全链路容器回归、自有资源清理全部通过。独审2P1+3P2和作者实测状态阻塞均有失败复现及一轮修复；严格设计审计0问题。证据[evidence/m02-backend-dns](evidence/m02-backend-dns/README.md)。18+2为编译，不是NAS/软路由/实体平台通过。Go0可达/0导入包另1未导入模块公告、npm0；历史OS43High未重扫不清零，Vite652.51kB警告保留。

Schema9含当前规则及历史快照，4..8兼容；旧版不能读取9或强制降级。确认已保存成功的服务可在重启后重新核对同址集再恢复；未决作业保持关闭，须停用再批准；TLS材料RAM锁独立。M02/M05仍部分，全27仍0完整/9部分/18计划，其他模块暂停。下一仅M02先补受控 CNAME/TCP回退及地址族等剩余DNS兼容，再多目标/健康/故障/默认路由、剩余跳转与业务认证；完整M02清单不缩水。生产持续托管/真实凭据/信任/公网、设备安装服务升级卸载/OS-libc低资源、远端CI/人工AX/语言资格仍待。无当前阻塞，无物料上传/推送发布、真实账号网络设备或旧服务操作；M04 stash/备份保留。

## 历史M02串行：单层通配完整受限闭环 · 2026-11-02

运行源码 **f0504cd**（主实现af0488b），单层 `*.例.test` 原始输入→规范ASCII审批/Schema8保存→精确优先SNI/Host路由/具体域名跳转→取消、未知原回执、停用、更新和重启锁定/新配对批准已闭合。只匹配一个子标签，根域/深层/公共私有后缀/管理域拒绝；精确域保留整域，停用或路径未中不回落，来源与明文权限不从通配继承。改匹配范围撤销同监听旧请求/WS/WSS，兄弟重连代价已在精确规则审批中提示；取消预览不影响连接。

最终143前端、完整race core343.092s/server22.066s、真实GUI四主题六语/窄屏及旧单证书回归、干净源码ARM64镜像22b75f5a…的实际HTTPS/WSS/308/精确来源零接触拒绝/Schema8重启/最终停用与自有清理全部通过；独审2Important已一轮RED→GREEN修复，严格设计审计0问题。证据[evidence/m02-wildcard](evidence/m02-wildcard/README.md)。18+2仅编译不算NAS/软路由/其他设备实机；Go0可达/0导入包另1未导入模块公告/npm0，历史OS43High未重扫不清零，Vite638.50kB警告保留。Schema4..7兼容，首次通配保存8后旧版不能读取/直接降级，须兼容备份。

M02/M05仍部分，全27仍0完整/9部分/18计划。下一唯一M02项依次为受控固定后端域名解析与重绑定/缓存失败边界→多目标/故障/默认路由→剩余跳转→业务认证与后续完整字段。深层/专家/多域兼容不因本子流程而删除。生产持续托管/ACME/真实凭据/信任/公网、物理设备/安装服务/升级卸载/数据/OS-libc低资源、远端CI/人工AX/语言/原生下拉仍未验。无当前阻塞，无物料上传/推送发布或真实账号网络设备旧服务变化，M04 stash/备份保留。

<a id="当前m02串行显式同端口httphttps--已验收受限闭环"></a>

## 历史M02串行：显式同端口HTTP/HTTPS · 已验收受限闭环

feat/m02-mixed-workflow，最终运行源码256cfb4（业务源码4ec5acf，风险提示避让标记修补）；精确域名明文许可默认关闭，完整GUI/API整组审批、取消/未知原回执、双协议/WS+WSS、撤权关闭已有明文连接、证书到期关闭全部连接、临时接收故障恢复和重启锁定已实测。独审P1/P2及根发现的WS撤权问题RED→GREEN修复；一项已知失败后保留尝试草稿的Minor如实保留。

完整门禁133前端、全量Go race core314.476s/server20.817s；干净源码ARM64镜像0c8becb3…完整构建/真实生命周期（含8秒证书到期）、最终浏览器及原单证书回归、严格设计审计0问题通过，自有资源清理。M02/M05仍部分、27模块0完整/9部分/18计划；仅M02继续，下一明确HTTP→HTTPS/同端口重定向及路由语义。无物料上传/推送发布/真实凭据网络或旧服务操作，M04 stash/备份保留。详见[evidence/m02-mixed](evidence/m02-mixed/README.md)。


## 此前M02串行：显式SNI多证书完整流程 · 已验收受限闭环

分支feat/m02-sni-workflow；后端0c78d47、界面7620f63、最终运行源码1d491d0（审计共享类标记，业务源码1338a73）。已实现同监听完整域名→证书显式映射、Schema5无降级、整组原子审批/更新、未知SNI/域前置拒绝和重启锁定；实际GUI双域HTTPS/WSS、失败保旧、未知重登录只读核对、停用/重启/重新导入与旧单证书回归通过。独审两处故障已RED→GREEN修复，完整门禁131前端+Go race core296.759s/server21.345s通过。精确干净源码ARM64镜像e4d09573…完整构建及真实双域容器生命周期已通过，严格设计审计0问题，自有临时资源已清理。证据[evidence/m02-sni](evidence/m02-sni/README.md)。

仅M02开发，M05为必要依赖；M04独立stash bb5792fc08dc5b0769ec9c822642439102c057a9及bin/m04-freeze-20261101保持。下一仅在本SNI闭环验收后进入显式同端口HTTP/HTTPS组合，不切模块。真实持续托管/解锁、用户密钥/ACME/系统信任、公网和旧服务均未操作；原生NAS/软路由要求见[设备矩阵](platform-installation-matrix.md)，编译和Docker不冒充实机资格。


## 实际TLS协议的内存传输验证（生产接入边界已明确）

已以进程内短期合成材料/net.Pipe完成真实TLS1.2/1.3 × Ed25519/P256/RSA2048握手及二进制加密往返；显式独立测试CA、标准链/主机/时间校验、库存DER/SPKI/key pin、错误信任/身份/算法版本/提供方拒绝、取消/超时/关闭、轮换新旧连接和撤销均有实际协议测试。排队取消与签名尚未退出提前释放租约问题已RED→GREEN修复，握手join后才移交/释放。证据[evidence/memory-tls](evidence/memory-tls/README.md)。

最终门禁：完整Go race core248.573s/server19.523s、95前端/格式/lint/类型/构建、六目标18编译及额外Windows/Linux核心测试编译、workflow/真实浏览器通过；1c1cebb干净源码ARM64镜像a45932b5…及既有完整隔离Docker回归通过，自有临时资源确认清理。Go0可达/0导入包+1未导入模块公告，npm0；无新OS扫描。

actualTLS:true仅指synthetic-memory-tls，externalListener:false/productionReady:false/testRootsOnly:true；无实际前端监听/用户私钥/生产提供方/ACME/系统信任/API/UI。生产接入需用户选择真实托管/解锁/备份反回滚与实际前端/信任部署配置，不能用测试根或合成因子代替。当前已达该边界，不继续无限合成TLS层；下一优先M08+M02 Web访问日志及保留轮转，备用M06类型化内置调度，均沿已定全量台账且只用隔离数据。M02/M05仍部分，全27仍0完整/8部分/19计划；OS43High/模块公告/平台/远端CI/人工资格保留。


## 合成共享监听TLS绑定模型（不是实际前端TLS）

已实现独立用途封印、同监听全部规则/域名覆盖、当前模型版本及源版本校验、单次审批与核心一次性原子替换。模型租约可并发借用，替换后旧租约保留不可变旧版本至释放；已知准备/验证失败保留旧绑定，替换后未知结果阻断新获取，回滚必须新审批/新版本。源撤销/过期、规则变更/删除、晚到/重复回调、日志失败与重启不恢复绑定已测。独审清理失败跨监听传播缺陷已RED→GREEN修复；见[evidence/shared-tls-model](evidence/shared-tls-model/README.md)。

最终门禁：完整Go race core236.015s/server22.240s、95前端/格式/lint/类型/构建、六目标18编译及额外Windows/Linux核心测试编译、workflow/真实浏览器通过；1436a19干净源码ARM64镜像65faec81…与既有完整隔离Docker回归通过，自有临时资源确认清理。Go0可达/0导入包+1未导入模块公告，npm0；无新OS扫描。

本轮无TLS套接字/cryptoTLS配置/真实私钥/提供方/ACME/UI/API/MCP/额外挂载；模型声明actualTLS:false和activationAvailable:false，不能认为既有HTTP已被加密。实际TLS握手/信任/WS方案仍未实现。下一安全阶段：进程内合成材料与内存传输的协议适配测试；真实前端开放/生产托管另验。M02/M05仍部分，全27仍0完整/8部分/19计划，历史OS43High/模块公告/平台/远端CI/人工资格保留。


## 合成事务日志与崩溃后历史核对（非生产恢复授权）

新增可选私有、独立认证的非秘密事务日志；意图必须先经文件同步/原子替换/目录同步才可发布，结果持久化不确定时返回unknown并阻断继续。七个真实SIGKILL子进程窗口、18个网关写故障窗口、并发/损坏/权限/回滚/会话撤销与脱敏已测试；恢复后仅当前同主体/身份纪元的已认证管理员查询可信提供方历史，不能重放、接管旧会话审批或开启TLS。证据[evidence/signer-journal](evidence/signer-journal/README.md)。

最终门禁：完整Go race core219.412s/server20.707s、95前端/格式/lint/类型/构建、六目标18编译及额外Windows/Linux核心测试编译、workflow/真实浏览器通过；8a69271干净源码ARM64镜像355a2b3d…及完整隔离Docker回归通过，自有临时资源确认清理。Go0可达/0导入包+1未导入模块公告，npm0；无新OS扫描。

生产日志认证方与签名器仍未配置；无真实私钥/凭据/ACME、额外挂载或对外入口。未配置独立反回滚锚点，因此重开日志永久只读核对，不允许恢复发布；有效旧备份可能遮蔽后续历史，缺失记录不等于未执行。实际进程崩溃证据为Mac ARM64，不代表物理断电、远端provider或其他原生平台。M02/M05仍部分，全27仍0完整/8部分/19计划，OS43High/模块公告/其他资格缺口保留。

下一安全小阶段按既定M05→M02计划进入合成共享监听TLS绑定与失败保旧契约；真实提供方持久性/托管/审计/反回滚及生产接入继续单列，不以日志替代真实授权。


## 合成签名器引用事务（内部，非生产托管）

已实现受限RAM暂存→独立审批→单次提交/取消及元数据回执查询；主体/会话/身份与配置版本、证书/签名器版本、源代次/发布头和同监听全部HTTP规则绑定。实际配对证明不替代审批；未知结果保守保留、同键不重放、监听隔离、锁定轮换/过期/撤销/并发均有合成测试。生产提供方仍nil，无新增HTTP/UI/MCP/私钥持久化或TLS激活；confirmed仅指历史合成元数据发布。证据[evidence/signer-reference](evidence/signer-reference/README.md)。

最终门禁通过：完整Go race core191.277s/server19.335s、95前端与格式/lint/类型/构建、六目标18编译、workflow、真实浏览器流程；8dce75f干净源码ARM64镜像598153ba…及完整隔离Docker回归通过，自有临时资源确认清理。Go0可达/0导入包+1未导入模块公告，npm0；未重扫OS。

跨重启的事务持久恢复尚未实现；RAM丢失后不推断授权。下一安全阶段是非秘密合成事务日志与故障重启核对，然后再进入受限合成TLS监听；实际凭据登记、生产托管/审计/备份反回滚仍需独立闭环。M02/M05仍部分、全27仍0完整/8部分/19计划，OS43High及平台/远端CI/人工资格未消除。


## 合成证书/签名器配对契约（内部只读）

新增默认未配置的内部签名器引用/租约契约，合成测试覆盖Ed25519/P-256/RSA-PSS真实随机挑战、精确证书材料指纹、身份/会话/对象/配置版本绑定、锁定轮换停用、取消/并发/清理与错误恢复。无HTTP/UI/MCP入口、私钥输入持久化、真实凭据或前端TLS；报告不构成审批/授权，信任和吊销未验证。独审修复旧元数据指纹信任缺口并明确点时观察、回调协作和内存清理边界。证据[evidence/signer-pair](evidence/signer-pair/README.md)。

实际门禁：完整Go race core189.222s/server19.705s、95前端/格式/lint/类型/构建、六目标18编译、workflow、真实浏览器全流程均通过；cd8a586干净源码ARM64镜像67ab9ef6…与完整自有隔离Docker回归通过并确认清理。Go0可达/0导入包+1未导入模块公告、npm0；无新OS扫描。

M02/M05仍部分、全27仍0完整/8部分/19计划。下一安全范围为合成暂存/审批/未知回执事务及共享监听全部受影响规则权限，不自动接入真实提供方或启用TLS。原OS43High、平台/远端CI/人工资格缺口保持。


## 现有M02综合用户流程验收 · 检查点b3693bd

已将现有能力作为一条真实流程验收：共享根/路径/独立域名规则、固定头与CORS实际读取、从代理草稿复制重定向、取消与提交成功但回执丢失、三轮跨规则编辑重载、范围只读/越权写/管理隔离、上游断开后停用并修复为验证HTTPS、24偏好/窄屏键盘，以及真正停止子进程→同一隔离状态重启→旧会话401→重新登录→配置恢复，逐规则停用不回落、最后端口ECONNREFUSED均通过。

本轮无产品代码缺陷或新功能修改；修正的是测试夹具的归属判断、私有临时目录边界、异常清理与测试误把只读管理GET当Origin写拒绝。完整Go回归/vet（产品未变、有效缓存）、95前端测试/门禁、明确fixture race、占端口负测、矩阵/actionlint/禁导入检查均通过。b3693bd干净源码ARM64构建及完整隔离Docker回归exit0，自有资源清理，产品镜像仍f6a05fb1…；Go0可达/0导入包+1未导入模块公告、npm0，OS历史43High保留。证据evidence/m02-journey。

M02仍部分、全27仍0完整/8部分/19计划。本轮随后仅完成M05→M02TLS私钥链路现代码盘点及A/B/C可执行计划，未启用生产提供方/前端TLS或真实签发。下一安全任务：证书/签名器引用配对契约与合成数据RED，先解决暂存/审批/锁定/所有受影响共享规则权限，再推进隔离TLS；账号恢复/人工凭据步骤和M08/M06等不丢。其他平台/远端CI/原生下拉/AX等仍待，无新物料或真实服务权限变更。


## 显式公开响应头读取 · 核心c11e966／完整源码86a4a11

已实现审批绑定的额外公开响应头读取名单：明确非通配、大小写去重/原始ASCII/资源限制、敏感名称组件与保留头保护，最终获准Origin单值输出，预检/无Origin/错误与尾部不放宽。固定公开头值不变，可读动态公开元数据；浏览器内建可读头仍可读。关闭CORS保留上游Expose，动态值需操作者确认公开，已交付/缓存数据不能追撤。共享规则/审批复制/停用更新/未知/重启边界保持。

已验证95前端测试与格式/lint/typecheck/build，真实浏览器读取固定/动态/ETag、隐藏未列/Auth/Cookie、内建Content-Type、停用更新新增Content-Disposition及关闭后恢复上游；原CORS回归/24偏好/窄屏Tab均通过。完整Go race184.770s/server18.598s和更强新字段定向测试通过，最终86a4a11整套race/vet/actionlint均exit0（core186.314s），见evidence/cors-expose/results.md。86a4a11干净源码ARM64镜像f6a05fb1…完整构建/隔离容器烟测exit0，HTTP80/验证HTTPS443/预检与拒绝/公开读取名单/关闭恢复/尾部/gzip/101/重启及宿主127通路均验，自有临时资源清理确认。独审修复敏感别名并复核无阻断，设计审计0；Go0可达/0导入包+1未导入模块公告，npm0，OS历史43High不清零。

当前M02仍部分，全27仍0完整/8部分/19计划，IDNA/凭据/专家字段/平台等未验项保留，无外发物料或真实账户网络操作。下一步按m02-completion.md整块优先级：现有M02合并用户流程验收→M05/TLS私钥安全链路→账号剩余恢复与人工资格；并继续M08/M06等全量台账，停止无限拆CORS小开关。


## 精确 Origin 跨域策略 · 核心bd460b0／完整源码60357fc

已实现逐规则、审批绑定的可选公开响应共享：精确规范源、方法/请求头白名单、凭据拒绝、本地预检、Vary/Max-Age0/no-store，以及上游跨域头/尾部覆盖保护。默认关闭明确保留上游策略；启用后由Happy接管，不反射任意源。无Origin普通请求仍可用且受原ACL，跨域不等于认证或CSRF防护；WebSocket仍守原同源策略。草稿/审批深复制、启用变更先停用、共享规则/未知/重启保护均保持。

已验证：94前端测试及格式/lint/typecheck/build，真实不同回环Origin浏览器GET/JSONPOST/预检/凭据与方法拒绝、24偏好/窄屏Tab，原固定头浏览器回归；完整Go race185.690s/server18.937s、更强无Origin/预检TCP计数定向测试及最终60357fc整套race复测均exit0（core186.867s），证据见evidence/cors。60357fc干净源码ARM64镜像a77e3d9b…完整构建/容器烟测exit0，HTTP80/验证HTTPS443/零上游业务请求的预检与拒绝/尾部/gzip/重启和既有宿主127通路均通过，自有资源清理确认；独审与最终设计审计0阻断。应用Go0可达/0导入包+1未导入模块公告、npm0；OS43High未消除。

未完成：IDN A-label、映射IPv6、完整跨域凭据/Expose高级字段及其余M02；远端CI/其他原生平台/原生下拉弹出人工验收仍待。全部27模块仍0完整/8部分/19计划，无物料外发/发布/真实账户网络变更。下一有界候选：向已批准Origin明确开放选定的公开响应头读取，禁止通配与Cookie/认证/管理字段暴露；保持完整CORS与认证/TLS/路由/协议平台清单。


## 反代固定响应头 · 核心ba9dce1／完整源码3e0d77c

已实现代理独有的审批绑定固定公开响应头：8项、名称/值/总量限制、ASCII与重名校验、保留Cookie/认证/连接/压缩/CORS等；最终上游非101响应单值替换，尾部不能覆盖，其他多值/普通Cookie/正文保持。审批与界面数组深复制、启用变更先停用、共享规则隔离、保存未知保护和重启恢复均纳入测试。工具摘要只返回名称与指纹，不返回值；四主题六语原生行编辑、错误定位、未知锁定和取消/复制/重载可用。

已验证完整Go race（core184.537s/server19.301s）和最终提交缓存复核、92前端测试/格式/lint/typecheck/build、真实配置与共享UI浏览器/24偏好/390pxTab、vet/6目标18编译产物/actionlint/独审/严格设计审计。3e0d77c干净源码ARM64镜像be110eec…完整构建及隔离Docker烟测exit0：HTTP80/验证HTTPS443单值、gzip字节/长度、尾部过滤、配置固定头的101/WS、停用更新/重启和宿主127既有流程均通过，自有临时资源清理确认。详见evidence/response-headers。npm当前0，Go0可达/0导入包、1未导入模块公告保留；OS43High不宣称消除。

未完成：完整请求/响应头、跨域、业务认证、其余M02字段与平台资格；原生下拉人工验收/远端CI/其他OS运行仍待。全部27模块仍0完整/8部分/19计划，其他平台与原范围不缩水，无新外发物料/发布/真实身份网络变化。下一有界任务建议为精确Origin跨域业务策略，保持凭据禁用默认与预检/管理隔离，独立设计与验收。


## Controlled redirect paths — core0e11f6b/source6385e4b

One terminal path token expands through structured approved URL.Path only, preserving origin/Target and all prior guards. Six new native path functions and16redirect/12shared cases pass; full native race182.762s/core19.122server, final same-source cached race exit0;90frontend/full gates and actual path+fixed browsers/24prefs/narrowTab pass. Clean exact6385e4b ARM64 image015069e1… full Docker Unicode exact echo/client follow/noTargetpreflight/valid-source encoded400/stop/restart/source/shared management tests exit0 with cleanup. Independent reviewer summary/selector/trailing-prefix regressions reproduced/fixed. Evidence/redirect-path retains results/limits/rollback vocabulary restriction. Native popup Arrow stillmanual; OS43High/unimported module/platform/remoteCI/fullM02 remain open,27count0/8/19 unchanged. No new materials/push/real services. Next: fixed proxy response-header policies with reserved-header guards.

## Fixed redirect — coref2cc06c / sourceaa33f7a

Sealed fixed URL/status/query action, no destination connection/transport, management cookie-host (not port) separation, credential/body refusal, source/graph/shared stop/fence/restart and safe read-summary limits implemented. Full native race and focused16redirect+12shared cases pass;87frontend gates pass. Real browser default/drop/preserve/status/review/unknown/disable/diagnostics/copy/reset/24preferences/390px Tab/Shift+Tab and actual distinct-realm cookie-free client follow passed; old shared/Host flows still green. Native select Arrow popup selection fails even bareHTML in this headlessMac runtime: explicitly unqualified/manual, not hidden as pass. Clean committedaa33f7a ARM64 image4b27b927… full owned Docker lifecycle/private client-follow/source/noTCPpreflight/host127 shared redirect-proxy/header/manage tests exit0 with cleanup. Exact-source complete race final rerun exit0(core186.673s); see evidence/http-redirect for final output. No real credentials/settings/network/oldpeer/engine operations, uploads or publication. M02 partial and27module count0/8/19 retained; OS43High, required-module advisory/platform/remoteCI limits open. Next bounded capability: fixed-origin controlled path variables, not arbitrary destination expansion.

## Shared HTTP milestone — core50b94c9 / UI939746b

Implemented independently approved/stopped HTTP rules sharing a listener, authority+longest segment-prefix routing, stopped match reservation/no fallback, per-selected-rule source checks, scoped binding changes, management chains, saved snapshot publication and fault/stream cleanup. Twelve focused native tests cover these paths; full Go race passed and84frontend tests/full gates passed. Real browser shared create/copy/conflict/unknown receipt/no replay/cancel/24prefs/narrow passed. Independent findings (stage initialization race, unknown-success saved-name editability, missing strict path impact copy) were reproduced/fixed/reviewed. Source and production permissions unchanged; no external packaging. Final committed-source939746b git-archive cleanARM64 imagea87de484… build and full owned Docker host127 shared domains/HTTPS/WS/source/management/restart both exit0; own resources removed. Evidence/shared-http records exact limits; M02 remains partial and full27-module count0/8/19 unchanged. Next bounded capability: approved fixed-target redirects with encoding/query/loop/management checks, not more generic network foundations.

## 2026-11-01 exact business Host workflow complete — sourceeaba06e

This bounded slice is verified through actual GUI/API and clean-source nativeARM64 Docker host127 tests: exact domain/port/path, preserved upstreamHost, strip or actual socket-only forwarding metadata, spoofedHost/header/Origin denial, management separation, stop/restart/expired authorization. Old literal mode remains green. Independent review's source-test false positive and cross-object omitted-field carryover were fixed; the latter has actual old-dist RED/currentUI GREEN, shared complete replacement for initial/logout/load and83frontend tests. FullGo race and appropriate local checks passed; runtime/platform/security limits are explicit in evidence/proxy-host/README.md. No new materials uploaded under latest user steering; old v4 preserved. Next planned business task: same-listener multiple rules with clear precedence/conflict/default rejection, per m02-completion.md. Still0fully accepted/8partial/19planned modules, prior OS43High open and no global/real-service changes.

## 2026-11-01 M02 real proxy workflow — source84c38b8, Libraryv4

Final delivery closure: complete source84c38b8 ZIP SHA256b87dd3befe11efad548d40ad2f5d6ad44df1f561cbcedbf236b7ee6514841d66 clean-extracted builds exact ARM64 image8dca87f5. Its package-local full lifecycle/private80/443/path/diagnostic/host127 ingress smoke exits0; own resources removed. Final embedded UI was rebuilt after dist copy, and four same-data theme screenshots plus390px required-help/orb nonintersection were actually verified. Four Library files are confirmed with metadata: sourcev4, checksumsv3, network guidev3 and new proxy guidev0. See evidence/proxy-workflow/delivery.json and library-delivery.json. Existing main OS43High remains open; new image OS scan not rerun. Remote CI, native NAS/x86/new AMD64 ingress and advanced M02 remain unqualified. Earlier implementation checkpoint below is preserved history; package verification is now complete.

Implementation and actual internal Docker/browser paths are green: HTTP80/verified HTTPS443 targets, single segment-prefix/strip rules, scoped passive observations, approval/disable/restart and unknown committed receipt reconciliation. Full native race passed; reviewer-requested stop-gate and read-summary corrections were separately race-retested.80 frontend tests and Node24 lint/typecheck/build passed; actual24 theme/locale/browser/narrow/failure/stop flow passed. Final screenshot review compacted diagnostic metadata and marked essential rule help as an orb-avoid region. Final clean source/package build and smoke are verified by the closure above. See evidence/proxy-workflow/README.md for final evidence and limits. Existing OS43High, remote CI, NAS/AMD64 ingress and advanced M02 features remain open. No external deployment or real identity/network changes.

## M05 public export/pre-import inspection —1ffa33b /2356740

Authorized public exports now bind name/configuration version/SHA256, validate exact bytes/metadata before Blob preparation and expire/revoke local links on lifecycle changes. Actual native browser downloaded440bytes identical to saved v3/hash; no private key or trust/TLS operation. The next useful unit also exposes existing file inspection before import with distinct not-imported metadata/shared report and visible stale-read refresh.

Independent review approved with no actionable findings. Actual long48character filename testing fixed narrow overflow through scoped wrapping, preserving the table's own scroll. A test-setup read-admission race was corrected without weakening production limits;20 repeated export/concurrent runs passed. Full final gate119 Go functions plus seeds/race,27frontend, lint/TS/build/vet; Go/npm0, six compiles, actionlint0/UIaudit0.24 browser preference combinations retained file report/hash; expiry/navigation/logout, future/expired/mismatch/private-marker, stale export/read recovery and audit Blob regression passed. Full evidence: evidence/certificate-export.md.

The public-only decision permits disabled/expired diagnostic snapshots; this is not trust, live-state or revocation of delivered bytes. Full table stays0 complete/7 partial/20 unimplemented. Controlled path/other formats, private-key lifecycle, ACME, TLS/trust/revocation and other modules remain. Stable sync and candidate verification follow the evidence commit.

## M05 approved public inventory/UI —22ba495 /7eeb623

Public PEM now persists as scoped, approval-bound passive inventory with validated fingerprint, enable/disable, exact historical restore, restart and real six-language/four-theme UI. No listener, private/user key, trust-store change, TLS deployment or ACME call is introduced. Shared per-module receipts and request gates protect cross-view pending/unknown and stale responses.

Fresh review found deterministic state-capacity exhaustion creating unknown jobs; the regression failed first, then shared pre-write running/desired/terminal admission plus recovery headroom fixed it. True I/O uncertainty still fences. Browser testing fixed narrow grid overflow and stale unknown/error/orb feedback after a confirmed success. No unresolved findings or deferred minors.

Final:115 Go Test functions plus seeds under race,24 frontend tests, format/lint/typecheck/build/vet;10 certificate repetitions;375969 bounded fuzz executions; Go/npm scans0; six compiles; actionlint0; strict UIaudit0; four unsigned checksum/SBOM candidates verified. Native UI import→disable→restore3, rebuilt restart hash and all6×4 preferences were tested. Actual Gateway transport fixtures verified old preview discard and unknown receipt cross-module blocking/recovery to7. Both local hosts and the test tab were closed. See evidence/certificate-inventory.md.

Full table remains0 complete/7 partial/20 unimplemented. Next M05 units retain public export/path, secure private-key lifecycle/pairing, ACME validation/renewal/deployment and old-certificate protection; no real private credentials or deployment permissions have changed. Stable sync is verified after this evidence commit.

## Previous inspection checkpoint

## M05 public inspection API checkpoint —87f1948

The M09 documentation/stable sync completed at23dac20f221efd16e431920cc25a45a906d4e585; both checkouts were clean, tracked-file sync verified and native hashes matched. The next independent unit now implements actual authenticated POST /api/certificates/inspect using pinned standard-library PEM/X.509 parsing, with strict content/chain/hostname/time/resource boundaries and explicit no-trust/no-revocation/no-deployment/no-key-possession results. This is ephemeral caller-supplied material, not a saved inventory import. No new certificate screen exists yet; existing UI is unchanged.

Independent review found invisible directional/zero-width identity formatting; a synthetic regression first failed and then passed after rejecting all non-printable Unicode. Final fullcheck:106 native Go Test functions plus fuzz seeds under race,19 frontend tests, lint/typecheck/build/vet; final10s fuzz335356 executions PASS; Go source scan0; six compiles; actionlint0; four unsigned package checksums/SBOMs verified. Actual native HTTP returned correct synthetic hostname/self-signed observations, rejected private material and left state unchanged; host exited0 and16667 refused connections61. Full evidence: evidence/certificate-inspection.md.

All27 modules remain:0 complete/7 partial/20 unimplemented. Next is M05 approval-bound durable inventory/import and real six-language/four-theme UI, then secure private-key provisioning/TLS. Task2 remains open and requires an expanded executable schema/fault plan. No additional permissions are needed for that isolated development. No remote or non-Mac runtime claim.

Previous accepted code: **d2d8e73** (UI) and **3a14fae** (core/API), M09 family-priority/fallback and same-object historical restore. Full evidence: evidence/ipdb-order-restore.md; complete scope/technology table: overall-progress.md. Prior checkpoints below are historical, not current failures.

## M09 order/restore continuation completed

Approved per-family priorities, truthful empty-only fallback and scoped trace, historical revision/current-base binding, verified retained blobs, operation-aware durable idempotency and same-object restoration now work through actual API/UI. Restoration creates a new configuration version and preserves other current objects. Independent review's stale-preview issue was reproduced RED and fixed with version/epoch checks; required disabled-duplicate trace coverage was added. Real synthetic browser and final native-binary checks verified restored hash/trace, no-match/disabled behavior, stale review removal, restart and cancellation.

Final local gate:99 native Go test functions plus fuzz corpus seeds under race;19 frontend tests;20 repeated order/restore runs (core78.597s/server17.124s); bounded10s/two-worker fuzz6682 executions PASS; Go/npm scans0; strict UI audit0; six compile targets; actionlint0; four unsigned checksum/SBOM packages verified. No non-Mac runtime or real geolocation dataset/performance qualification is inferred.

User-requested screenshots were successfully archived and the parent confirmed delivery. Library IDs: libfile_d6fa1cb5ed488191bbfa31bdd0ebbb1c (overview), libfile_f8121013c36c81918e843a5a7e65015b (IPDB/restore), libfile_619f014eed7c8191baddf9f0cd24a7ab (cangqiu/read-only test adapter). The temporary execution disconnect was recovered without resetting code or duplicating uncertain writes. The isolated hosts/tabs were stopped/closed after final checks.

All27 modules remain required:0 fully accepted,6 partial,21 unimplemented. M09 retains other formats/rights, updates/retention, log/Web/rule integrations, larger data and native platforms. Next module: M05 public-certificate import/inspection foundation before private-key provisioning and frontend TLS; no private credentials or system trust/network changes are authorized. Stable sync is verified separately after the documentation commit.

Previous M09 checkpoint:  **0ad7d0a** (UI/guards) and **63f807a** (IPDB core), M09 offline XDB import/versioned lookup. See evidence/ipdb.md and overall-progress.md. Earlier checkpoints below preserve historical RED results and older scope; they are not current failures.

## Earlier M09 import/query checkpoint

Official Lucky formats/provenance were researched, and the unmodified official ip2region Go binding is pinned by revision/checksum with its elected MIT notice and candidate SBOM entry. No real geolocation dataset or private network inventory is bundled. Official maker synthetic IPv4/IPv6 fixtures verify a standards-conforming XDB adapter, not invented-format compatibility. The same gateway now previews/imports/enables/disables IPDB configuration objects without a network listener; approvals bind metadata/content hash/session/version/expiry, and private fsynced blobs are verified on restart. Literal-only scoped queries return original file checksum and configuration version; ambiguous persistence blocks reads/new writes rather than relabeling old data. Import, lookup, file/CPU/memory/storage admission is bounded.

The actual UI uses shared review controls, six message catalogs, four source themes and central cross-view mutation/unknown guards. The receipt survives forced reauthentication; both pages remain blocked until original terminal-job readback. Tests and real browser checks found and fixed hostile one-past XDB reads, reused-blob durability, quota/version attribution, Vue fragment visibility and guard lifecycle issues. Independent final review reported no material blockers. Native binary UI/API smoke uses only a synthetic private loopback directory.

Validation: **84 native Go test functions plus fuzz corpus seeds under race**,16 frontend tests, format/lint/typecheck/vet/build,20 repeated M09 race runs (core26.639s/server13.001s),10-second/two-worker fuzz campaign (9486 executions, PASS), actual Go/npm scans0, strict UI audit0, actionlint0, six cross-compiles and four verified unsigned candidate archives with checksums and binary/web SBOMs. Native Windows/Linux runtime, dataset licensing/full-format compatibility and performance/RSS remain unqualified. The final64-query admission addition passed the complete quality/race gate; repeated/fuzz numbers refer to the earlier identical parser plus admission-cap regression in the final gate.

All27 modules remain required:0 fully accepted,6 partial,21 unimplemented. M09 still needs other formats/dataset rights, priority/fallback, source updates, version restore/retention, log/Web/rule integration and large-data/platform qualification. Next executable work is those M09 ordering/recovery contracts, then the domain/certificate/proxy chain. Local workflows include M09 negative/fault checks and weekly bounded fuzz; no GitHub remote creation, push, hosted CI, signing, release, deployment, system network changes or real new credentials occurred.

Base: 8ab3af6. Work continues in the same project; no environment rebuild or user-file reset.

## Compiler gate cleared with evidence

Official release feed, support policy and highest-risk official advisory JSON were independently checked. Go1.27.3 darwin/arm64 official archive SHA256 matched before extraction. Project-local toolchain selection and scanner child processes use the exact pinned SDK without modifying global Go, Homebrew or PATH. Global Go remains1.25.6. Actual govulncheck v1.9.0 source scan after HTTP implementation: **exit0, No vulnerabilities found**. Provenance/fix ranges: evidence/toolchain.md; current and historical reports remain in evidence/.

## Independent safety review and fixes

A separate reviewer reproduced two persistence faults. A post-rename failure could leave stale memory and allow the next edit to overwrite committed desired state; a failed terminal save could leave a forever-running receipt. Added a production storage-writer abstraction and real file fault-injection tests. Both now fence new writes, retain unknown result state, and require restart/reconciliation. Same-key original receipts remain readable. Additional regression coverage rejects missing schema, duplicate saved names and forwarding cycles; exactly one concurrent approval wins its configuration version. Disabling a quiet TCP service releases both ends and workers. Connection admission is bounded before worker creation (128 globally /64 per service).

## Windows boundary

Implemented zero-sharing CreateFile handle lock, released on Close/process exit, with a Windows-only test and amd64/arm64 test-binary cross-compiles. Native execution is not possible on this Mac and no remote CI has run. The weekly/manual workflow has a narrow native Windows lock job. Remaining credential ACL and directory-durability adapters prevent a full Windows-use claim.

## Next real capability delivered

M02 now has a working HTTP reverse-proxy slice, through the same typed Spec, preflight, bound approval, durable intent/apply/verify/audit and GUI. Legacy Kind omission remains TCP. Targets/listeners are literal loopback high ports; arbitrary Host, absolute-form forward-proxy requests and CONNECT are rejected. Reserved management cookies cannot reach upstream or be set by upstream responses. Protocol changes at the same active address require a new port or explicit disable. HTTP/connection/header/time budgets are bounded. HTTPS/ACME/static sites/advanced rules and the rest of27 modules remain in the full ledger.

## Actual evidence

Full Go1.27.3 format/vet/race and all owned Go tests passed; frontend format/lint/typecheck, 7 unit/contract/theme tests and production build passed. Real HTTP tests cover response/path/query forwarding, cookie isolation, non-forward-proxy behavior, restart and protocol conflict; real TCP/ACL/approval/retry/recovery tests remain green.

Background browser created http-browser 127.0.0.1:18081→127.0.0.1:19091 using HTTP select→preview(kind=http,version2)→explicit apply→version3/succeeded/listening. A separate background tab returned `Real HTTP upstream: /demo?actual=1; management_cookie_received=False`. The upstream tried to set the management cookie; a subsequent authenticated management-state query still succeeded. This proves the observed chain and reserved-cookie separation, not general public access or full Web-module completion.

Final compile/workflow/package/audit evidence and commits are appended at phase end. No GitHub remote, push, release, credentials, deployment, system network or persistent service was created. Next: remaining Windows store/credential safety and API recovery hardening, then domain/certificate/proxy expansion against the tracked baseline; no new start authorization is needed.

## Additional independent network review addressed

A second focused review of the new HTTP/budget integration reproduced two regressions: HTTP101 upgrades could escape normal Server.Close tracking, and the admission wrapper hid TCP CloseWrite. Both were reproduced RED in project regression tests. This initial HTTP slice now rejects Upgrade/101 explicitly before hijacking (WebSocket remains a tracked, visibly unavailable feature), and the capped connection forwards half-close through an interface. Both tests and the full race suite pass. This avoids claiming unsupported upgraded tunnels are safe.

The fixed Windows handle implementation compiled for both amd64/arm64. Ordinary CI still tests Ubuntu; weekly/manual native Linux/macOS checks and a narrow Windows handle test are separate. Formal publishing remains unimplemented and approval-gated; candidate workflow only builds unsigned review artifacts, checksums and scoped SBOMs.

## Final local verification

29 native Mac owned Go tests pass under Go1.27.3 race; the separate Windows-only lock test is cross-compiled, not counted as locally executed. All7 frontend tests, Prettier/ESLint/typecheck/build pass. Six cross-target binaries compile; actionlint passes. Four patched validation-only archives contain Go1.27.3 core inventory and npm production CycloneDX with matching checksums.

Archive verification found macOS AppleDouble/xattr entries could match a JSON inventory filename. Added an explicit metadata-free archive mode and a verifier for member paths, metadata exclusion, required files, both JSON inventories, pinned compiler version and checksums. The verifier reproduced failure before the fix and passes after regeneration; the candidate workflow now runs it. No candidate archive is published.

Final gate rerun after independent-review fixes: govulncheck v1.9.0 exit0 / No vulnerabilities found; npm audit0; actionlint0; six target builds0; metadata-free candidate verifier0. Temporary manager/proxy/upstream fixtures and background tabs are shut down; no persistent service remains. Full27-module/platform qualification remains unfinished.

Compiler lock is enforced in both .go-version and go.mod minimum1.27.3, in addition to process-local wrapper selection and CI setup pins. Direct older-Go invocations must select the patched SDK or fail rather than silently producing an unpatched binary.

## Next authorized continuation started

Implementing verified HTTPS upstreams (per-service public trust only) and bounded opt-in WebSocket through the same gateway. No new user private credential is introduced and no OS/browser trust store is modified. HTTPS frontend certificate/vault/ACME remains explicitly pending, rather than generating a production key without user material. The focused plan is docs/superpowers/plans/2026-10-29-happy-tls-websocket.md.

## Verified HTTPS upstream and WebSocket continuation delivered

Extended M02 through the existing gateway and real GUI with verified HTTPS upstream, isolated public trust policy and bounded opt-in WebSocket. Server approves exact policy parameters; no private key/import/vault or frontend HTTPS claim. Both tunnel ends close on disable/retarget/lifetime, including pending handshakes; restart restores desired HTTPS service. Model/tool summaries omit PEM content. Nine frontend and39 native Go tests pass, full race plus20 repeated rounds; source scans0, six compile targets and workflow syntax pass. Independent final review found no important issues, with its socket-execution limitation recorded. Background browser observed echo:happy through TLS and closed after approved disable; temporary processes/ports/tabs cleaned up. Full details: evidence/tls-websocket.md.

The previous paragraph describing rejected WebSocket upgrades records the earlier phase; opt-in support now supersedes that limitation while all unsupported upgrades remain rejected. M05/frontend TLS/ACME, full module inventory and Windows qualification remain pending. No remote GitHub workflow run/publication is claimed.

## Managed static-site continuation

Implemented real M02 static serving through the existing typed gateway and GUI. Only `data/sites/<id>` public assets can be imported. Bounded immutable snapshots are SHA256-bound to approvals and rechecked on execute/restart; runtime never traverses user files. Rejects symbolic/hard links, hidden/nonregular/unknown-type files, invalid roots, traversal/encoding bypasses and oversized imports. ETag/HEAD/single-range support, no directory listing, normal admission/time/header budgets. Windows static import explicitly unavailable pending its own safety adapter.

Independent review found a directory replacement race in initial traversal; deterministic regression reproduced RED. Fixed by per-directory pinned os.Root handles/identity checks, nonblocking file opens with before/opened/after identity checks and descriptor link-count recheck; independent re-review reported no remaining important findings and ran the replacement regression,10 frontend tests and TypeScript. Browser actually configured/approved and loaded the fixture, observed unchanged approved bytes after disk edit, rejected active content replacement, then approved disable/re-preview/enable and observed the new content. Final gates and cleanup recorded in evidence/static-sites.md. Full27-module scope and pending frontend TLS/ACME/platform work remain unchanged.

Final static-site gates:49 native Go functions under full race suite,10 frontend tests,20 final static security repetitions, six target builds, actionlint, strict UI audit and actual Go/npm scans all pass (0 vulnerabilities). Candidate verifier passes four unsigned local packages. Two independent directory-opening race findings and the discovered Go O_NOFOLLOW semantic mismatch are fixed and documented with RED/GREEN regressions. Remaining full-product/platform scope stays open; next is bounded loopback UDP forwarding.

## Bounded loopback UDP continuation

M03 now forwards real UDP through the same approval/API/GUI/persistence chain. Separate connected socket per client, fixed literal loopback target, configurable1–300-second idle policy and1–32 client cap, shared global128 admission,8KiB packet bound in both directions, empty packets supported. Preview sends no probe or binds a listener; status says listening and never fabricates target response. Policy/defaults are explicit in approval; active policy/target changes require approved disable/new port. Shutdown closes both ends, waits for bounded workers and releases admission; restart restores listeners and recreates associations only on new traffic.

Independent review found non-atomic expiry could allow reuse of a closing association. Regression reproduced RED and is fixed by atomic retirement under the map lock, with local/global admission held until actual socket close. Re-review found no remaining important issues, TypeScript and11 frontend tests independently passed. Native16KiB fixture writes failed message-too-long; chosen explicit8KiB slice limit is tested without changing global OS settings. Browser configured/previewed/approved UDP with idle2/client cap2; two actual clients returned separate echoes and upstream observed different source ports. Approved disable produced no response for both clients. Temporary fixtures/manager/tabs closed. Final evidence: evidence/udp.md. Full27-module/platform gaps remain open.

UDP final reliability hardening: injected unexpected listener close reproduced a false listening/applied status. Relay failure now closes associations without self-wait, health invalidates applied state, and a fresh approved Execute can recreate the failed listener. No automatic unapproved bind is introduced. Independent review found no important final issues; runtime fault test and full related regressions are recorded in evidence/udp.md.

Final UDP gate:59 native Go functions under full race suite,11 frontend tests,20 UDP security/fault repetitions (42.349s), six cross-target builds, actionlint, strict UI audit, actual Go/npm scans0 and four unsigned candidate inventory/checksum checks pass. Read-summary regression omits inapplicable HTTP policy for TCP/UDP/static. All fixtures and ports released. No remote publication/platform completion claim. Next: M08 paged audit query and redacted export.

## Historical M08 in-progress snapshot for overall status

Stable user project remains40c27ad (UDP phase),59 native Go tests and11 frontend tests verified there. In the writable working mirror only, docs/superpowers/plans/2026-10-29-happy-audit.md and new audit query/export/object-scope/secret-projection tests are saved. Actual RED observed: new API returns404; core query/export stub returns audit_unavailable. Principal/job/audit type preparation is uncommitted. No M08 query/export implementation or passing validation is claimed, and these unfinished changes have not replaced the stable user project. Work resumes from these exact saved tests without discarding changes.

## M08 scoped query/export subset accepted

Delivered: actual object-scoped audit filtering, stable encrypted snapshot cursors including first-page export/previous replay, validated legacy attribution, allowlisted/pseudonymized projections and six-language current-page Markdown preview/download. State/MCP scope bypasses, stale401 and newly proven legacy-attribution drift were reproduced and fixed. Internal scopes also gate old approvals/cancel/receipts after revocation; GUI account administration remains pending.

Verification:73 native Mac Go functions under full race suite;15 frontend tests, formatting/lint/typecheck/build;20 audit/read repetitions (core20.073s/server8.186s/MCP4.780s); independent final no-important-findings review, actual25/5 browser paging under append, real25-row Markdown download and synthetic marker checks, filtering/Enter/error/empty/local-time and French390px regression. Six cross-compiles, actionlint, Go/npm scans0 and four unsigned inventory/checksum candidate checks pass. Native cross-platform, full AX/language/performance qualification still pending.

Remaining M08: retention/rotation/archive/indexed search, additional safe export formats, raw third-party log permissions/redaction and job-list pagination. No complete27-module claim: still0 full/5 partial/22 unimplemented. Next substantive work is M09 public format/provenance verification then isolated offline import/versioned lookup; concrete library remains to be selected from evidence.

All temporary browser/manager processes and ports are stopped; viewport/preferences restored; agent-generated download preserved in test data/evidence and removed from Downloads by a reversible move. No real user secrets, global configuration, remote push/release or persistent deployment used. Functional code commit e92313e; docs/CI commit follows.

M09 final native binary SHA-256 `bfe768600bbf6faeb4722cf9e399480e8fd6319ad4aaf84d52d9ee2d775bda94`; exact UI/API smoke and stopped-listener cleanup are in evidence/ipdb.md. Stable engineering sync is recorded after the local commits.

## Public DER continuation — implementation tested, browser completion pending

Separate feat/public-der worktree from58bebae, preserving unaccepted soft-navigation pilot. Explicit bounded16KiB single DER input normalizes server-side to public PEM; reports distinguish original DER SHA256 and canonical PEM SHA256. Existing64KiB/eight-cert PEM behavior, approval/object/session/version/cancel/idempotency/restart/export owners remain unchanged. New core/HTTP and29 frontend tests pass; full race/vet/lint/TS/build pass,10s combined PEM/DER fuzz124146 executions and Go/npm scans0. Independent review found no actionable issue. Actual DER file inspection was interrupted by CUA Transport closed and temporary unavailable environment; command access recovered, browser result/import/download acceptance still pending. No user private keys/trust/DNS mutation, no stable sync or new full-module acceptance. DDNS remains in planned final scope, not claimed implemented.


## Public DER browser acceptance completed

The earlier interrupted state was verified empty; no unknown write repeated. Renewed existing test session, actual DER inspection/encoding invalidation/cancel/explicit import/read completed. One persisted job/audit/version1 only; actual424-byte PEM download is byte-identical and decodes exactly to272-byte DER. Restart retains same material and reports expiry/self-signature without trust/deployment. Six locales/four-theme French narrow checks pass. Actual error path exposed PEM-only copy: RED regression fixed all6 locales, final30 frontend/123 native plus race pass. Independent feature review clean; boundedfuzz124146 and Go/npm0, six compilation targets and actionlint pass. Details evidence/public-der.md. This completes a bounded M05 subchain, not M05 or whole product; separate visual/navigation branch remains unmerged. Candidate/stable final identity is verified separately after commit.

## M01 simulated DDNS —47765ff /af94e68 /0d6f0c1 (bounded subchain accepted)

A truthful fixture-only A/AAAA configuration → separate approval → one update → receipt+record readback → unknown/restart/read-only reconciliation chain is implemented. No real provider, public DNS, credentials, periodic update or external IP discovery. Native/HTTP/GUI faults include preapproved-old-plan fencing and HTTP200 unknown results. Full check passed33frontend tests/lint/TS/build and native vet/race; Go/npm scans0, actionlint0, six compile-only targets passed. Browser tested actual cancel/save/lost response/reload/GET-only resolution/disable-enable/locale/theme/narrow/error, fixing multi-root visibility. Independent review found approval reuse and fictitious snapshot capacity; both RED→GREEN fixes passed the full gate (33frontend,141native test functions plus table cases/seeds; core49.533s). Post-fix Go/npm0, six compile-only targets and four unsigned candidate archives/checksums/core+web SBOM passed. Stable synchronization follows final evidence commit; visual pilot remains separate. Evidence: evidence/ddns-fixture.md.


## Account priority — current identity/menu slice

Added actual authenticated account/me and shared six-language/four-theme AccountMenu, current expiry/bootstrap boundary, genuine settings/session/signout actions. Independent read-only review found no blocking security defect; two focus findings fixed and real-browser verified. Final format/lint/typecheck/38front/build/vet/all native race gate passes; derived navigation preview40front checks plus actual short-screen/retry/failed logout/delayed state and profile/expiry/long label tests pass. Strict UI audit0. Screenshot delivered as Library libfile_c0129aa10cf08191882e454c802fe0e1; original navigation and stable branches remain separate. Full evidence: evidence/account-entry.md. Persistent user/password/roles/session administration/enrollment/recovery still pending; no real accounts created.


## Account priority — private password dependency

Reviewed lifecycle contract and first internal password implementation are saved. Argon2id fixed parameters, NFC/admission bounds, explicit injected blocklist, two-process-wide derivation budget, constant-time compare and private verifier redaction are implemented without adding login/enrollment APIs. Independent review caught a private-wrapper fmt leak; regression RED then repair/race GREEN and re-review clean. Final148native tests/all package race plus38frontend/format/lint/typecheck/build/vet pass; parser fuzz628108 PASS, six app+identity test compiles/actionlint pass. Source scan0called/0imported-package vulnerabilities; module-only unusedOpenPGP GO-2026-5932 remains explicitly documented, not suppressed or called a fully clean module scan. See evidence/account-password.md. Stablee5b470a, original nave69e3b3 and credential3e616a9 remain unchanged; derived account preview5306ac3 is separately committed. Next remains actual identity persistence/roles/last-owner protection, then gateway-bound account/session APIs and first setup/recovery. Full account system is not complete.


## Account state — in progress, not released

Immutable private identity aggregate, schema3 atomic persistence and enrollment-required marker implemented in isolated tests. Last unscoped owner/CAS/tombstone/alias/restart/failure paths tested. Independent review found ambiguous codec/capacity issues, both reproduced and fixed. Live authority bridge now rechecks epoch/authVersion/role/ACL and rejects legacy token/session on enrolled state. Additional old-approval and async DDNS-revocation tests reproduced failures and now pass under related race. Final full gate running; no completed/published account-system claim. Next plan connects real isolated enrolled login/UI; real enrollment/account writes/session management/recovery remain unavailable.


## Account state — verified foundation, product integration continues

Final complete quality gate exits0:165native Test functions/all race packages,38frontend/format/lint/typecheck/build/vet. Independent codec/capacity findings, bootstrap bypass, old identity approvals and revoke-during-DDNS verification all reproduced RED then fixed. Full suite caught audit admission queue regression; fixed ordering and five additional budget regressions now pass. Private Book parser fuzz477905 passes. Six app+identity test compiles and four unsigned local candidates with required licenses/SBOM/checksums pass; Go scan0called/0imported-package, unusedOpenPGP module advisory retained. Evidence: evidence/account-state.md. No actual account/admin changed, no real enrollment/account APIs enabled. Continuing next account-login plan for a real isolated enrolled UI flow; persistent sessions/admin/recovery still incomplete.


## Account login — active implementation

Book password verification/current authoritative principal and HTTP mode/named login/strict credential parsing/per-account+source limits/session-stamp tests have passed initial race checks. Not final: adding short-lived versioned browser login intents to prevent stale login responses overwriting logout/newer login cookies, then session-owned UI reset and actual enrolled login/menu browser checks. B13f9d4be is committed and clean before this ongoing work; current login changes remain uncommitted. No actual user identity operations, pending approval or execution blocker.

## 账户登录中途快照（未最终验收）

持久身份基础之后，已接真实用户名/密码验证、严格输入解析、全局/账户/来源限速和实际身份菜单。新旧会话关联头拒绝跨 Cookie 的旧界面请求；HTTP/WebSocket 代理双向过滤管理会话及登录 intent Cookie。独立审查发现菜单 signout 事件不匹配，已用真实浏览器先复现后修复；实际 owner 登录→退出→viewer 登录已检查，旧服务草稿清除，viewer 写控件禁用且仍能退出。双标签退出同步也已观察；同步后误报“登录无效”的文案路径已修正，待重新部署复核。首次无 Cookie 多标签登录现用整段 Web Locks 协调，排队任务获取锁后检查失效，不支持此能力时禁用 GUI 登录并给六语说明，仍待最终双标签慢响应验证。初测完整质量门禁通过（core race102.760s、identity8.771s、server10.014s、41前端）；此后新增协调修补尚未最终回归。无真实身份修改、无待用户审批动作。初始化/恢复、受控账户写API和持久会话管理仍未接通。

## 登记账户登录阶段最终验收

实际用户名密码→持久身份校验→实时权限→会话→真实账户菜单链路已在合成 owner/viewer 身份下验收。独审发现的退出事件与首次多标签 intent 竞态均已修复并完成实际浏览器回归；完整 Web Lock 链路与排队失效保护、会话关联头、代理双向 Cookie 过滤、未知回执按权限隔离均已接入。额外确定性测试在真实密码验证成功后同时降权/停用/删除/换密码/换 epoch，五种情况均拒绝过时授权，未使用计时碰运气。

最终 scripts/check.sh exit0：179个原生 Test 函数所在测试集、43前端测试、format/lint/typecheck/build/vet/race；core100.693s、identity6.002s、server7.261s。补强成功验证前提后的专测race4.091s通过。六目标应用/identity测试交叉编译、四未签名本地候选包/SBOM/校验和验证、actionlint、npm audit均通过。govulncheck为0可达/0导入包漏洞，仍有未导入且无已知修复的模块公告GO-2026-5932；官方代理latest仍为已锁x/crypto0.58.0，不宣称全模块无漏洞。完整记录docs/evidence/account-login-checks.md。

界面已检查实际登录/错误/清空密码/退出/跨账户草稿隔离/访客读写边界/双标签同步、24菜单主题语言组合、390×320短屏。真实截图已确认归档：菜单libfile_38ff6e6c5504819198e82c2256dbc650；登录libfile_fb043525166c819198f64449effa2198。这是功能分支基线，原柔和二级导航样页未覆盖、未全局推广。无真实账户操作和待用户审批动作。下一阶段仍是受控账户写API及秘密交接、个人资料/会话管理和首次初始化恢复；当前仅30分钟RAM会话，不是完整账号系统。

## 账户写入基础：短期密封交接（内部阶段）

已实现身份/会话/epoch/authVersion/身份及配置版本/操作参数绑定的进程内AES-GCM交接：最多64份、每份2048字节、3分钟、一次性消费；随机引用本身也被认证，调换密文、nonce或期限均拒绝。独审补强同一随机GCM密钥最多2^32次累计加密，清理/消费不重置。Close尽力清除缓冲，明确不保证Go管理的AES展开密钥物理擦除。引用/材料无通用JSON或fmt泄漏、重启不恢复；只有内部原语，尚无账户写API或新UI入口。

TDD先缺实现失败，引用间密文调换确实复现后修复；完整identity race6.298s通过。首次完整门禁发现私有formatter复制mutex，已改指针接收者；修复后scripts/check.sh exit0，43前端测试、format/lint/typecheck/build/vet/全量race通过（core101.674s、identity6.149s、server7.397s）。独审窄复核无新阻断项。继续受控个人资料变更的重新验证/审批/原子回执及实际界面，不把此内部组件当账户管理交付。

## 受控个人资料链路中途状态

目前只开放“当前账户显示名”这个可用子链路，尚未开放账户创建/角色/密码/恢复接口。已实现重新验当前密码→绑定预览→显式确认→身份/回执/审计/幂等键单次原子保存，错误密码不破坏有效会话；own profile不变更角色、权限或authVersion。隔离原生core/API首轮race通过（15.178s/6.145s），46前端模型测试及lint/typecheck/build通过。真实浏览器已走错密码、清空密码、预览未保存、取消、重新验证、确认保存，实际头部显示名和最近回执随真实API更新。新鉴权边界已验证退出先发生时，已经取得旧Principal的延迟处理器仍拒绝提交。

当前独立审查与实际界面回归在进行。审查指出v-show离开页面时密码/显示状态被保留，已在实际浏览器复现后修复，待新构建复核；另在scopeState自查中复现重复旧作业ID不应扩权的边界，已改为逐条核对actor/operation/scope并race回归。最后管理员/全量账户管理仍在后续阶段，未冒称完成。

## 个人资料子链路：最终本机验收

已完成当前登记账户显示名的真实闭环：重新验密→绑定审批→取消/确认→身份、作业、审计和幂等回执一次原子保存→实际界面读回。只读账户仅改自己的显示名，服务权限保持不变。秘密不进日志，离页/请求后密码清空；错误密码保留有效会话。退出与最终提交串行，模糊保存进入保护并查原回执，不自动重放。

198个Go Test函数所在全量race集均ok（core109.219s、identity9.398s、server12.819s），47前端测试及format/lint/typecheck/build/vet通过。独审指出的离页保留密码和晚到旧身份版本预览已真实复现、修复并复核；额外旧作业ID归属问题逐条鉴权回归。浏览器验证owner/viewer、取消焦点、成功焦点、丢回复查原回执、双标签旧预览失效、读取失败重试；24主题语言组合390×320无横向溢出，另验390×844。六目标交叉编译及四本地未签名包/SBOM/校验和通过，不等于跨平台原生运行通过。最终扫描可达0/导入包0、模块OpenPGP公告仍保留；npm0、actionlint、mod verify与premium strict0通过。

截图已确认归档libfile_bb6b606bdf948191b998b679eee7b0a0。详细证据docs/evidence/account-profile.md及profile-runtime-traces.md。当前功能分支独立，稳定工程及待反馈柔和/二级导航未覆盖；无真实账户操作、无待用户审批动作。完整账号管理、角色密码写入、会话撤销、初始化恢复继续后续阶段；30分钟RAM会话与重启重新登录语义明确保留。

## Account access administration: final checks

Real owner-only account list and approved role/disable/re-enable are implemented, preserving scope and verifier. Focused native API/race checks cover immediate stale-session rejection, concurrent last-owner protection and ambiguous-save recovery. Review findings were reproduced RED then fixed: canonical full public metadata now binds through a bounded SHA256 value, and administrative idempotent receipts require a current unrestricted owner. Full128-scope/80-nonBMP-name and fresh-demoted-viewer receipt regressions pass. Noneditable tombstones are filtered and effective scope labels corrected.

Actual browser checks cover wrong password clearing, last-owner refusal, cancel/success focus, disable/re-enable/role change, self-demotion logout and lost successful reply reconciliation without replay. Twenty-four theme/locale short-screen combinations and route-secret clearing passed. A real stale administrator-route blank page after viewer relogin was reproduced and fixed; final build returns viewer to overview with no administration entry. Reviewed full Go race reports core118.163s, identity7.367s, server11.276s; later UI-only fix passed51frontend tests plus format/lint/typecheck/build and premium strict0. Candidate packaging and final evidence are in progress; full lifecycle and stable integration remain pending.

## Account access subset verified

Final evidence: docs/evidence/account-access.md. Full reviewed native race206 Test functions and latest51frontend checks pass; local six-target compile/four unsigned candidate package checks, security scan, workflow syntax, module verification and strict UX audit pass. Source scan retains the module-only unmaintained OpenPGP advisory; no whole-dependency clean claim. Actual screenshot confirmed in Library: libfile_70b48918edd481918577bcb8dd8ed14a. Full account creation/password/scope/delete, session revoke and initialization/recovery remain pending; stable and visual/credential branches are unchanged. No pending user approval or real account action.

## Credential writes in progress

New policy/private verifier/server-reserved ID primitives and typed owner create/password approval are implemented in the feature worktree, not yet committed. Missing local admission policy fails closed; existing verification remains available. Core tests cover secret-free plans, real post-confirm login, immediate old-session/password rejection, post-derivation authority changes and before/after-rename recovery without replay. Focused core/identity12.635s/2.135s and native HTTP6.567s pass. Actual UI and independent review/final gates remain in progress; no complete-account-system claim or real account operation.

Credential UI is wired and54frontend model checks pass; independent whole-stage review identified a fragment-root v-show bug (actual browser RED: account pane visible on overview, credential form visible in access mode) and configured-policy startup availability mismatch. Single-root/activity guards and nonfatal admission-policy startup handling are implemented; browser GREEN and final gate remain pending. Native HTTP credential create/login and password-version invalidation pass with synthetic identities; no real credentials changed. Policies are explicit local source/license declarations, not bundled completeness certification.

## Credential code checkpoint (protected browser submission pending)

Final full gate passed222native Test functions/54frontend; core127.986s, identity7.466s, server13.278s. The exact revised weekly race command passed10repetitions (core99.921s/server16.234s). Six-target application/identity-test compilation, four unsigned local candidate packages/SBOM/SHA256, pinned scanner, workflow syntax/module verification, npm audit and premium strict checks passed. Scanner still reports the known unused OpenPGP module-only advisory; no whole-module clean claim.

Review's two important findings and malformed policy Unicode are fixed with reproduced regressions; no deferred review finding remains. Actual browser verifies mode/route visibility and inactive guards, current-existing-reauth input clearing, missing-policy disabled buttons with login intact, heading focus, and24theme/locale renders at390x320 with empty secret inputs/no horizontal overflow. Screenshot confirmed in Library: libfile_1a5a2ce0dcfc8191ad7970a14cc6a257. Evidence docs/evidence/account-credentials.md; policy setup docs/password-policy.md.

Protected browser new-credential entry/confirmation/submission is pending human handoff, not denied and not attempted; browser operation rules require the human to perform those steps. Native core/HTTP independently exercised actual synthetic create/password/login/recovery. Do not count that as completed protected GUI acceptance or promote this feature as a complete account system. Stable, vault and visual-pilot worktrees remain separate. Next priority: first initialization plus existing-account scope/session lifecycle; no real user identity, external permissions or deployment action is authorized.

## Existing-account service scope checkpoint

Typed identity.scope, exact routes and native service multi-select now extend account management without accepting role/status/credential fields. Current-password reauthentication, full metadata/version/session binding, last unrestricted owner, authVersion invalidation and atomic identity/job/audit/key save remain authoritative. Native tests cover actual object filtering, scoped receipt ACL, mixed scope/demotion concurrency and before/after-rename unknown recovery. Independent review's omitted After scope was reproduced in IAB and fixed; one minor Cancel focus target remains deferred and explicitly documented.

Final gate227 Go Test functions/55frontend, lint/format/typecheck/build/vet/race exit0 (core141.549s/server18.256s). Six compile targets, four unsigned candidates/SBOM/checksums, govulncheck0reachable/0imported (unused OpenPGP module advisory retained), npm0/actionlint/module verification/premium static0 pass. Actual browser wrong-password/cancel/scope narrowing/lost-reply readback/fresh scoped viewer and24theme-language short-screen renders verified; no browser new credential submitted. Evidence evidence/account-scope.md and screenshot libfile_996764262c648191932696cfd73338f3. Fixture stopped and working tab closed. Next account stage is session list/revocation and local initialization/recovery; no real identity actions authorized, stable and visual pilot remain unmodified.

Scope focus follow-up: keyboard Cancel reproduced BODY focus RED, then operation-captured target plus stable access-scoped checkbox returned INPUT/access-scoped GREEN; role edit Cancel still returns SELECT/access-role. Actual isolated browser and55frontend format/lint/typecheck/build passed; no preview applied. This closes the previous deferred minor before session work.

## RAM session list and account-wide revocation checkpoint

Actual current-session menu now links to a safe API-backed session manager. It lists independent public labels/times/current markers, never cookies or client fingerprints. Enrolled self/scoped-viewer and unrestricted-owner target authority follow the typed reauthenticated gateway; ALL-existing-session revocation advances authVersion only and preserves passwords/grants/last owner. Old sessions and approvals reject immediately, concurrent/in-flight login and ambiguous reopen paths are tested. Selective/other-only revoke and initialization/recovery remain open.

Fresh review's stale-target-on-failed-read finding was reproduced in actual IAB and fixed; selector recovery remains usable while data/password/preview fail closed. No deferred review finding. Actual owner/reader self revoke, cancel focus, wrong-password, admin lost-response receipt reconciliation, relogin/history and24locale/theme short-screen checks passed. No protected new browser credential entered. Final236native/58frontend full race/format/lint/TS/build/vet passed; eleven critical cases10repeat core186.679s/server14.759s; six compiles/four unsigned candidates/Go reachable0+imported0 with module advisory retained/npm0/actionlint/modules/premium0. See evidence/account-sessions.md. Screenshot libfile_de49927aab948191a50546b884c721d2. Fixture stopped; stable/vault/nav pilot unchanged. Next: initial local enrollment and recovery under the existing physical-custody/one-use/expiry/exclusive-lock contract, with no real identity operations.

## Local initialization/recovery: offline custody foundation

Task1 is implemented, with no lifecycle write or CLI exposed yet. The distinct offline constructor proves current OS owner, private modes, actual descriptor ACL/inode/link bounds, original and canonical ancestry, then takes the existing exclusive state lock. Opening it never saves state, reconciles jobs or restores saved enabled listeners; only lock-file creation is intentional. Darwin local APFS is tested; Linux metadata adapter is compile-only locally; other platforms/filesystems fail closed. Same-UID/host compromise is outside the stated custody boundary; no biometric-presence claim.

Actual synthetic Mac allow-ACL tests reproduced an unsafe bypass when that guard was disabled, then passed with the guard restored. User intermediate alias and generic value formatting each had a failing regression and now pass. Focused native race1.254s; the full existing gate passed (core140.001s, identity7.975s, server15.339s, 58frontend); six-target compilation completed. Independent bounded security review found no P1/P2 defects; it does not approve future writes. Evidence: evidence/local-identity-custody.md. No real identity, user ACL, credential or network setting changed; no pending approval.

Next in progress: exact reserved first-owner/recovery reducers and separate local intent authority, followed by one-use confirmation, durable interrupted-transition journal, local CLI and non-sensitive real UI guide. No complete initialization/recovery or account-system claim. Existing browser new-credential handoff and selective session revocation remain open.

Local lifecycle implementation follow-up (final validation in progress): exact first-owner reservation/intact-owner recovery, dedicated local authority, strict private JSON and policy input, one-use3minute state-bound preview, private journal/fresh explicit resume and pre-listener startup fence are implemented in the account branch. Native focused tests pass; first full gate passed core149.540s/identity11.852s/server18.518s/58frontend, with actual bootstrap/enrolled/fenced readonly guide checks and24theme-language short-screen renders. Fresh independent security/UI review confirmed noP1/P2; its preliminary schema concern was disproved by the existing envelope decoder and explicit malformed-state tests.

Additional self-check reproduced nested private diagnostic expansion and fixed it with an opaque pointer-backed capability (GREEN). Actual test-owned controlling-terminal integration reproduced Darwin poll returning POLLNVAL32 and cancellation despite the correct ID; bounded select fixed it, and actual cancel/initialize/recover now pass with synthetic data removed and no secret output. A normal exec without controlling terminal failed before any lock/state creation. Final complete/repeated/platform/package/security gates are still pending; do not count this as a completed lifecycle checkpoint yet. No real identity operation or user terminal was accessed.

## Local initialization/intact-owner recovery checkpoint

The bounded local lifecycle is implemented and final native/frontend verification passed264Test functions+seeds/58frontend (core152.492s/server15.804s). Exact17critical cases10repeats passed core283.704s/server15.237s; six compiles and final real test-owned controlling-terminal cancel/initialize/recover pass. Official scanner0reachable/0imported, existing OpenPGP module-only advisory retained; npm0/modules/actionlint pass. Actual bootstrap/enrolled/fenced non-sensitive guide and24locale/theme short-screen observations pass. No browser new credential submitted.

Exact state-bound3minute single-use local custody, strict private input/policy, approved service disabling, global epoch invalidation, atomic marker/journal/state and fresh exact resume are available only via the offline CLI; no remote takeover route/default/fallback was added. Self-check regressions for nested diagnostics, cancelled-capability reuse, committed-before display, nativeTTY poll cancellation and partial marker crash are fixed. Independent review confirmed noP1/P2; no known finding is hidden. See evidence/local-identity.md and local-identity.md.

Four unsigned local candidates, required relative documentation paths, no stale root copies, CycloneDX/SHA256/compiler/license checks and final premium static0 pass. The explicit migration table also passes10race repeats; The bounded stage verification is complete; branch commit/status evidence is recorded by the final handoff. General corrupted identity/backup/schema1 migration and native Linux/Windows qualification remain open. Next explicit user priority is single-session and only-other-session revocation, then combined account workflows. Protected browser new-credential human step remains pending, not approved by “continue”. Stable/vault/nav pilot and27module0full/8partial/19planned are unchanged. No real identity, user terminal, service/system network or remote publication action occurred.

## Selective session continuation

Starting the explicitly requested single/only-other management-session slice on4521cb3. Spec/three-task plan saved; independent builder check found no important unanswered question. Adopt core-owned live issued metadata and opaque expiring authority, exact reviewed selection, self-only other-set and retained distinct ALL operation. No selective code is complete yet; Task1 begins with failing liveness/incarnation tests. Prior local recover supports forgotten password via OS custody and a valid existing owner account; it does not require the old password. General corruption/backup remains open.

Selective Task1 foundation checkpoint (not selective-feature completion): opaque per-Gateway30minute grants now reject reconstructed/expired/retired/restarted contexts; exact grant incarnation binds both account and service approvals; reauthentication no longer mints or renews. Core owns issued token-free session metadata,32active issuance/4096unexpired grant admission, atomic transport replacement and absolute deadline. Existing ALL still separate. RED existing-behavior tests became GREEN; affected native race regressions pass core36.310s/server9.441s, including existing ALL HTTP flow. Unified DTO test fixture shadowing was diagnosed from actual safe response and corrected. New replacement/native-proof tests pass. No selective transaction/routes/UI yet, no final review/full stage gate yet. No permission/technical blocker.

Selective Task2 native checkpoint (UI/final stage still pending): exact single/current/other-only core transactions and safe durable scope receipts are implemented. Other-only is self-only and requires an unchanged reviewed issued-session set, while single ignores unrelated new logins. Aggregate identity version advances without changing account revision/authVersion/password/permissions. Atomic save then in-lock runtime retirement; unknown save globally fences and original receipt replay never retires new sessions. Strict separate selective routes enforce operation family for execute/cancel and retain ALL. Native affected race core45.069s/identity1.647s/server13.017s, additional reducer ACL1.809s and actual multi-cookie HTTP4.659s pass. One sandbox-only loopback denial was diagnosed and the same authorized isolated fixture passed with loopback-capable execution. UI model RED tests now GREEN; actual UI and whole-stage independent review/full final gates remain pending.

Selective UI checkpoint preserved for the new layout priority: actual GUI single-other success produced selected401/unselected200/current still logged in; native keyboard cancel returns to selected radio. Actual3minute expiry rejects with focus back to scope select. GUI other-only revoked both independent fixture jars401 and retained current session.24theme/locale390x320 renders measured379/379, original native scope popup opens/Escape closes. Explicit current-session scope warning and a lost-response current revocation returned to sign-in; original receipt readback still being checked. These are synthetic-only browser results, not new-credential handoff. First full stage gate caught two old certificate closed-error expectations; preserving the existing closed diagnostic (not relaxing authorization) made both+authority race regressions GREEN5.597s. Fresh full final gate and final review remain pending; frontend60tests/typecheck/lint pass. New user reference-layout work is isolated and does not merge into stable.

## Selective-session final checkpoint

Single/current/other-only and distinctALL are implemented in typed core/API/GUI; exact token-free scope receipts, post-reauth membership validation, actor-impact and unknown global-fence/relogin semantics are verified. Final fresh independent review found IPDB-buffer orphaning on retirement and password/reveal retention on refresh; both observedRED→GREEN and one fix pass. Full gate285nativeTest functions/4fuzzseedtargets/60frontend passes (core183.870s/server20.934s);23critical10repeats core380.456s/server46.106s pass. ActualGUI one-selected401/other200/currentvalid, other-onlytwo401/currentvalid, explicitcurrentwarning/logout, ALL stillrevokesall,3minrealexpiry, keyboardcancel/errorfocus,503targetclearing/emptytarget, lostreply/reloginoriginalreceipt and24theme-language390x320width379 pass. Fresh finalbuild viewerpreview/cancel and actual password-refresh successful/503RED→GREEN verified. No new browser credential entered. Final-source scans/compiles/candidates and closureHEAD are recorded by handoff/evidence, not a product completion claim.

New reference-layout pilot independently delivered at /Users/guxiaolong/Documents/Codex/2026-10-29/task-2/Happy-layout-reference,102e658,63frontend checks/actualAPI CC0syntheticIPDB sample and finaldesktopLibrary v1 libfile_a06e49bb8bb081919e074d71ad5bf6c6. Actual PNG input materialized/viewed; shared215pxnav/accountfooter/compact46pxtopbar/honestloginstate/toolbar/table adapted. Fourthemes/sixlocales/narrow/error/empty/query/cancel verified; oldnarrow screenshot earlierwording markedhistorical. Stable/oldpilot/vault unchanged; no merge/deploy. Complete27module counts0full/8partial/19planned remain. Next root/parent continues qualified restore/migration and combined account gaps under original boundaries; visual promotion waits user review.

Selective final artifact gate: six compile-only targets, final-source Go scan0reachable/0imported (retained unused OpenPGP module-only advisory), npm0, moduleverify/actionlint, DESIGN lint0errors0warnings and strictpremium0 passed. Four local unsigned archives/SBOM/checksum/path checks passed; final clean documentation closure revision is bound by rebuild/build-info check in handoff. No foreign native runtime/publication/real identity claim.


## Offline recovery inspection checkpoint

Implemented actual local read-only recovery/schema inspection before ordinary startup. Private bounded rooted reads, strict safe projection, enrolled/pending fences, concurrent-source observation and no-authority report are exercised with synthetic files. Independent review identified explicit-empty flags falling through startup; the actual binary regression reproduced isolated directory creation RED, then flag-presence/conflict handling fixed it GREEN. No restore/migration apply or credential issuance exists in this new path. Existing OS-directory/TTY-only recover/resume remains a gap under the latest stronger independent-credential requirement, not a qualified backup restore. Final evidence: evidence/recovery-inspection.md. Stable/vault/soft/layout branches remain separate; no real identity or protected new browser credential action occurred.


## Recovery authorization correction and containment

Correction:4521cb3 local recover required a valid active unrestricted administrator ACCOUNT, not verification of its existing password. Resume also used OS/TTY and unsigned journal checks only. The relevant source remained unchanged through772fca6; earlier “valid administrator credentials” wording was overbroad, not a new code regression. New synthetic tests reproduced actual credential-free reset/unsigned continuation RED. CLI plus public core Preview/PreviewFile/Execute now refuse these writes (local_recovery_authorization_required); old reachable planner recovery branches are removed. First initialization remains only for non-enrolled valid state without marker/pending/unresolved jobs. Interrupted evidence is preserved and ordinary startup remains fenced. Fully authorized forgotten-password/corrupt backup recovery remains required but unavailable until independent proof and authenticated provenance are provisioned; do not delete files or treat checksum/TTY as credentials. Existing authenticated account/password APIs are distinct. See evidence/recovery-containment.md for final tests/review; no real identity or new GUI credential action.

Closure: independent review found no actionable issue. Fresh full gate302native Test functions/4fuzz seed targets/61frontend, critical10repeat core47.391s/cmd1.148s, actual controlling-PTY refusal, six compile targets, actionlint and pinned source scanner passed locally. Details and exact scope in evidence/recovery-containment.md; no full recovery or remote CI claim.


## Independent recovery design preparation

The design no longer implicitly treats OS administrator status as Happy recovery authority: U1 asks whether specifically preauthorized OS administrators may recover without a pre-enrolled Happy factor. Fresh independent builder-check confirms this is the only material user-owned decision for the present synthetic/denial stage. Existing refusal/fault/forged-journal/CLI regression race subset passed cmd4.149s/core8.896s, using only disposable fake accounts/material; no actual recovery key/provider/Keychain/helper/continuous access created. Evidence: evidence/recovery-authority-preparation.md. No real credential or original unsafe path was used; production remains unavailable.


## 独立恢复证明契约阶段

安全默认已明确：预先登记的独立Happy恢复证明必需，OS管理员身份不能单独接管；这不是生成/登记真实因子的授权。新增隔离`internal/recoveryauth`使用Go标准库Ed25519、严格有界规范JSON和原子一次性账本契约，生产仅不可用构造器，不接CLI/HTTP/MCP或账户文件写入；所有安全结果均为validation-only且无应用授权。合成提供方只在测试文件中。实际恢复、受保护登记和持久账本、认证备份来源、schema1迁移应用仍未完成；不能以签名验证代替完整恢复。四主题/Logo独立等用户评审，不合并。最终验证与限制见[evidence/recovery-proof-contract.md](evidence/recovery-proof-contract.md)，27模块完整验收数保持0。

最终本阶段门禁：314原生Test函数/5fuzz种子目标/61前端，完整race及format/lint/typecheck/build/vet通过；新证明层10轮race与591517次有界fuzz、六目标编译通过。独审发现的Binding诊断泄漏已RED→GREEN修复。Go扫描0可达/0导入包，未导入模块级OpenPGP公告保留；真实生产恢复仍关闭。


<a id="当前交付点--2026-11-01-docker优先预览"></a>

## 历史交付点 · 2026-11-01 Docker优先预览

只恢复Happy；Docker独立工作树基于整合预览4b1580a。已实现本地构建Dockerfile/Compose、显式容器绑定、无授权副作用的就绪检查、非root私有卷、首次管理员终端确认和私有输入/冷备份脚本。已验证arm64原生容器、amd64构建及模拟运行、初始化/登录/重建持久化/旧会话失效/停止启动；319原生Test函数、5fuzz种子目标、73前端完整门禁通过。未完成：原生x86/NAS/长期断电资格、完整27模块、生产恢复及OS镜像CVE扫描。下一步先交可构建源码包，再按完整台账推进跨容器业务网络与其他实质模块。其他平台与既有六目标CI不取消。证据见[evidence/docker/README.md](evidence/docker/README.md)。


## 2026-11-01 受控业务网络阶段（独立分支，候选资格仍有缺口）

工程 `Happy-business-network` / `feat/business-network`；原生策略提交 d178ede、管理面隔离修复12cd617、六语配置与交互8d846a5。实现 private-v1：明确 RFC1918 IPv4 监听、来源 CIDR、目标网段、可选 HTTP Host、已初始化非受限管理员、无私网预览连接、批准单次消费、先停用再更策略、管理端口及转发链保护、复制隔离和持久化未知结果保护。容器通配管理绑定若未显式隔离管理网，则禁用私网能力；受保护模式按实际 socket 的本地目的和远端来源在 HTTP 前拒绝业务网，不能用 Host/Origin 伪造绕过。

实际通过：完整 Go vet/race、新管理/重启故障定向 race；当前331个原生 Test 函数、5个既有 fuzz 种子目标；76前端测试、格式/lint/typecheck及支持的Vite config runner构建；六目标交叉编译；本机真实浏览器24偏好组合、字段错误焦点、取消焦点、窄屏/Tab；arm64原生隔离 Docker 的 TCP/HTTP/UDP、源拒绝、停用、重启、管理 API 直接访问拒绝。Docker 本轮候选通过已验证本地运行层＋新交叉编译二进制构建，不冒称最新完整源码镜像已重建。原生下拉菜单 popup 选项键盘操作仍须人工验收。

安全扫描：Go0可达/0导入包，未导入OpenPGP模块公告保留；npm生产依赖0，开发链13项moderate（minimatch新公告，未强制破坏性降级）；OS镜像实扫223项（Critical1/High48/Medium89/Low83/Unknown2），不等于安全清零。Critical的MiniZip组件在Debian该版本不构建，其他项与tzdata修复仍待逐项处理。

准确阻碍：完整 Dockerfile 源码构建在官方镜像元数据解析停留超过十分钟，已只中断本项目该构建；早期 macOS bind-exec/mmap 测试遗留3个内部peer与1个扫描器容器，Docker未确认退出/清理，未重启守护进程或修改其他服务。最新 image-local 测试运行正常并已清理其自有资源。旧4份交付物/v0保持不变；本轮尚不替换用户下载包，待干净源码镜像资格和环境收尾后版本化更新。详见[evidence/business-network/README.md](evidence/business-network/README.md)、[业务网络说明](business-network.md)。27模块仍0完整/8部分/19未实现；其他平台与CI保留。


## 2026-11-01 Docker恢复与安全修补闭环

在独立Happy-business-network完成有界修补：ESLint10兼容迁移与minimatch11.0.1约束，完整npm审计0（仅本次npm范围），77前端测试及Docker Node24普通Vite构建通过。官方固定Debian13运行底座已替换12；完整git归档解压Dockerfile源码构建通过，不再是替换预编译二进制的派生验证。ARM64实际初始化/登录、健康检查、私有卷、重建持久化、旧会话拒绝、跨容器TCP/HTTP/UDP与管理网络隔离、私有文件/冷备份均通过。新版AMD64原生/模拟运行本轮未测；此前版本结果不移用。

新镜像341210fb…的官方离线rootfs OS包扫描164项：Critical0/High43/Medium60/Low60/Unknown1；不是旧镜像223项，也不是镜像配置或归档扫描。剩余43High均未列当前可安装修复，按8个公告分组和组件前提保留开放；未据可达性评估删除CVE。详细证据与原始报告见[evidence/business-network/risk-review.md](evidence/business-network/risk-review.md)。Go原门禁仍按原范围保留，无全依赖清零声明。

源码构建阻塞已通过将既有锁定官方摘要导入引擎缓存恢复，无重启。镜像tar导出仍超时，故只交本地build源码，不交预构建tar。旧扫描器已删除；3个旧隔离peer e12831cd0138/eb4bc54781ca/b82996164894仍Running/unhealthy，清理超时、结果已检查，未重复不确定删除。OrbStack维护若需重启会影响仍healthy的MySQL和Redis，尚未批准或执行。新成功验收资源已删除；无宿主网络变更、真实账号操作或远端发布。旧v0交付可追溯；27模块仍0完整/8部分/19计划，其他平台与CI保留。

本轮交付闭环：源码ffb0cf10的完整ZIP再次干净解压构建成功（复用受支持的锁定缓存），最终镜像仍341210fb，与实际功能验收/rootfs OS包报告一致。源码ZIP、Dockerfile、部署MD的原Library身份均更新至v1；默认Compose仍v0不变，可选网络指南/override/checksums新增，详见evidence/business-network/library-delivery-v1.json。独审无新增技术阻断，指出现时/历史文档混淆已修正。镜像tar/新AMD64运行/3旧peer清理仍未完成，不影响此源码build交付；暂无新模块扩展。


## 2026-11-01 私网HTTPS/WebSocket与AMD64资格阶段

已补齐私网策略与现有HTTPS上游/WebSocket组合的真实容器回归：不受信任/错名/过期证书拒绝，预览不联系目标，失败作业同key回执和新key批准失效，无来源/Origin绕过，管理秘密过滤，实际帧、独立到期与停用、重启。独审发现2秒停用可能混入自然到期及分段HTTP探针不足，已强化到30秒停用与真实分段响应RED→GREEN，ARM64原生与AMD64模拟最终完整链路均通过、自有新资源均清理。Go race完整命令通过（部分包缓存），vet/actionlint与Python回归通过；前端和四主题六语结构未改，保持既有77测试/真实浏览器证据，不冒称新视觉验收。

AMD64采用经SHA256证明属于原锁定官方索引的平台子manifest，跨构建并模拟运行；原始多架构索引在本机classic库出现180秒元数据超时及cannot overwrite digest，默认Dockerfile不变。不是原生x86/NAS或AMD64 OS扫描。ARM64原164项OS包报告和43High继续开放，不重复扫描寻零。

显式127.0.0.1业务端口映射已真实创建，但未形成到批准私网监听的可用通路，不能算功能完成；没有放宽管理prefix/source策略。下一阶段需独立受限入口适配或明确入口profile的正向设计/实现。三旧D-statepeer和MySQL/Redis均未操作，无重启/公网/真实账号动作。详见[evidence/private-secure/README.md](evidence/private-secure/README.md)。27模块仍0完整/8部分/19计划，所有其他平台范围保留。

最终交付闭环：源码ee17d920完整ZIP再次干净解压构建成功，ARM64镜像仍341210fb，与运行/原OS扫描一致。原源码Library身份v2、部署MDv2、业务指南v1、SHA256SUMSv1，新增私网TLS/平台验收MDv0；默认Composev0/Dockerfilev1/网络示例v0未变。交付元数据见evidence/private-secure/library-delivery.json。后续证据/台账提交不改变交付代码。宿主业务入口正向功能尚未完成，下一阶段必须明确受限入口适配/profile，不放宽现有管理隔离。


## 2026-11-01 受限宿主回环入口已可用

新增可选官方HAProxy3.4.7 LTS固定TCP适配器，默认Compose和Happy管理/类型化审批保持原有配置。入口仅发布宿主127，采用单独传输网到Happy已批准监听；逐新桥关闭来源伪装，禁止把其他来源折叠为管理网网关。当前ARM64原生隔离实际通过宿主TCP、HTTP→验证HTTPS与WebSocket；未批准/取消/非法Host/Origin/CONNECT/绝对URL拒绝，三管理接口拒绝，管理秘密过滤、独立到期/停用、旧批准重启失效与Happy/适配器重启后同等拒绝。不是通用后端防火墙或用户身份认证，不推广到其他返回路由/多网后端。

独审两项修复已RED→GREEN并最终全链通过：固定profile预检拒绝扩权、替代镜像/构建上下文和Happy高风险覆盖；停用前多帧证明活跃，fixture60秒/Happy30秒/client15秒，总停用证明小于8秒，排除自然关闭假绿。完整fresh Go race331函数/5fuzz种子及独立fixture回归、配置变异30项与语法门禁通过；四主题六语UI无改动，保留既有真实浏览器证据。

新适配器ARM64官方离线rootfs OS包扫描识别24个Alpine包，当前命中0；不覆盖自编译HAProxy C程序、镜像配置、AMD64或未来数据库。Happy主镜像原164项/43High继续开放。CI对齐实际已验证Docker Node24.22.2 LTS，未改全局Node；加入入口预检/实测、fixture及分组件矩阵与OS报告，远端未执行。当前仍无公网/下游HTTPS/ACME/通用UDP发布或原生NAS资格。完整27模块仍0完整/8部分/19计划，其他平台未取消。证据见[evidence/loopback-ingress/README.md](evidence/loopback-ingress/README.md)，用户步骤见[loopback-ingress.md](loopback-ingress.md)。

受限宿主回环入口交付闭环：源码7fe3c638完整ZIP干净构建两个镜像并从包内完成全链烟测退出0；默认三配置字节不变。源码Libraryv3、部署MDv3、业务指南v2、验收说明v1、SHA256SUMSv2和新增入口YAML/指南/CFG均保存成功，见evidence/loopback-ingress/library-delivery.json。当前无执行/审批阻塞；3旧peer维护、43High、其他平台/UDP/公网TLS等仍保留。下一阶段回到M02可用业务模块完善，不继续泛化安全底层。

## M08 Web 访问元数据与有界保留（默认关闭）

已实现真正的 HTTP/静态站/重定向处理链采集及日志中心 API/界面：先由完整管理员预览并批准策略，之后仅保存事件编号、服务、方法枚举、状态、UTC 时间及耗时。URL/路径/查询/主机/IP/请求与响应头/正文/用户身份在采集边界即被省略，不是事后启发式遮盖。无所选服务归属的共享监听请求不乱归属；未新增日志导入/网络采集入口。

同一现有数据目录下独立0600快照，128项非阻塞队列、250ms批次、1–168小时/16–4096条保留与物理压缩轮转，默认关闭、24小时/1024条；不生成归档、不清理既有审计日志。满队列丢弃及进程内计数、批次落盘前崩溃可能丢失均在六语界面说明；配置/回执/策略审计同快照原子持久化，保留最近64条策略记录。文件损坏/不安全权限/外部替换/不确定写入阻断采集与策略写入，保留证据，不自动重置。Windows日志文件ACL未资格验证，保持不可写，不冒充Windows可用。

对象范围实时鉴权，服务/方法/状态类/时间过滤与10分钟加密快照游标；新追加不混入旧页，策略变化或轮转要求刷新。策略审批绑定主体、会话、身份/配置/策略版本及到期，单次执行、取消、重复键与未知回执；重启只读核对持久结果，不恢复执行审批。相同账户会话更新保留有限RAM核对证据，其他账户不可见、不落浏览器持久存储。

已验：102前端测试、核心/服务日志定向race及10轮重复、真实HTTP流式/WS101与重启；实际浏览器创建服务→启用采集→25+11分页/过滤空态→保留16→停采，以及丢响应不重放/重新登录只读核对/取消和核对焦点、24主题语言窄屏/物理文件无敏感标记均通过。独审提出的重启回执、运行中损坏覆盖、会话更新丢核对证据均已RED→GREEN修复。最终完整门禁与干净容器证据见[evidence/access-log](evidence/access-log/README.md)，其尚未执行项不得推定通过。

M08仍部分：归档/索引与容量扩展、第三方原始日志与细分选择性授权字段、更多导出格式、完整账号/作业列表、原生平台/远端CI等保留。M02/M05仍停生产TLS接入边界；全27仍0完整/8部分/19计划。下一建议M06类型化内置调度的完整用户流程，避免继续无限合成TLS；不运行任意shell、真实凭据或真实定时服务。

M08最终验证补记：bb421b7运行时代码完整门禁通过（core race253.314s/server22.168s，102前端）；六目标18编译加WinAMD64/LinuxARM64核心测试编译、10轮日志race、actionlint/扫描/设计审计通过。干净源码ARM64镜像17d94a05…完整构建及真实隔离Compose访问日志持久化/过滤/0600/保留16/停采与原网络入口全回归通过，自有临时资源清理确认。记录[evidence/access-log/results.md](evidence/access-log/results.md)。无上传物料、真实日志/账户/生产配置或旧服务变更；M08仍部分，OS/平台与容量性能资格保留。

## M06 类型化内置调度 · 首个真实用户流程

默认关闭，实际可用类型仅 `service_status`：读取Happy已知服务运行态，不网络探活、不执行Shell/通用命令。支持UTC固定间隔10–86400秒、显式IANA每日HH:MM及内嵌时区数据；DST缺失时间跳过当天、重时仅最早一次。迟到超5秒/重叠/并发4满均跳过，不补跑、不重试；任务上限32，保留128运行及64配置回执。现有数据卷内独立0600有界原子快照，保留在途意图，提交运行意图后才派发。

持久授权只限已登记完整管理员、明确服务、只读类型及最多7天；配置审批绑定会话/身份/配置/调度版本和2分钟到期，执行时再次原子核对当前身份/权限/任务版本。撤销或到期暂停且需重批，停用/改版取消旧运行；5秒超时和关闭等待已测，重启在途记unknown、过去触发跳过，不恢复审批或重放。损坏/外部变更/不确定存储阻断派发及配置写入，保留证据。Windows私有文件ACL未资格验证，调度与日志均保持fail-closed。

实际GUI含任务创建/复制/编辑、预览/取消/启用、下次时间与有界运行记录、停用、原回执核对；访客只见所辖服务，无编辑。四主题六语、窄屏/键盘/焦点/错态与同账户重新登录后的RAM只读核对已验；未改授权截止保留原UTC精度（含秒/小数/DST重时），真实浏览器也验小数秒保持。API可跨重启核对持久回执；UI不跨服务器进程恢复执行权或旧审批。

已验：113前端、完整Go race（core265.271s/server22.974s）、日志/调度定向race、调度10轮（core115.542s/server7.542s）、实际10秒调度及无上游HTTP请求、每日IANA预览、丢响应不重放/重新登录只读核对、停用/重启/访客/24偏好；六目标18编译加WinAMD64/LinuxARM64核心测试编译、固定actionlint/modverify/Go0可达0导入包（保留1未导入模块公告）/npm0均通过。干净源码容器与最终设计审计结果见[evidence/scheduler](evidence/scheduler/README.md)，未完成项不推定通过。

M06仍部分：cron/事件、重试/补偿、其他类型化任务与写动作逐次批准、删除/归档/规模和多平台资格保留，未被删除。全27现为0完整/9部分/18计划；M08/M02/M05仍部分、OS43High/远端CI/原生NAS与人工资格仍未消除。下一建议进入M04STUN隔离协议链路，避免单一基础模块无限细分；M06剩余与账号/生产TLS依赖仍在台账。

M06最终补记：运行时代码1b0e74e干净源码ARM64镜像6bb67214…完整构建与真实隔离Compose通过，包括实际10秒内置快照、默认关闭/批准幂等、私有投影/0600同卷、停用/重启不重放/旧会话拒绝；原网络与日志全回归通过，自有临时资源已清理。官方严格设计审计对精确干净源码0问题。证据[evidence/scheduler/results.md](evidence/scheduler/results.md)。全27当前0完整/9部分/18计划，无交付上传或真实服务/凭据更动，OS/平台等限制保持。

## 2026-11-02 M02唯一主线中途检查点

M04 dirty state独立stash bb5792fc…及bin/m04-freeze-20261101保全，c62a644记录串行要求；未丢弃/混入M02，无其他实现worker。短期真实受保护源→实际共享HTTPS/WSS→GUI审批/取消/使用/换证失败保旧/未知同owner重登录只读核对/停用/重启锁定再导入的Mac闭环已过。独审4项已实际RED→GREEN并复核无P1/P2；详见evidence/m02-frontend-tls。全量门禁与精确干净Docker验收进行中，130前端已过，不能将Go或容器运行中算通过；当前无审批/环境阻塞。持久生产托管、SNI/混合端口与其余完整M02仍未完成；其他模块停止新增工作，无物料上传发布。

M02首个真实HTTPS/WSS包最终闭环：9aac86c精确干净源码完整Dockerfile→ARM64镜像b5c310751e79…→实际内部网络HTTPS/WSS/审批/取消/拒绝来源/错误配对保旧/换证/原回执幂等/停用恢复/重启锁定与重新导入均通过；实际持久state.json及公开状态/日志无私钥，原私网/宿主127适配/规则/CORS/日志/调度等全回归通过，新建容器/网络/卷/peer清理已确认。两轮串行独审4项RED→GREEN，最终无P1/P2。精确干净源码设计审计0问题；完整门禁130前端/core279.834s/server21.455s，六目标18+两core编译、应用依赖与工作流检查过。见evidence/m02-frontend-tls/README.md。仅短期实际闭环关闭，不是M02/M05完整或生产持久托管资格；接着仍串行M02的SNI/多证书及显式混合监听等缺口，不跳其他模块。旧OS43High/模块公告/平台/人工资格保留，无真实账户/凭据/网络/旧服务改动，无交付上传发布。


## 2026-11-02 M02 same-port HTTPS upgrade closure

Runtime e599474 (application3793903) is qualified for explicit exact-domain HTTP-to-HTTPS308 and per-path inherit/deny/redirect/query policy with Schema7. Final full gate136frontend/core331.147s/server23.528s race, actual legacy+SNI/mixed/upgrade browser24preferences/narrow and clean full-source ARM64 imagec62f618a lifecycle including8second expiry and own cleanup pass. One fresh review found2P2; nullable legacy Spec and misplaced helper probes fixed in one pass. Mounted failed-receipt authoritative reload/retry fixes prior draft-confusion Minor; not claimed as injected actual server-failure browser qualification. Full evidence/rulings/remaining: [m02-upgrade](evidence/m02-upgrade/README.md).

M02/M05 remain partial;27total0complete/9partial/18planned. Only M02 continues, next remaining domain/target/routing (canonicalization/IDNA/wildcard safety first), then business authentication; no other module resumed. Persistent custody/ACME/real credentials/trust/public access and native NAS/router/OS/libc/CPU/low-resource/device qualification remain open.18+2compile/scans/design checks do not replace those runtimes. Go0reachable/0imported+1unimported-module advisory/npm0, old OS43High not rescanned/cleared; Vite624kB warning remains. No deliverable upload/push/release/real account/network/device/old-service operation. M04 stash bb5792fc08dc5b0769ec9c822642439102c057a9 unchanged; own Docker cleanup confirmed, known old3peer/network untouched.


## 2026-11-02 M02 exact-IDNA bounded closure

Runtime cb35619, application flow151c7f2/review fixes10c9b3f + real legacy TLS compatibility. Exact U-label/case/one-dot input -> authoritative canonical ASCII preview/digest/save/conflict/certificate coverage/SNI/Host/own308; raw GUI request spelling preserved, browser estimate never authority. New numeric/hex IP-like/invalidACE/wildcard inputs rejected. Whole normalized TLS set preflights conflicts before material; server canonical/retained-legacy/unverified labels distinguish validation. Old state domains not silently migrated, same-object literal legacy compatibility and ASCII-case real TLS retained; Schema7 unchanged and rollback limits remain.

Final full gate140frontend/core330.334s/server20.742s race; real final GUI IDNA and legacy workflows24preferences/narrow/cancel/unknown/stop/restart plus synthetic old-record label,18+2compile/scans/design checks; exact clean full-source ARM64 image893811e3... actual IDNA/SNI/308/HTTPS/WSS/source rejection/expiry/restart/fresh approval/stop and own cleanup pass. One fresh review3P2+1P3 regradedImportant, all fixed in one pass with observed RED/GREEN; additional real legacy421 fixed in same pass. See [m02-domain evidence](evidence/m02-domain/README.md) and CHECKPOINT rulings/costs. No new deferred Minor.

M02/M05 remain partial,27total0complete/9partial/18planned. Next ONLY M02 single-label wildcard full flow (exact precedence, apex/deep-label/management boundaries, certificate/SNI/concrete redirect authority and approval/lifecycle/UI), then safe backend DNS/rebinding/multi-target/default/failure, remaining redirects and business authentication. Wildcards remain explicitly rejected today, not completed or deleted. Current restricted IDNA/Unicode compatibility, HTTP2/3, platform/AX/native-popup/language/production protected custody/ACME and full M02 fields remain open. Native NAS/router install/service/upgrade/uninstall/data/CPU/OS/libc/low-resource qualification not replaced by Docker or compilation. Go0reachable/0imported+1unimported module advisory/npm0; old OS43High not rescanned/cleared; Vite632kB warning. No real credentials/trust/public/network/device/old-service or delivery/upload/push/release operation; M04 stash/backup untouched. No current execution/approval blocker.

2026-11-02授权补记：npm audit在用户明确同意registry.npmjs.org依赖元数据外传后执行一次，退出0；恢复通道后读取原报告0漏洞（197依赖），未重跑。此前拒绝/待批准记录保留作历史，本轮npm缺口已闭合，非OS扫描。
