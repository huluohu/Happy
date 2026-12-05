# 自动 DDNS policy 纵切合同候选 v3（只设计，禁止据此直接改产品）

2026-11-18。手动链e940/0e9/05c不变。发现包修版0828bc4已完成独立窄验收（15根39节点），不等于自动策略验收。本合同是下一新schema/grant/runtime的候选，不表示授权已实现或用户已开通。旧200run/总1600保留为早期有限里程碑，**不当作完整DDNS的终局设计**。

## 1. 核心闭环与范围

正式owner明确批准持续策略后，不逐轮人工确认：定时读取固定ipify相应family→读取固定Cloudflare单记录→若地址变化按策略只PATCH content→耐久结果；连续两周期地址变化及第三相同零PATCH是基本验收。无新provider/URL/脚本/任意工具。Cloudflare原unknown栅栏、固定生产TLS和endpoint、原once approval全部不变。

新grant显式跨普通logout，最长7天；密码/owner/identity epoch/authVersion变化、服务配置变化、策略停用、凭据关闭、expiry撤销；clock回拨仅撤销RAM armed权力并暂停，未过期且身份仍有效的持久grant可在时钟追平后经显式rearm恢复。进程重启必needs_rearm，不把新snapshot incarnation当旧授权；重新同意不清旧unknown。

有限里程碑200run/32writes可用于先验收，不应发布为“长期自动已完成”。最终建议可选runBudget至2016、writeBudget至2016（默认较低并明确显示），不超过有效期/间隔所能发生的due数；最长7天与最小300s已有自然上界。用户可选择低预算，到限暂停并解释，不自动续期或加预算。长期使用需明确续授权，不能称永久无人值守。

## 2. 独立控制API，避免与原actor:key混淆

此前草案使用通用key会要求永久保留无限控制键，或修改旧Keys；改为**新类型的单调controlSeq，不接收通用key字符串**。不承诺它与旧手动actor:key是同一命名空间；旧Keys一字不改。不能把相同字符串在两个API的行为叫全局幂等。

所有POST严格4KiB/UTF8/转义/duplicate/unknown/null拒绝，auth/issued unscoped owner先于body。preview无网络。controlSeq为十进制JSON整数1..2^53-1（保持JS精确）；内部上限也为该值，到限停，不回绕。随机48lowerhex planID绑定原session/authority、AutoDNS.version、configVersion、identityVersion及完整draftdigest，2分钟expiry。至多64在内存review，互相不扩大旧once配额。

- GET `/api/ddns/auto/list` →200 `{"version":N,"capability":{"available":bool,"reason":code,"maxPolicies":8,"minIntervalSeconds":300,"maxGrantSeconds":604800},"policies":[PolicyView],"runs":[RunView],"unknownTargets":[FenceView]}`。
- POST `/api/ddns/auto/preview` 输入 `{"operation":"create|replace|enable|disable|renew|rearm","policyId":""或48hex,"expectedRevision":N,"draft":PolicyDraft或null}`。create/replace/renew/enable必须完整draft；disable/rearm的draft必须null，不靠客户端重复描述扩大授权。rearm只新绑定同一未过期grant的当前sealed凭据，需要显示当前ref和zone，不能续期/补预算。
- 输出200 `{"id":48hex,"controlSeq":N,"version":N,"configVersion":N,"identityVersion":N,"operation":enum,"before":PolicyView或null,"after":PolicyView,"expires":UTC,"digest":64hex,"networkDisclosure":固定枚举,"retentionDisclosure":固定枚举}`。所有风险为结构化固定枚举并由六语UI解释。
- POST `/api/ddns/auto/execute` 输入 `{"planId":48hex,"controlSeq":N,"confirm":48hex}`，confirm必须planID；200 `{"receipt":ControlReceipt,"policy":PolicyView}`。这只是策略提交，**不表示某轮DNS成功**。原HTTP请求结束不撤销已提交持续grant。
- POST `/api/ddns/auto/receipt` 输入 `{"controlSeq":N,"planId":48hex}` →200 `{"receipt":ControlReceipt}`，只原actor正式owner。<=highwater但receipt已正常过期返回410 `{"code":"auto_receipt_expired"}`，绝不重做。
- POST `/api/ddns/auto/cancel-review` 输入 `{"planId":48hex}` →200 `{"cancelled":true}`，仅原session；不会取消已提交policy。policy停用走上述disable review/execute，名称不同不得误导用户。

ControlReceipt固定：`{id,planId,controlSeq,policyId,operation,status:"committed",version,revision,at,digest}`。preview阶段只建议 `controlSeq=lastCommittedControlSeq+1`，并行多个preview竞争同seq只准一次提交；seq和receipt/policy同主stateSave。低于/等于highwater从不执行；两个入口均先核当前正式owner，再只在原actor、planId与controlSeq完全相符且私有receipt的operation/draftDigest/targetDigest关联合法时恢复原结果。execute还须confirm==planId。跨actor、不同planId或已淘汰seq统一410 auto_receipt_expired，不返回policy、digest、是否曾存在等信息；不因同seq将第一次结果冒作另一请求成功。operation/digest不接受客户端重写，保留receipt依自身不可变review快照及域分隔摘要校验。Save ACK丢失RAMwriteBlocked；重启按耐久highwater/receipt真实结果判断，旧RAMplan不恢复。没有新增长期actor:key集合。

## 3. 公开数据精确字段候选

PolicyDraft全部必需：
`{name:string<=32ASCII,service:string,source:"ipify-ipv4-v1"|"ipify-ipv6-v1",intervalSeconds:300..86400,until:UTC,runBudget:1..2016,writeBudget:1..runBudget,enabled:bool}`。
目标由当前服务的已合法CloudflareDNS绑定，不能客户端传任意endpoint/record覆盖。family须与记录A/AAAA一致。服务enabled=true才可启用。相同zone+record同时最多一个控制者，policy desiredEnabled时手动外发拒冲突；先disable并cancel/join才可新手动review。旧手动target unknown永远优先拒绝。

PolicyView全部必需：
`{id,instanceId,revision,name,service,source,intervalSeconds,until,runBudget,writeBudget,runsUsed,writesUsed,desiredEnabled,condition,code,nextDueAt,lastRunId,target,retention}`。
- target完整非秘密：`{provider:"cloudflare-v1",credentialRef,zoneId,recordId,recordName,recordType,configDigest}`。无token、路径、epoch、凭据incarnation或session。
- condition闭集`disabled|armed|observing|patching|paused|needs_rearm|expired|blocked_unknown`；code固定枚举，nextDueAt/lastRunId使用明确null或值，不省略。
- retention固定：`{recentRuns:32,summary:true,unknownPermanent:true}`。若只实现全保留200版，必须不同capability/version，不能偷偷宣称32ring设计已实现。

RunView：`{id,policyId,instanceId,revision,runSeq,dueAt,startedAt,finishedAt,phase,status,code,observation,providerBefore,providerAfter,intentDigest,configVersion}`。
- phase闭集`reserved|observing|patch_prepared|terminal`；status闭集`running|no_op|succeeded|failed|cancelled|unknown`，每phase允许组合必须严格关系表。
- observation明确null或`{source,family,address,observedAt}`；before/after明确null或canonicalIP；finishedAt只有terminal非null。
- `patch_prepared/running` 表示PATCH可能已经发生，重启转unknown。reserved/observing只准GET，重启cancelled/interrupted并needs_rearm，不能恢复重复PATCH。
- intentDigest绑定域分隔`auto-ddns-intent-v1` + policyInstance/revision/runSeq/target/configVersion/observedIP/providerBefore/credentialRef，不能拿手动digest互认。

FenceView：`{zoneId,recordId,policyId,runId,at,code:"auto_provider_unknown",historicalOutcome:"unknown"}`；非owner serviceACL可看相关安全摘要，但不泄露privategrant，未授权service不返回。直接receipt/list管理能力仍由正式owner断言，不借MCPflag。

## 4. 私有grant与同store布局

候选主diskState新增唯一 `autoDNS` 私有子对象；非空才feature schema36。服务与旧manual Job/Audit字段不改变。旧schema35读取36必须在写任何文件前拒绝；36 without autoDNS可因保留该特征历史而允许，但不得静默降级删除子对象。null/duplicate/unknown/非法关系全部拒读。新schema检测同时覆盖retained policy/run/fence/receipt，删到无active也不能遗漏unknown/history。

AutoDNS内部：
`{format:1,version,lastCommittedControlSeq,lastObservedClock,policies:[PrivatePolicy],controlReceipts:[PrivateReceipt],recentRuns:[PrivateRun],summaries:[Summary],unknownFences:[PrivateFence]}`。
公开State不直接序列化这个字段；显式list和独立auto历史DTO投影。若后续统一Jobs/Audit显示，使用**新operation和派生视图**，不能写回或覆盖原手动Jobs/Keys/Audit，不能伪装通用receipt。稳定runID、serviceACL、UTC排序/分页与未知字段closed decoder需共同设计，没完成前只专用列表，不宣称全局历史接通。

PrivateGrant增加：sourceKind固定password_management_session_v1、sourceAuthorityLabel/sourceIssuedAt/sourceExpiresAt（仅不可变来源证据，不含cookie/会话digest）、issuedActor/identityEpoch/authVersion、policyInstance/revision、targetDigest、issuedAt/until、runBudget/writeBudget、discoveryConsent/continuingWriteConsent/retentionConsent固定true、原批准controlSeq。首批仅允许由正式密码验证路径签发的原始unscoped-owner管理session批准；拒绝所有passkey/device来源（包括无DeviceID的passkey）、bootstrap/recovery、未签发native principal和伪造角色。必须正面证明password来源，不以“设备表没查到”当密码证明：现有matchesAuthority/activeIssuedAuthority之外，未来需原签发路径记录不可伪造RAM来源或等价闭合证明；该新增来源接线是待验实现，当前代码不冒称已提供。确认前和Save后生效前原source必须仍live，且新grant直到此后才具有独立持续权力。sourceExpiresAt不截断已明确批准的新grant，因为这正是跨会话持续授权的独立同意，而非延长原30分钟session；UI需明确说明新grant最长7天。运行期每轮核原actor仍为unscoped owner、epoch/authVersion一致、grant未撤销/未过期；普通logout/会话自然到期不撤销这个独立grant，账号/角色/密码变化和明确策略停用必须撤销。没有设备来源就不能把短期设备权限升级到7天；未来支持设备须另合同和逐轮source revocation/expiry绑定。rearm必须同样的新密码来源、原actor和原scope，不能复活identity/authVersion已失效的grant。当前已绑定credentialIncarnation只RAM；重启不从磁盘重建该权力，needs_rearm后重新绑定同scope的当前snapshot。

## 5. 轮次与防重放高水位

每稳定slot持久 `lastConsumedRunSeq`、`lastConsumedDueUTC`、`anchorUTC` 和 `lastObservedClock`，不是只放在可替换instance；replace生成全新instance但旧unknown和所有slot高水位保留。具体due算法见下方v3修订：没有立即首轮，严格不补跑。锁内reserve原子推进runSeq/due并消费runBudget，写入完整run槽后才GET。并发tick同due只能一个；missed推进也须先耐久确认，失败不外发。

发现失败只本轮failed，不用旧IP；providerGET失败也不PATCH。比较相同→no_op并保留观察证据，不消费writeBudget。不同则在同锁事务内新鲜验证grant/config/incarnation/ctx/预算，消费writeBudget、完整patch_prepared intent先Save；ACK成功后fresh时间/代际再次检查，再单次PATCH。已可能PATCH后的任意异常unknown永久target fence，无retry。新轮次网络总窗口为reserve成功ACK后起算6秒的独立ctx，每请求上限min(2秒,剩余窗口,grant期限)；总窗口包括后续解析及Save等待所消耗的时间，但不保证阻塞磁盘Save或最终join可在6秒物理返回。等待并发槽时不创建round、不占未来due，获得槽后重算due；reserve本身Save延迟后需重查grant/due有效性。每次Save返回后且第一I/O前重查fresh时钟及ctx，窗口已耗尽则零新I/O。终态落盘和安全清理允许晚于窗口，期间不再外发；不能以三次2秒宣称整个round墙钟6秒。原手动2秒不变。

成功终态和`lastConsumed*`、计数、recent/summary、fence释放必须同一次主stateSave，禁止双store事务。restart看到patch_prepared必须unknown，不GET洗白；看到已succeeded保持已验证结果，不重复。terminalACK损失RAMunknown/writeBlocked，重启只认disk真实状态，不自动重复本due。

## 6. 容量：初版与真正可续期方案必须分开

### 有限首片
200run/32write/8策略，累计最多1600条全部保留，满就pause，没有删除/轮转。它可以证明真实两轮变化第三no-op，但16h40m最密到限，不能称完整长期DDNS。新实现若止于此，capability必须明确finite-history，不暗中承诺续期即可继续。

### 推荐后续有界history方案（只设计，无实际删除）
- 每policy最近32个**settled且明确结果**run环；policy≤8 →最多256条。最多2active run另占完整槽。
- 成功/no_op/未PATCH失败的更早记录，只在同一原子终态提交中折叠进不可回退计数Summary：`completedCount,successCount,noOpCount,prePatchFailureCount,lastSettledSeq,lastSettledDue,firstAt,lastAt,lastVerifiedAddress,lastVerifiedAt`。摘要不声称保留旧逐条审计或能证明任何已丢记录的详细内容。
- `unknownFences` 独立表总容量128（永久unknown + 活跃reservation合计，不是各128），保留完整必要immutable target/run/intent证据与原actor绑定，不进入ring、更不能被Summary覆盖。已有manualunknown仍原位置原样，不迁移不清除。unknown表满，新target可能PATCH的admission暂停；不得淘汰最老未知让业务继续。
- 未知run从recent槽移入永久fence槽必须**同一事务**，且完整内容不丢；严格引用校验确保每个unknown恰有一永久证据、任何删/改known值都会failclosed。若这条迁移关系未证明，宁可保留unknownrun pinned在ring造成容量暂停。
- 每runSeq<=lastConsumedSeq都永不再执行；历史已摘要时查询410 `auto_run_history_expired`，返回summary范围但不杜撰旧结果。同旧controlSeq高水位原理，有限history删除不会把旧due/旧确认变新请求。新的业务周期可因新due生成新seq，与重新执行旧未知是不同事。
- 每个policygrant预算用尽必须显式renew确认生成新revision/预算；renew不重置global consumed sequence、旧summary、未知target表，不让旧控制request重复执行。

**许可边界：** 当前只允许设计，不允许删任何已有数据。未来默认启用rollinghistory前，用户批准policy的preview必须说明“仅保留32条已明确结果明细，旧明细聚合统计，未知永久保留”，其确认只授权此新auto子域内的正常结果轮转。它不授权删旧手动Jobs/Audit/Keys、其他模块数据、源码、缓存或历史备份。尚未批准的旧policy不能自动改为rolling模式。

## 7. 固定slot可避免扩大集中writer行为，但需严格证明

集中把stateCapacity改成感知RAM余量会影响所有写入者，某些通用入口/回归关联已拒审范围；不应为新功能顺手修改受限模块或其测试。建议首片验证更窄的**子域固定编码槽**：run每个2048B，policy4096B，永久fence含完整证据候选2048B，summary固定1024B，控制receipt固定1024B/最多64，autoheader固定4096B。每个大小均含所有字段、ASCIIpadding和JSON转义，不是sizeof(struct)。数组逗号/外层key也计入全文件实算。

新增run/fence/policy/receipt槽在任何外发前就预分配持久空间；后续phase/terminal/recovery只更新已存在槽，严格相同或更小的整体序列化长度。固定值字段不能omitempty；时间固定UTC格式；padding必须是标准ASCII填充且长度恰补合法编码，load/clone/marshal严格保留；未来新增字段必须新format不能挤掉证据。

一个可能PATCH的run应同时预留一个permanent-unknown槽，正常verified terminal原子解除未使用的预留；不能等失败时才找额外空间。最多2个活跃预留。拒绝现有same-targetunknown后才能reserve。直接删除未知槽始终不允许；释放仅针对尚无unknown且本run已verified成功，或有可验证证据证明PATCH尚未发出的取消reservation；任何可能发出/ACK不确定均不释放。

固定auto子域不足以证明主state安全。拟限制所有auto-only phase/terminal/recovery/control写入：不变更外层State.Version/AppliedVersion、旧Jobs/Audit/Keys/快照或外层时间，仅变autoDNS；schema36在启用控制提交时先完成，不能延迟到terminal。外层其余字节对同一最新state的转换必须逐字段相等，外层编码差值为0才有整文件不增长结论。实际代码如需要额外外层变化，就必须在auto内预分配padding明确吸收其可证明最大增量并全文件测量；没有证明直接阻断该设计，不动受限writer来补救。不能把当前子域估算称为已有容量保证。磁盘I/O本身仍可能失败，writeBlocked/unknown语义不变。此方案只保证容量非增长，不声称Save永不失败。policy pause/expiry也必须使用现有policy槽，不因空间满又不能记暂停而偷偷继续。

必须以实际codec证明这些上界。若完整run/不可变证据无法装2KiB，不得截断字段，需升slot尺寸/减少历史数量并重审总8MiB预算。候选rollinglayout约256×2KiB+128×2KiB+8×4KiB+64×1KiB+其他固定槽<1MiB，但这只是估算，不能当实际序列化证明。

## 8. 允许的共享触点和潜在禁区

可能的机械共享触点：`types.go:diskState`新增字段；`identity_state.go:private envelope/validateDiskEnvelope`字段与schema关系；schema feature detector/support上限；`store.go`decode调用新私有codec但不改变其他模块写规则；Gateway.Open/Close/配置与身份失效钩子只加auto取消，公开state示意capability必须与UI共同冻结。

不得通过新auto链修改已受限的WebDAV实现/旧export-inventory测试，也不重跑其被拒审查。旧generic gateFAIL仍保留，不能把新schema局部PASS称全state安全。若某个必须的shared change需要证明受限模块语义（例如修改全局export分类/全局容量规则/通用读取权限），应作为明确依赖阻断上报，不换文件名绕过。优先固定slot+独立auto DTO避免该依赖。

## 9. 可实施先后与验收闸口

A. 发现包独审完全闭合；pure policy/run codec在**独立internal包**先实现无运行时/无store激活的关系、固定slot与highwater模型。需本合同先通过，不自动据此启动。
B. pure序列测试覆盖两周期变化第三no-op；all phases最大字段/Unicode拒绝/slot精确字节，32/33settledhistory摘要保持counts，unknown永久不变，128/129unknown拒入，旧due/controlSeq不复活，delete/replace/renew不清fence，2active与普通statefill模拟。
C. feature36可逆拒读/同文件事务/ACK-loss/restart测试，旧35正常正控。此时依旧无真实网络。
D. controller接真实owned双TLS，正式ownerpolicy review/confirm，持续跨logout按明确grant运行、撤权/expiry/Close即时取消、200策略提交回执后后台两轮、unknown/readback不洗白；测试构建资格单列。
E. 新六语UI/严格DTO/权限矩阵/中央schema与productionnative启动profile；不触真实IP发现或真实DNS除非另授权验收。完成前不得声称完整自动DDNS。

预算/rolling许可/slot布局/新的controlSeq域、schema36与公共历史语义均待独立审查及内审冻结，当前没有产品变更。

## v2澄清：稳定slot与跨replace的高水位（仍待审）

为避免replace不断产生需要永久保留的新highwater对象，policyId定义为最多8个稳定slot ID；instanceId每次replace重新生成，**slot级runSeq和最后消费due/counters绝不清零**。直到新功能明确删除/迁移协议前没有delete slot API。replace可以换绑定目标，但slot内summary为全生命周期聚合，只给正式owner；不能把旧target统计标成新target统计，也不能把summary给只拥有当前service的scoped读者。公开RunView补两个必需字段 `service` 与不可变 `target`（字段同PolicyView.target），按run当时service授权；unknownFence同理带原service。旧instance的明细若轮转，只给owner返回其已过期状态，不根据当前policy target重建过去的内容。

runSeq跨instance单调，加instance明确分辨配置代际；instance被替换后原grant/review立刻失效，即使seq数字更大也不能回到旧instance。Summary有 `scope:"slot_lifetime"`，不推断某一旧地址是否曾成功；lastVerifiedAddress必须同时保留其targetDigest/instanceId/service，默认owneronly。期内usedBudget属于当前grant，其基线是grant开始时的slot累计counter，而不是覆盖清零总counter。

数组行转移的逗号/空数组差异、控制版本位数、全子域header增长也计入slot证明；不能只比较每个record。建议全AutoDNS header本身有精确padding以吸收固定元数据变化，另对每次转换断言整个主state编码不增长；失败则不启动该阶段。此澄清不构成已实现空间保证。


## v3 审查闭环：精确执行模型与尚待证明边界

本版保留原v2全文于 POLICY-CONTRACT-v2-07f993.md；审查原件为 ../ddns-automatic-independent-review/POLICY-V2-REVIEW.md。以下规则与上文构成同一候选，仍无schema/grant/runtime实施或数据删除授权。

### R1/R2：来源和查询授权

源码核对依据：session_authority.go 的 matchesAuthorityLocked/activeIssuedAuthorityLocked 维护原始指针身份、issued与有效期；device_identity_grant.go 的 passkeySessions[a] 存在性标识设备/通行密钥来源，不能只看 deviceSourceExpiryLocked 返回false就当普通密码来源。首批积极限定password来源，要求preview、execute、renew、rearm所有入口同一来源校验；只读receipt也要求当前正式密码owner原actor，但不要求原批准session仍在。保存的source证据永远不是恢复出的可执行Principal。跨actor同seq、不匹配planId、过期不存在seq统一410；非法当前authority仍401，越权不因拥有全局seq而变查询能力。管理list只给当前有权管理的正式owner，不能利用receipt返回其他owner的原确认结果。

### R3/R6：锚点、跳过、预算与回拨

- 所有时间固定UTC精度（codec阶段冻结），采用整数秒interval与精确time比较。新grant批准时间T，create/replace/renew/enable建立新anchor=T，第一due=T+interval；**无立即首轮**。due严格早于until才可admit。7天/300秒、严格小于until时最多2015轮；2016只是统一字段硬上限，实际批准budget还必须≤按本次anchor计算的due数N。until≤T+interval时N=0，拒绝enabled新grant而不是偷跑一轮；disabled draft可保存但enable时须重新给有效期与预算。
- N=max(0,ceil((until-anchor)/interval)-1)，以整数时间算法避免float误差。firstDue还必须严格大于slot.lastConsumedDueUTC，按新anchor网格找最早满足者；有效N从此firstDue计到严格小于until。replace/renew/enable绝不清runSeq、lastConsumedDue、lastObservedClock或unknown。预算新baseline仅指新grant开始时累计runs/writes；rearm不更新baseline或until。
- rearm保留原anchor与interval，不安排立即轮；只选当前fresh时钟严格之后的第一个网格due，同时晚于lastConsumedDue。rearm确认中显示不可变完整target、当前credentialRef/zone和明确sameScope=true；当前snapshot的ref/zone/targetDigest不等原scope即拒绝，不能用rearm修改目标。更改interval必须replace或renew完整确认，不能暗改。
- tick将due窗口定义为[due,due+interval)，与until相交。若错过多个，跳过所有较早窗口，只允许当前窗口最新due一次；如果当前时刻已>=until，全部剩余due跳过并expired。跳过推进lastConsumedDue到最后已跳过due，**不增runSeq或runsUsed**。推进与新run reserve可同一次Save；仅跳过也必须Save ACK，失败暂停不外发。获得并发slot和reserve Save返回后重新计算窗口，过窗则该已reserved run记cancelled/missed，消耗已经耐久计入的runBudget但不补回、不PATCH。
- 发现时钟now<持久lastObservedClock，立即RAM deny/cancel，再尽力持久paused_clock；写失败writeBlocked。只有时间追平高水位且正式owner显式rearm才能恢复，rearm仍跳过过去due。重启不重置该高水位，恢复Save也不可降低。所有参与安全决策的时刻在相应durable事务中以max记录；纯RAM观察的更大时间不声称跨崩溃保留，但没有耐久消费的due也从未授权外发。
- slot runSeq、全局controlSeq、auto version/revision及累计计数统一上限2^53-1；即将溢出时先拒绝外发/新控制，不wrap。pause状态不能靠递增已满计数才能表达；RAM failclosed与已存在固定状态槽保存不增加该计数。整数耗尽不通过replace重置绕过。

### R4：真实主state容量证明，不借用旧16KiB reserve

首个pure codec模型只能证明auto子域，不能据其接受store接线。后续必须在合法真实diskState（含正式身份）上验证：使用任意最新合法外层state S，clone→auto转换→marshal的非auto字段逐字相同；自动末态/recovery整文件len(S')<=len(S)。将版本数字边界、已有Audit/Jobs、identity、schema35→36首控事务、数组逗号、clone/load和padding字段保真列入证明向量；不得为了构造边界读取/改受限模块实现。首控/新槽分配允许增加，但必须过现有stateCapacity并Save ACK才获任何网络资格；不能占用现有16KiB recoveryReserve作为auto预算。

auto-only终态不写通用审计是明确的功能取舍，专用可验证历史独立展示，不能宣称全局审计完整。若产品要求auto改变State.Version或原Audit，则本“零外层增量”假设不成立，须重新设计并审查，不得在实现时悄悄加字段。其他模块并发save只能改变被锁保护的最新S；auto转换必须基于该最新S而非过时snapshot覆盖他人数据。当前没有编码实现，因此所有容量数字仍候选值，不是空间安全验收。

### R5：128统一预约表与完整unknown证据

PrivateFenceSlot分两种互斥状态 reserved|unknown，总数≤128，未知记录永久pin。每个slot含reservationId、完整target、immutable service/actor、policyId/instanceId/revision、runId/runSeq/dueAt、configVersion、完整intent/intentDigest、观测与providerBefore/desiredAfter、credentialRef（无secret）、startedAt/patchPreparedAt/terminalAt、phase/status/code；unknown必须能独立恢复整条不可变证据，不依赖当前policy或可轮转recentRun。若完整证据超过2048字节需调大槽，不截断。

reservation按zone+record唯一，并与run引用双向一一校验；manualunknown先阻断，auto unknown/reservation同target也拒绝。g.mu内原子检查 unknownCount+reservationCount<128 并随patch_prepared/writeBudget一次Save；ACK前绝不PATCH。两个active竞争最后一个位置至多一个成功。重启reserved patch_prepared一律同槽unknown，编码不得增长，不再分配第129槽。已发出后错误、终态ACK损失RAMunknown都不能释放预约；明确verified成功或**可证明尚未发出**的取消，才同终态事务释放reserved槽。GET-only失败从未预约则无槽释放。oldunknown不可读回成功、不随成功history摘要而删。

### R7：HTTP与验收一致性

策略execute固定200 {receipt,policy}，只是耐久持续策略提交，不是202 job，也不是DNS成功。真正轮次由list中的独立RunView观察。测试必须先收到该200再允许后台首次owned发现/Cloudflare流继续，验证HTTP正常结束不撤销独立grant；不修改原manual202语义。

追加必要纯模型/整合向量：所有passkey/device/伪造来源拒绝；短session到期前成功批准与到期跨Save拒绝分别测试；logout后仍按独立grant运行但账号撤权停止；双actor同seq/错plan回执均不可见；300秒/7天2015次、until刚好firstDue、1ns余量、missed、replace新网格、rearm无立即轮、回拨重启；127unknown+双预约仅一成功、128unknown拒绝、预约转unknown无需增长；真实外层版本10/100位数边界不被auto改动。此处只规定未来证伪标准，未运行这些测试。


## 纯模型首片冻结补充（无运行时授权）

时间codec统一精确UTC纳秒文本：YYYY-MM-DDTHH:mm:ss.nnnnnnnnnZ，固定30字节，年份0001..9999；拒绝offset、缺小数、变长小数、非canonical以及null代替必需时间。不得截秒；1ns的until/expiry/rollback差异必须保留。所有计算采用整数秒+纳秒或等价无溢出比较，禁止把最大年份time转换为溢出的UnixNano；interval是整数秒。可选时间以显式null表示，padding计入其与30字节值的差额。外层时间保持原产品格式，不由此变更。

phase/status/证据关系闭表（其他组合全部拒绝）：
- reserved/running：startedAt必需、finishedAt=null；observation/before/after/intentDigest=null；无fence reservation、write未消费。
- observing/running：startedAt必需、finishedAt=null；observation可null或完整已验证值；before可null或canonical同family；after/intentDigest=null；无fence reservation、write未消费。
- patch_prepared/running：完整observation/before/after/intentDigest/patchPreparedAt、finishedAt=null；恰一同target reservation、write已消费；before!=after且after==observation.address。这是可能已发送边界，重启必unknown。
- terminal/no_op：finishedAt必需；完整observation且before==after==observation.address；intentDigest/patchPreparedAt=null，无reservation/write消费。
- terminal/succeeded：完整patch_prepared证据和finishedAt；status仅来自明确verified响应；相应reservation原子释放，write不退还。
- terminal/failed：仅GET/准备前的固定错误码；finishedAt必需；可保留已验证observation/before，但after/intentDigest/patchPreparedAt=null；无reservation/write消费，不得用failed表达PATCH失败。
- terminal/cancelled：GET前/期间取消沿failed证据规则；或明确pre_send_cancelled，保留完整patch_prepared证据及write消费，且必须有模型内一次性的尚未发送边界证明才能释放reservation。单凭客户端声称code不足；恢复patch_prepared没有该RAM证明只能unknown。
- terminal/unknown：完整patch_prepared证据及finishedAt；唯一immutable同target unknown fence完整保留；write/run预算不退还，不能从unknown转succeeded/failed/no_op，即使readback相同。

所有terminal禁止继续外发。finishedAt>=startedAt，patchPreparedAt在两者之间（running时<=当前持久观察高水位）；回拨导致终止时使用max(本次时钟,已持久阶段时间)作证据时间并固定clock_rollback码，不伪称墙钟准确。code按上述每格闭枚举，首codec测试文件须显式列出而不是accept任意string。纯模型无法证明真实网络尚未发送：只用不可由JSON导入的瞬态阶段令牌模拟，持久恢复绝不重建令牌。这是未来真实controller需单独证明的依赖。
