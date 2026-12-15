import type { Locale } from "./preferences.ts";
const en = {
  title: "Private FTP / FTPS",
  help: "Strong TLS and passive data only, on exact IPv4 loopback. Every data connection must resume its own control-session TLS ticket. Clients without that capability are unsupported; no IP-only fallback.",
  boundary:
    "LAN/public access, active FTP, IPv6 and broad client/platform interoperability remain unverified or unsupported. This is not complete M13. No path, home directory or existing private blob can be adopted.",
  lifecycle:
    "Each business subject has a separate owned private filesystem. Management logout does not revoke a committed business grant. Owner/certificate revocation or Stop closes live transfers. Restart is locked until fresh passwords, key material and exact approval.",
  limits:
    "Private storage: 64 MiB/file, 256 MiB/resource, 1024 entries. Transactions serialize. Graceful upload EOF is not proof of the sender’s intended length. Socket closure cannot recall copied bytes.",
  name: "Service ID",
  certificate: "Approved public certificate",
  openCertificates: "Open certificates",
  firstCertificate:
    "Prepare an enabled certificate before entering business passwords. Changing the certificate clears staged credentials.",
  discardForCertificates:
    "Discard this FTP draft, including passwords, the key selection and local staging references? Saved services and files stay unchanged.",
  discardAndOpen: "Discard and open certificates",
  new: "New service",
  load: "Load saved configuration",
  refresh: "Refresh",
  prepare: "Review start / unlock",
  stop: "Review exact stop",
  check: "Check original receipt",
  stopUnconfirmed: "Stop not confirmed. Check the original receipt.",
  stopChanged:
    "The selected service changed. Review the current entry before stopping it.",
  saved: "Saved services",
  scope: "Find a username across saved services",
  chooseSubject: "Select an exact username",
  scopeHelp:
    "Matching names have separate private storage. Stopping a service affects every account on that service, not matching names elsewhere.",
  alsoStops: "Other accounts on this service",
  accountRead: "Check account",
  accountPreview: "Review suspension",
  accountImpact:
    "Disconnect this account and its transfers, and deny new logins on this listener until the service is started again. Other accounts and stored files remain unchanged.",
  accountCancel: "Cancel review",
  accountConfirm: "Confirm suspension",
  accountPending: "A review is pending. Check again after two minutes.",
  accountDraining: "New logins blocked. Connections are still closing.",
  accountSuspended: "Suspended until this service starts again.",
  accountUnknown: "Unconfirmed. Check this account again; no automatic retry.",
  empty: "No saved FTP services",
  enabled: "Saved enabled intent",
  runtime: "Actual runtime",
  controlOccupancy: "Tracked control connections",
  passiveOccupancy: "Reserved passive ports",
  occupancyScope:
    "Sampled on status refresh. Port reservations do not count active transfers.",
  policy: "Exact network and lifetime policy",
  users: "Separate FTP business subjects",
  user: "Username",
  password: "Fresh password",
  show: "Show",
  hide: "Hide",
  add: "Add subject",
  remove: "Remove subject",
  stageUsers: "Stage complete credential set",
  stageHelp:
    "One to eight exact case-sensitive usernames. Fresh passwords replace the entire set; management credentials are never FTP credentials. Existing subject names and IDs cannot be reassigned.",
  staged:
    "Temporary metadata staged; no listener or private resource was created.",
  key: "Matching private-key file",
  keyHelp:
    "Protected browser context only. UTF-8 PEM, at most 4096 bytes. Selection sends nothing. Staging clears the selection and secret references; every new attempt requires reselection.",
  stageKey: "Stage key material",
  keySelected: "A local key file is selected; it has not been transmitted.",
  cancelPending: "Cancel local staging wait",
  reselectSaved:
    "The saved service is missing, or its identity or policy changed. Load it again from the current list before making changes.",
  reading: "Reading current records…",
  stale:
    "Retained records are historical; current reads are required before mutation.",
  blocked:
    "Current unrestricted-owner authority, a fresh read and no competing mutation or unresolved receipt are required.",
  denied: "Only an enrolled unrestricted owner may manage FTP services.",
  error:
    "The request or response could not be verified. Retained metadata is not proof of current runtime.",
  invalid:
    "Correct the indicated field. Network values are exact; no trimming or automatic widening.",
  invalidCredentials:
    "Use 1–8 unique valid usernames and fresh 15–128 character passwords. Anonymous is forbidden; the server password policy is authoritative.",
  expired:
    "Review or staged input expired. Restage only the missing items, then review again.",
  insecure:
    "Private-key and password entry requires a protected browser context.",
  pending:
    "Original operation pending. Check only its original receipt; do not submit it again.",
  unknown:
    "Outcome unknown. Missing or malformed evidence is not non-admission. Only read the original receipt; never replay execution.",
  success:
    "The exact original operation receipt succeeded. This does not certify client interoperability or file delivery.",
  failed:
    "The exact original operation failed. Read current status before preparing a new approval.",
  review: "Exact approved resource, subjects, network, certificate and budgets",
  approve:
    "Only the explicit Apply action starts or stops this exact service. Review itself creates no listener/resource.",
  stopIfIdle: "Recheck for idle before stopping",
  idleHelp:
    "Stop only if the latest check reports no control connections or reserved passive ports. New clients can still connect after this check.",
  idleRefused:
    "Stop not sent. The service is busy or the idle check was inconclusive. No automatic retry.",
  stopImpact:
    "Stop this exact service and its control/data transfers. Preserve private content and policy; no automatic restart.",
  initializationUnknown:
    "Initial resource creation is unconfirmed. It cannot be adopted, retried or reconstructed by name.",
  restartLocked:
    "Restart locked. Re-enter fresh business passwords and matching key, then explicitly review and approve.",
  keep: "Keep draft",
  replace: "Replace draft",
  replaceHelp:
    "Replace this unsent draft? Unresolved receipt evidence cannot be discarded.",
  previous: "Previous",
  next: "Next",
  page: "Page",
  portConflict:
    "Choose a control port outside the passive range, or change the passive range.",
  budgetHelp:
    "Ports 1024–65535; passive pool at most 32. Exact canonical 127/8 client CIDRs only. Sessions 1–32; idle 1–60 s; transfer 1–3600 s; session ≥ transfer, at most 86400 s.",
};
export type FTPMessageKey = keyof typeof en;
const translations: Record<
  Exclude<Locale, "en">,
  Record<FTPMessageKey, string>
> = {
  "zh-Hans": {
    title: "私有 FTP / FTPS",
    help: "仅支持强 TLS、被动数据及精确 IPv4 回环监听。每条数据连接必须复用其自身控制会话的 TLS 票据。不支持此能力的客户端不可用，不会降为仅校验 IP。",
    boundary:
      "局域网/公网、主动 FTP、IPv6 及广泛客户端/平台互操作尚未验证或不受支持。本功能不等于完整 M13，不能接管路径、主目录或既有私有数据块。",
    lifecycle:
      "每个业务主体有独立的自有私有文件系统。管理退出不撤销已批准的业务授权。所有者/证书撤权或停止会关闭活动传输。重启后锁定，需新密码、私钥材料和精确批准。",
    limits:
      "私有存储：每文件 64 MiB、每资源 256 MiB、1024 项；事务串行。正常上传 EOF 不证明发送者预期长度。关闭连接无法收回已复制字节。",
    name: "服务标识",
    certificate: "已批准的公有证书",
    openCertificates: "打开证书",
    firstCertificate:
      "请先准备并选好已启用的证书，再填写业务密码。更换证书后需重新暂存凭据。",
    discardForCertificates:
      "放弃当前 FTP 草稿、已填密码、私钥文件选择和本地暂存引用？已保存的服务和文件不变。",
    discardAndOpen: "放弃草稿并打开证书",
    new: "新建服务",
    load: "载入已存配置",
    refresh: "刷新",
    prepare: "审阅启动 / 解锁",
    stop: "审阅精确停止",
    check: "核对原回执",
    stopUnconfirmed: "停止结果待核对，请查看原回执。",
    stopChanged: "目标服务已变更，请核对当前记录后重新审阅停止操作。",
    saved: "已存服务",
    scope: "跨服务核对已存用户名",
    chooseSubject: "选择完整用户名（区分大小写）",
    scopeHelp:
      "同名账号的私有文件各自独立。停止一项服务会影响该服务的所有账号，不影响其他服务中的同名账号。",
    alsoStops: "本服务的其他账号",
    accountRead: "核对账号状态",
    accountPreview: "预览本次停用",
    accountImpact:
      "仅断开本账号及其传输，拒绝新登录，直至重新启动此服务。不影响其他账号，不删除文件。",
    accountCancel: "取消审批",
    accountConfirm: "确认停用",
    accountPending: "已有待确认操作，请两分钟后再核对。",
    accountDraining: "已拒绝新登录，正在关闭原连接。",
    accountSuspended: "本次已停用，重新启动此服务后解除。",
    accountUnknown: "结果未确认。请重新核对账号状态，不会自动重试。",
    empty: "暂无 FTP 服务",
    enabled: "已存启用意图",
    runtime: "实际运行状态",
    controlOccupancy: "已跟踪的控制连接",
    passiveOccupancy: "已预留的被动端口",
    occupancyScope: "这是状态刷新时的快照。端口预留数不是正在传输的任务数。",
    policy: "精确网络与时限策略",
    users: "独立 FTP 业务主体",
    user: "用户名",
    password: "新密码",
    show: "显示",
    hide: "隐藏",
    add: "添加主体",
    remove: "移除主体",
    stageUsers: "暂存完整凭据集合",
    stageHelp:
      "一至八个区分大小写的精确用户名。新密码替换完整集合；管理凭据绝不是 FTP 凭据。既有主体名称和标识不可转配。",
    staged: "已暂存短期元数据，尚未创建监听或私有资源。",
    key: "匹配的私钥文件",
    keyHelp:
      "仅限安全浏览器环境。UTF-8 PEM，最多 4096 字节。选择不发送；暂存后清除选择与秘密引用，每次尝试须重新选择。",
    stageKey: "暂存私钥材料",
    keySelected: "已选择本地私钥，尚未发送。",
    cancelPending: "取消本地暂存等待",
    reselectSaved:
      "已保存的服务已不存在，或其身份或策略已变更。更改前，请从当前列表重新载入。",
    reading: "正在读取当前记录…",
    stale: "保留记录仅为历史信息；变更前须读取当前状态。",
    blocked: "需要当前无限范围所有者权限、最新读取，且无其它变更或未决回执。",
    denied: "仅已注册且不受范围限制的所有者可管理 FTP。",
    error: "未能验证请求或响应。保留元数据不证明当前运行状态。",
    invalid: "请修正所示字段。网络值必须精确，不会自动去空格或扩大范围。",
    invalidCredentials:
      "使用 1–8 个有效且唯一的用户名及 15–128 字符新密码。禁止匿名；服务器密码策略为准。",
    expired: "审阅或暂存已到期。只需重新暂存缺少的项目，再次审阅。",
    insecure: "私钥和密码输入需要安全浏览器环境。",
    pending: "原操作处理中。仅核对原回执，不得再次提交。",
    unknown:
      "结果未知。缺失或无效证据不代表未受理。只能读取原回执，不能重放执行。",
    success: "精确原操作回执成功，不代表客户端互操作或文件已送达。",
    failed: "精确原操作失败。请先读取当前状态，再准备新批准。",
    review: "精确批准的资源、主体、网络、证书与预算",
    approve: "仅下方明确应用才启动或停止此服务。审阅本身不创建监听或资源。",
    stopIfIdle: "停止前复查空闲状态",
    idleHelp:
      "只有复查时控制连接和被动端口占用均为零，才提交停止请求。复查后仍可能有新连接。",
    idleRefused: "未发送停止请求。服务仍有占用或无法确认空闲，不会自动重试。",
    stopImpact:
      "仅停止此服务及其控制/数据传输，保留私有内容及策略，不自动重启。",
    initializationUnknown: "初次资源创建未确认，不可接管、重试或按名称重建。",
    restartLocked:
      "重启后锁定。请重新输入业务密码及匹配私钥，再明确审阅并批准。",
    keep: "保留草稿",
    replace: "替换草稿",
    replaceHelp: "替换未发送草稿？未决回执证据不可丢弃。",
    previous: "上一页",
    next: "下一页",
    page: "页",
    portConflict: "控制端口不能占用被动端口。请修改控制端口或被动端口范围。",
    budgetHelp:
      "端口 1024–65535，被动池最多 32 个。仅精确规范 127/8 客户端 CIDR。会话 1–32；空闲 1–60 秒；传输 1–3600 秒；会话不少于传输且最多 86400 秒。",
  },
  "zh-Hant": {
    title: "私有 FTP / FTPS",
    help: "僅支援強 TLS、被動資料及精確 IPv4 回環監聽。每條資料連線必須重用自身控制會話的 TLS 票據。不具此能力的客戶端不可用，不會降為僅校驗 IP。",
    boundary:
      "區域網路/公網、主動 FTP、IPv6 及廣泛客戶端/平台互通尚未驗證或不支援。本功能不等於完整 M13，不能接管路徑、家目錄或既有私有資料塊。",
    lifecycle:
      "每個業務主體有獨立自有私有檔案系統。管理登出不撤銷已批准業務授權。擁有者/憑證撤權或停止會關閉活動傳輸。重啟後鎖定，須新密碼、私鑰材料和精確批准。",
    limits:
      "私有儲存：每檔 64 MiB、每資源 256 MiB、1024 項；交易循序。正常上傳 EOF 不證明傳送者預期長度。關閉連線無法收回已複製位元組。",
    name: "服務識別",
    certificate: "已批准公有憑證",
    openCertificates: "開啟憑證",
    firstCertificate:
      "請先準備並選好已啟用的憑證，再填寫業務密碼。更換憑證後需重新暫存憑據。",
    discardForCertificates:
      "放棄目前的 FTP 草稿、已填密碼、私鑰檔案選擇和本機暫存參照？已儲存的服務與檔案不變。",
    discardAndOpen: "放棄草稿並開啟憑證",
    new: "新增服務",
    load: "載入已存設定",
    refresh: "重新整理",
    prepare: "審閱啟動 / 解鎖",
    stop: "審閱精確停止",
    check: "核對原回執",
    stopUnconfirmed: "停止結果待核對，請查看原回執。",
    stopChanged: "目標服務已變更，請核對目前記錄後重新審閱停止操作。",
    saved: "已存服務",
    scope: "跨服務核對已存使用者名稱",
    chooseSubject: "選擇完整名稱（區分大小寫）",
    scopeHelp:
      "同名帳號的私人檔案各自獨立。停止一項服務會影響該服務的所有帳號，不影響其他服務中的同名帳號。",
    alsoStops: "本服務的其他帳號",
    accountRead: "核對帳號狀態",
    accountPreview: "預覽本次停用",
    accountImpact:
      "僅中斷此帳號與其傳輸，拒絕新登入，直至重新啟動此服務。不影響其他帳號，不刪除檔案。",
    accountCancel: "取消審核",
    accountConfirm: "確認停用",
    accountPending: "已有待確認操作，請兩分鐘後再核對。",
    accountDraining: "已拒絕新登入，正在關閉原連線。",
    accountSuspended: "本次已停用，重新啟動此服務後解除。",
    accountUnknown: "結果未確認。請重新核對帳號狀態，不會自動重試。",
    empty: "尚無 FTP 服務",
    enabled: "已存啟用意圖",
    runtime: "實際執行狀態",
    controlOccupancy: "已追蹤的控制連線",
    passiveOccupancy: "已保留的被動連接埠",
    occupancyScope: "這是狀態更新時的快照。連接埠保留數不是傳輸中的工作數。",
    policy: "精確網路與時限政策",
    users: "獨立 FTP 業務主體",
    user: "使用者名稱",
    password: "新密碼",
    show: "顯示",
    hide: "隱藏",
    add: "新增主體",
    remove: "移除主體",
    stageUsers: "暫存完整憑據集合",
    stageHelp:
      "一至八個區分大小寫的精確名稱。新密碼取代完整集合；管理憑據絕非 FTP 憑據。既有主體名稱和識別不可轉配。",
    staged: "已暫存短期中繼資料，尚未建立監聽或私有資源。",
    key: "匹配私鑰檔案",
    keyHelp:
      "僅限安全瀏覽器環境。UTF-8 PEM，最多 4096 位元組。選取不傳送；暫存後清除選取及秘密引用，每次嘗試須重選。",
    stageKey: "暫存私鑰材料",
    keySelected: "已選取本地私鑰，尚未傳送。",
    cancelPending: "取消本地暫存等待",
    reselectSaved:
      "已儲存的服務已不存在，或其身分或政策已變更。變更前，請從目前清單重新載入。",
    reading: "正在讀取目前記錄…",
    stale: "保留記錄僅為歷史資訊，變更前須讀取目前狀態。",
    blocked: "需要目前無範圍限制擁有者權限、最新讀取，且無其他變更或未決回執。",
    denied: "僅已註冊且無範圍限制的擁有者可管理 FTP。",
    error: "未能驗證請求或回應。保留中繼資料不證明目前執行狀態。",
    invalid: "請修正所示欄位。網路值必須精確，不會自動去空白或擴大範圍。",
    invalidCredentials:
      "使用 1–8 個有效唯一名稱及 15–128 字元新密碼。禁止匿名，以伺服器密碼政策為準。",
    expired: "審閱或暫存已到期。只需重新暫存缺少的項目，再次審閱。",
    insecure: "私鑰及密碼輸入需要安全瀏覽器環境。",
    pending: "原操作處理中。僅核對原回執，不得重送。",
    unknown:
      "結果未知。缺失或無效證據不代表未受理。只能讀取原回執，不能重播執行。",
    success: "精確原操作回執成功，不代表客戶端互通或檔案送達。",
    failed: "精確原操作失敗。請先讀取目前狀態，再準備新批准。",
    review: "精確批准的資源、主體、網路、憑證與預算",
    approve: "僅下方明確套用才啟動或停止此服務，審閱本身不建立監聽或資源。",
    stopIfIdle: "停止前複查閒置狀態",
    idleHelp:
      "只有複查時控制連線和被動連接埠占用均為零，才送出停止要求。複查後仍可能有新連線。",
    idleRefused: "未送出停止要求。服務仍有占用或無法確認閒置，不會自動重試。",
    stopImpact: "僅停止此服務及控制/資料傳輸，保留私有內容與政策，不自動重啟。",
    initializationUnknown: "初次資源建立未確認，不可接管、重試或按名稱重建。",
    restartLocked: "重啟後鎖定。請重輸業務密碼及匹配私鑰，再明確審閱並批准。",
    keep: "保留草稿",
    replace: "取代草稿",
    replaceHelp: "取代未傳送草稿？未決回執證據不可丟棄。",
    previous: "上一頁",
    next: "下一頁",
    page: "頁",
    portConflict: "控制埠不可占用被動埠。請修改控制埠或被動埠範圍。",
    budgetHelp:
      "連接埠 1024–65535，被動池最多 32 個。僅精確規範 127/8 客戶端 CIDR。會話 1–32；閒置 1–60 秒；傳輸 1–3600 秒；會話不少於傳輸且最多 86400 秒。",
  },
  "lzh-Hant": {
    title: "私域 FTP / FTPS",
    help: "惟強 TLS、被動資料、精確 IPv4 回環可用。資料連線須復用本控制會話之 TLS 票據。客戶端不能者不支援，不降為僅驗 IP。",
    boundary:
      "區域網、公網、主動 FTP、IPv6 及廣泛互通尚未驗或未備。非完整 M13，不接管路徑、家目錄及既有私域資料。",
    lifecycle:
      "各業務主體各有私域檔案系統。管理登出不撤已准業務權；主者或憑證撤權、停止則斷傳輸。重啟鎖閉，須新密碼、私鑰及精確覆准。",
    limits:
      "每檔 64 MiB，每資源 256 MiB，1024 項；交易循序。正常 EOF 不證原定長度，斷線不能收回已複之位元組。",
    name: "服務名",
    certificate: "已准公有憑證",
    openCertificates: "開憑證",
    firstCertificate: "先備已啟之憑證，擇之而後填密語。易證須重暫存憑據。",
    discardForCertificates:
      "棄此 FTP 稿、所填密語、所選私鑰檔及本機暫存之引乎？已存之務與檔不變。",
    discardAndOpen: "棄稿開憑證",
    new: "新建服務",
    load: "載入存設",
    refresh: "重讀",
    prepare: "審啟動 / 解鎖",
    stop: "審精確停止",
    check: "核原回執",
    stopUnconfirmed: "停否未明，請核原回執。",
    stopChanged: "所選之役已易，請核今錄，復審其停。",
    saved: "已存服務",
    scope: "按名查諸已存服務",
    chooseSubject: "擇其全名，別大小寫",
    scopeHelp: "同名各有所藏。停一役，則該役諸戶皆停，別役同名者不受其涉。",
    alsoStops: "此役餘戶",
    accountRead: "察此戶",
    accountPreview: "審暫停",
    accountImpact:
      "獨斷此戶連線與傳送，禁其再入，俟此役重啟乃解。餘戶及存檔不動。",
    accountCancel: "撤審",
    accountConfirm: "准停",
    accountPending: "已有待決之議，二分後再察。",
    accountDraining: "已禁新入，舊連未盡斷。",
    accountSuspended: "此戶已停，役重啟乃解。",
    accountUnknown: "未明，請再察此戶，不自重行。",
    empty: "尚無 FTP 服務",
    enabled: "已存啟用意",
    runtime: "實行狀態",
    controlOccupancy: "所錄控制連線",
    passiveOccupancy: "所留被動埠",
    occupancyScope: "復查時所取之數。埠之留存，非傳輸之數。",
    policy: "精確網域與時限",
    users: "獨立 FTP 業務主體",
    user: "用戶名",
    password: "新密碼",
    show: "顯",
    hide: "隱",
    add: "增主體",
    remove: "除主體",
    stageUsers: "暫存全組憑據",
    stageHelp:
      "一至八名，大小寫各異。新密碼全組代換；管理憑據非 FTP 憑據，舊名與標識不可轉授。",
    staged: "短期資料已暫存，未建監聽或私域資源。",
    key: "相配私鑰檔",
    keyHelp:
      "惟安全瀏覽環境。UTF-8 PEM，不逾 4096 位元組。選取不傳；暫存即釋秘密引用，每試須重選。",
    stageKey: "暫存私鑰",
    keySelected: "已選本地私鑰，未傳。",
    cancelPending: "止本地暫存等待",
    reselectSaved: "此所存服務或已亡，或身分、規制有變。欲更改，先自今錄重載。",
    reading: "正讀現錄…",
    stale: "所留為舊錄，變更須先重讀。",
    blocked: "須現有無範圍限制主者權、現錄，且無他變更或未決回執。",
    denied: "惟已登錄無範圍限制主者可管 FTP。",
    error: "請求或回應未核實，所留不證現行狀態。",
    invalid: "請正所示欄。網域須精確，不自去空白或擴界。",
    invalidCredentials:
      "須 1–8 有效異名及 15–128 字新密碼；禁匿名，以伺服器策為準。",
    expired: "審閱或暫存已逾期。補所缺，再審之。",
    insecure: "私鑰及密碼須於安全瀏覽環境輸入。",
    pending: "原事未竟，惟核原執，勿重送。",
    unknown: "成敗未明。缺證非未受理，惟讀原執，不可重行。",
    success: "原事回執成，非證客戶端互通或檔案送達。",
    failed: "原事失敗，先讀現況再另審。",
    review: "精確資源、主體、網域、憑證與限額",
    approve: "惟下文明准方啟止此服務；審閱不建監聽或資源。",
    stopIfIdle: "止前再驗其閒",
    idleHelp: "再驗無控制連線、無被動埠占用，方請止之。驗畢猶可有新連線。",
    idleRefused: "未請止。或尚有用，或未能知其閒，不自重試。",
    stopImpact: "惟止此服務及控制、資料傳輸；留私檔與策，不自重啟。",
    initializationUnknown: "初建未定，不可接管、重試或依名重建。",
    restartLocked: "重啟鎖閉，須重輸密碼與相配私鑰，再審再准。",
    keep: "留稿",
    replace: "易稿",
    replaceHelp: "易未傳稿乎？未決回執不可棄。",
    previous: "前頁",
    next: "後頁",
    page: "頁",
    portConflict: "控制埠勿與被動埠相重，請改其一。",
    budgetHelp:
      "埠 1024–65535，被動池至多 32。惟精確規範 127/8 CIDR。會話 1–32，閒置 1–60 秒，傳輸 1–3600 秒，會話不短於傳輸且至多 86400 秒。",
  },
  fr: {
    title: "FTP / FTPS privé",
    help: "TLS fort, données passives et écoute IPv4 de boucle locale exacte uniquement. Chaque connexion de données doit reprendre le ticket TLS de sa propre session de contrôle. Aucun repli fondé sur la seule IP.",
    boundary:
      "Réseau local/public, FTP actif, IPv6 et compatibilité étendue ne sont pas vérifiés ou pris en charge. Ce n’est pas M13 complet. Aucun chemin, dossier personnel ou bloc privé existant ne peut être adopté.",
    lifecycle:
      "Chaque identité métier possède son propre système de fichiers privé. La déconnexion de gestion ne révoque pas un accès approuvé. Révocation du propriétaire/certificat ou Arrêt ferme les transferts. Après redémarrage : nouveaux mots de passe, clé et approbation exacte.",
    limits:
      "Stockage : 64 Mio/fichier, 256 Mio/ressource, 1024 entrées. Transactions séquentielles. Une fin normale d’envoi ne prouve pas la longueur prévue. Fermer ne rappelle pas les octets copiés.",
    name: "Identifiant du service",
    certificate: "Certificat public approuvé",
    openCertificates: "Ouvrir les certificats",
    firstCertificate:
      "Choisissez un certificat actif avant de saisir les mots de passe. Un changement de certificat annule la préparation des identifiants.",
    discardForCertificates:
      "Abandonner le brouillon FTP, les mots de passe saisis, la sélection de clé et les références temporaires locales ? Les services et fichiers enregistrés restent inchangés.",
    discardAndOpen: "Abandonner et ouvrir les certificats",
    new: "Nouveau service",
    load: "Charger la configuration",
    refresh: "Actualiser",
    prepare: "Examiner le démarrage / déverrouillage",
    stop: "Examiner l’arrêt exact",
    check: "Vérifier le reçu original",
    stopUnconfirmed: "Arrêt non confirmé. Vérifiez le reçu initial.",
    stopChanged:
      "Le service a changé. Vérifiez la fiche actuelle avant de confirmer un nouvel arrêt.",
    saved: "Services enregistrés",
    scope: "Rechercher un nom dans les services enregistrés",
    chooseSubject: "Choisir le nom exact",
    scopeHelp:
      "Les comptes homonymes ont des espaces privés distincts. L’arrêt touche tous les comptes du service choisi, sans affecter les autres services.",
    alsoStops: "Autres comptes de ce service",
    accountRead: "Vérifier le compte",
    accountPreview: "Examiner la suspension",
    accountImpact:
      "Fermer les connexions et transferts de ce compte et bloquer sa reconnexion jusqu’au redémarrage de ce service. Aucun autre compte ni fichier enregistré ne sera modifié.",
    accountCancel: "Annuler l’examen",
    accountConfirm: "Confirmer la suspension",
    accountPending:
      "Un examen est en attente. Vérifiez à nouveau dans deux minutes.",
    accountDraining:
      "Nouvelles connexions bloquées. Fermeture des connexions en cours.",
    accountSuspended: "Compte suspendu jusqu’au redémarrage de ce service.",
    accountUnknown:
      "Résultat incertain. Vérifiez ce compte, sans nouvel essai automatique.",
    empty: "Aucun service FTP",
    enabled: "Intention d’activation enregistrée",
    runtime: "État réel",
    controlOccupancy: "Connexions de contrôle suivies",
    passiveOccupancy: "Ports passifs réservés",
    occupancyScope:
      "Instantané à l’actualisation. Les ports réservés ne comptent pas les transferts en cours.",
    policy: "Politique réseau et durées exactes",
    users: "Identités métier FTP distinctes",
    user: "Nom d’utilisateur",
    password: "Nouveau mot de passe",
    show: "Afficher",
    hide: "Masquer",
    add: "Ajouter une identité",
    remove: "Retirer l’identité",
    stageUsers: "Préparer tous les identifiants",
    stageHelp:
      "Un à huit noms exacts sensibles à la casse. Les mots de passe remplacent tout le jeu ; les identifiants de gestion ne sont jamais ceux de FTP. Les noms et ID existants sont immuables.",
    staged:
      "Métadonnées temporaires préparées ; aucun écouteur ni ressource créé.",
    key: "Fichier de clé privée correspondant",
    keyHelp:
      "Contexte de navigateur protégé uniquement. PEM UTF-8, 4096 octets maximum. La sélection n’envoie rien. La préparation libère la sélection et les références secrètes ; il faut resélectionner.",
    stageKey: "Préparer la clé",
    keySelected: "Une clé locale est sélectionnée, sans transmission.",
    cancelPending: "Annuler l’attente locale",
    reselectSaved:
      "Le service enregistré est absent ou son identité ou sa politique a changé. Rechargez-le depuis la liste actuelle avant toute modification.",
    reading: "Lecture des enregistrements actuels…",
    stale:
      "Les enregistrements conservés sont historiques. Une lecture actuelle précède toute modification.",
    blocked:
      "Propriétaire actuel sans restriction, lecture actuelle et absence d’autre mutation/reçu non résolu requis.",
    denied: "Seul un propriétaire inscrit sans restriction peut gérer FTP.",
    error:
      "Impossible de vérifier la requête ou réponse. Les métadonnées conservées ne prouvent pas l’état actuel.",
    invalid:
      "Corrigez le champ indiqué. Les valeurs réseau sont exactes, sans correction ni élargissement automatique.",
    invalidCredentials:
      "Utilisez 1–8 noms uniques valides et des mots de passe neufs de 15–128 caractères. Anonyme interdit ; la politique serveur fait autorité.",
    expired:
      "Le délai a expiré. Saisissez uniquement les éléments manquants, puis vérifiez à nouveau.",
    insecure: "Un contexte protégé est requis pour les mots de passe et clés.",
    pending:
      "Opération originale en cours. Vérifiez son reçu, sans nouvel envoi.",
    unknown:
      "Résultat inconnu. Une preuve absente ou invalide ne prouve pas la non-admission. Lisez uniquement le reçu original, sans rejouer.",
    success:
      "Le reçu original exact indique une réussite, pas une certification de compatibilité ou de livraison.",
    failed:
      "L’opération originale a échoué. Lisez l’état actuel avant une nouvelle approbation.",
    review: "Ressource, identités, réseau, certificat et budgets exacts",
    approve:
      "Seule l’action Appliquer démarre ou arrête ce service exact. L’examen ne crée rien.",
    stopIfIdle: "Vérifier l’inactivité avant l’arrêt",
    idleHelp:
      "L’arrêt exige zéro connexion de contrôle et zéro port passif réservé lors de la vérification. Des clients peuvent encore se connecter ensuite.",
    idleRefused:
      "Arrêt non demandé : service occupé ou inactivité non confirmée. Aucun nouvel essai automatique.",
    stopImpact:
      "Arrêter ce seul service et ses transferts. Contenu et politique conservés, sans redémarrage automatique.",
    initializationUnknown:
      "Création initiale non confirmée : aucune adoption, nouvelle tentative ou reconstruction par nom.",
    restartLocked:
      "Verrouillé après redémarrage. Ressaisissez mots de passe et clé, puis examinez et approuvez.",
    keep: "Garder le brouillon",
    replace: "Remplacer le brouillon",
    replaceHelp:
      "Remplacer ce brouillon non envoyé ? Les reçus non résolus restent conservés.",
    previous: "Précédent",
    next: "Suivant",
    page: "Page",
    portConflict:
      "Choisissez un port de contrôle hors de la plage passive ou modifiez cette plage.",
    budgetHelp:
      "Ports 1024–65535, au plus 32 passifs. CIDR canoniques exacts 127/8 uniquement. Sessions 1–32 ; inactivité 1–60 s ; transfert 1–3600 s ; session ≥ transfert, au plus 86400 s.",
  },
  eo: {
    title: "Privata FTP / FTPS",
    help: "Nur forta TLS, pasivaj datumoj kaj preciza IPv4-retrobukla aŭskulto. Ĉiu datumkonekto devas reuzi la TLS-bileton de sia propra regsesio. Neniu malfortigo al nura IP-kontrolo.",
    boundary:
      "LAN/publika aliro, aktiva FTP, IPv6 kaj vasta klienta/platforma kunfunkcio restas nekontrolitaj aŭ nesubtenataj. Tio ne estas kompleta M13. Neniu dosierpado, hejma dosierujo aŭ ekzistanta privata bloko estas adoptebla.",
    lifecycle:
      "Ĉiu komerca identeco havas apartan propran privatan dosiersistemon. Elsaluto de administrado ne nuligas aprobitan aliron. Revoko de posedanto/atestilo aŭ Haltigo fermas transigojn. Post restartigo necesas novaj pasvortoj, ŝlosilo kaj preciza aprobo.",
    limits:
      "Konservejo: 64 MiB/dosiero, 256 MiB/rimedo, 1024 eroj. Transakcioj estas sinsekvaj. Normala alŝuta EOF ne pruvas la celitan longon. Fermo ne reprenas kopiitajn bajtojn.",
    name: "Serva identigilo",
    certificate: "Aprobita publika atestilo",
    openCertificates: "Malfermi atestilojn",
    firstCertificate:
      "Elektu aktivan atestilon antaŭ ol enigi pasvortojn. Ŝanĝo de atestilo nuligas la preparitajn akreditaĵojn.",
    discardForCertificates:
      "Ĉu forĵeti la FTP-malneton, enigitajn pasvortojn, elekton de ŝlosilo kaj lokajn provizorajn referencojn? Konservitaj servoj kaj dosieroj ne ŝanĝiĝos.",
    discardAndOpen: "Forĵeti kaj malfermi atestilojn",
    new: "Nova servo",
    load: "Ŝargi konservitan agordon",
    refresh: "Aktualigi",
    prepare: "Revizii starton / malŝloson",
    stop: "Revizii precizan haltigon",
    check: "Kontroli originalan kvitancon",
    stopUnconfirmed: "Haltigo ne konfirmita. Kontrolu la originan kvitancon.",
    stopChanged:
      "La servo ŝanĝiĝis. Kontrolu la nunan registron antaŭ nova haltigo.",
    saved: "Konservitaj servoj",
    scope: "Serĉi uzantnomon en konservitaj servoj",
    chooseSubject: "Elektu la ĝustan uzantnomon",
    scopeHelp:
      "Samnomaj kontoj havas apartajn privatajn dosierojn. Halto tuŝas ĉiujn kontojn de la elektita servo, ne tiujn de aliaj servoj.",
    alsoStops: "Aliaj kontoj de tiu servo",
    accountRead: "Kontroli konton",
    accountPreview: "Revizii suspendon",
    accountImpact:
      "Fermi la konektojn kaj transigojn de ĉi tiu konto kaj malpermesi novajn ensalutojn ĝis restartigo de la servo. Aliaj kontoj kaj stokitaj dosieroj restas netuŝitaj.",
    accountCancel: "Nuligi revizion",
    accountConfirm: "Konfirmi suspendon",
    accountPending: "Revizio atendas. Rekontrolu post du minutoj.",
    accountDraining: "Novaj ensalutoj blokitaj. Konektoj ankoraŭ fermiĝas.",
    accountSuspended: "Konto suspendita ĝis restartigo de la servo.",
    accountUnknown:
      "Rezulto nekonfirmita. Rekontrolu la konton. Neniu aŭtomata reprovo.",
    empty: "Neniu FTP-servo",
    enabled: "Konservita ŝaltintenco",
    runtime: "Efektiva stato",
    controlOccupancy: "Spuritaj kontrolkonektoj",
    passiveOccupancy: "Rezervitaj pasivaj pordoj",
    occupancyScope:
      "Momenta mezuro ĉe aktualigo. Rezervitaj pordoj ne kalkulas aktivajn transigojn.",
    policy: "Preciza reto kaj tempolimoj",
    users: "Apartaj FTP-komercaj identecoj",
    user: "Uzantnomo",
    password: "Nova pasvorto",
    show: "Montri",
    hide: "Kaŝi",
    add: "Aldoni identecon",
    remove: "Forigi identecon",
    stageUsers: "Provizore registri la tutan aron",
    stageHelp:
      "Unu ĝis ok precizaj usklecodistingaj nomoj. Novaj pasvortoj anstataŭas la tutan aron ; administraj akreditaĵoj neniam estas FTP-akreditaĵoj. Ekzistantaj nomoj kaj ID ne reasigneblas.",
    staged:
      "Portempaj metadatumoj registritaj ; neniu aŭskultilo aŭ privata rimedo kreita.",
    key: "Kongrua privata ŝlosildosiero",
    keyHelp:
      "Nur protektita retumila kunteksto. UTF-8 PEM, maksimume 4096 bajtoj. Elekto sendas nenion. Registrado liberigas elekton kaj sekretajn referencojn ; reelektu por nova provo.",
    stageKey: "Registri ŝlosilan materialon",
    keySelected: "Loka ŝlosilo estas elektita, ankoraŭ ne sendita.",
    cancelPending: "Nuligi lokan atendon",
    reselectSaved:
      "La konservita servo mankas aŭ ĝia identeco aŭ politiko ŝanĝiĝis. Reŝargu ĝin el la nuna listo antaŭ ol ŝanĝi ĝin.",
    reading: "Legante aktualajn registrojn…",
    stale:
      "Konservitaj registroj estas historiaj ; necesas aktuala lego antaŭ ŝanĝo.",
    blocked:
      "Necesas nuna senlima posedanta rajto, aktuala lego kaj neniu alia ŝanĝo aŭ nesolvita kvitanco.",
    denied: "Nur registrita senlima posedanto povas administri FTP.",
    error:
      "La peto aŭ respondo ne estas kontrolebla. Konservitaj metadatumoj ne pruvas aktualan staton.",
    invalid:
      "Korektu la indikitan kampon. Retvaloroj estas precizaj, sen aŭtomata spacforigo aŭ vastigo.",
    invalidCredentials:
      "Uzu 1–8 validajn unikajn nomojn kaj novajn pasvortojn de 15–128 signoj. Anonimeco estas malpermesita ; la servila politiko decidas.",
    expired:
      "La revizio aŭ provizora enigo eksvalidiĝis. Reenigu nur la mankantajn erojn kaj reviziu denove.",
    insecure:
      "Ŝlosiloj kaj pasvortoj bezonas protektitan retumilan kuntekston.",
    pending:
      "La originala operacio atendas. Kontrolu nur ĝian kvitancon ; ne resendu.",
    unknown:
      "Rezulto nekonata. Manka aŭ misa pruvo ne signifas neakcepton. Legu nur la originalan kvitancon, sen ripeto.",
    success:
      "La preciza originala kvitanco sukcesis ; tio ne atestas kunfunkcion aŭ dosierliveron.",
    failed:
      "La originala operacio malsukcesis. Legu aktualan staton antaŭ nova aprobo.",
    review: "Precizaj rimedo, identecoj, reto, atestilo kaj buĝetoj",
    approve:
      "Nur la eksplicita Apliki startas aŭ haltigas ĉi tiun servon. Revizio kreas nenion.",
    stopIfIdle: "Rekontroli senokupecon antaŭ halto",
    idleHelp:
      "Petu halton nur se estas nek regkonektoj nek rezervitaj pasivaj pordoj. Novaj klientoj ankoraŭ povas konektiĝi post la kontrolo.",
    idleRefused:
      "Halto ne petita. La servo estas okupata aŭ senokupeco ne konfirmiĝis. Neniu aŭtomata reprovo.",
    stopImpact:
      "Haltigi nur ĉi tiun servon kaj ĝiajn reg-/datumtransigojn. Enhavo kaj politiko restas, sen aŭtomata restartigo.",
    initializationUnknown:
      "Komenca rimedkreado nekonfirmita ; ne adoptebla, reprovela aŭ rekonstruebla laŭ nomo.",
    restartLocked:
      "Ŝlosita post restartigo. Reenigu novajn pasvortojn kaj ŝlosilon, poste reviziu kaj aprobu.",
    keep: "Konservi malneton",
    replace: "Anstataŭigi malneton",
    replaceHelp:
      "Anstataŭigi ĉi tiun nesenditan malneton ? Nesolvitaj kvitancoj restas.",
    previous: "Antaŭa",
    next: "Sekva",
    page: "Paĝo",
    portConflict:
      "Elektu regan pordon ekster la pasiva intervalo aŭ ŝanĝu la intervalon.",
    budgetHelp:
      "Pordoj 1024–65535, maksimume 32 pasivaj. Nur precizaj kanonaj 127/8 CIDR. Sesioj 1–32 ; senokupo 1–60 s ; transigo 1–3600 s ; sesio ≥ transigo, maksimume 86400 s.",
  },
};
export const ftpMessages: Record<Locale, Record<FTPMessageKey, string>> = {
  en,
  ...translations,
};
