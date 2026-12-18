import type { Locale } from "./preferences.ts";
const en = {
  title: "MCP local read-only access",
  scope:
    "Authorize one local MCP client to read only selected service names, kinds, enabled state and runtime. No configuration changes, files, logs, passwords or model/cloud connection.",
  availability:
    "Available only on the same native loopback management instance. Docker, HTTPS management and remote HTTP MCP are not supported here.",
  ownerOff: "Turn off native MCP access",
  ownerOffReview:
    "Withdraw all current native MCP access and pending grant reviews. No new grants will be allowed across normal restarts. This page cannot turn access back on. Management and forwarding continue.",
  ownerOffConfirm: "Confirm turning off native MCP",
  ownerOffClosed: "Native MCP access is off. The saved setting was verified.",
  ownerOffUnknown:
    "The saved setting is not confirmed. Refresh to check it. Do not send the request again.",
  names: "Services to share",
  ttl: "Grant lifetime (seconds)",
  requestedLifetime: "Requested access lifetime (seconds)",
  rules:
    "Select 1–32 services and 60–600 seconds. Any configuration change, session invalidation, expiry or process restart ends access. A grant does not authorize actions suggested by a model.",
  invalid:
    "Choose existing services and a whole lifetime from 60 to 600 seconds.",
  preview: "Review read-only grant",
  create: "Authorize and reveal credential once",
  exact: "Exact approved scope",
  endpoint: "Local endpoint",
  grantExpiry: "Access expires",
  revoke: "Revoke access",
  sameScopeReview: "Review new grant for this scope",
  revokeReview:
    "Revoke this exact grant. Access is denied even if saving its audit later fails; an uncertain audit is not a confirmed success.",
  grantId: "Grant ID",
  credential: "One-time client credential",
  secretHelp:
    "This is a temporary secret, not your management password or cookie. Copy it only into a new owner-private file for the local stdio bridge. Do not paste it into a model conversation. Closing or leaving clears this view; it cannot be fetched again.",
  copy: "Copy credential once",
  copied:
    "Copied and cleared from this view. The operating-system clipboard still contains the secret; manage it yourself.",
  copyFailed:
    "Clipboard access failed. The credential remains here for an explicit retry; nothing was reported copied.",
  discard: "Clear credential display",
  cleared:
    "Credential display cleared. The grant remains active until revoked or invalidated.",
  connect:
    "Run happy -mcp-stdio -mcp-credential-file PATH with a new private 0600 file, or a dedicated inherited credential file descriptor. Never put the token in command arguments or environment variables. Only the 2026-07-28 stdio protocol is supported.",
  unknown:
    "Delivery or audit outcome is unconfirmed. Do not resend. Check the original metadata receipt, then explicitly revoke the matching grant if needed. A missing receipt or signing in again does not prove nothing happened.",
  check: "Check original receipt",
  noCredential:
    "The original receipt is confirmed, but no credential is available or will be reissued. If you still need access, check whether this grant is active. Revoke it if active, then start a new review.",
  noCredentialEnded:
    "The receipt is confirmed and the server shows that this grant has ended. No credential is available or will be reissued. If you still need access, start a new review.",
  credentialRetired:
    "The server shows this grant has ended. Its one-time credential was cleared from this view.",
  confirmed: "Original operation receipt confirmed.",
  failed: "MCP request could not be completed. No automatic retry was made.",
  unavailable: "MCP grant creation is unavailable in this deployment.",
  owner:
    "Only a formally signed-in unrestricted owner can manage these grants.",
  empty: "No retained grants for this owner.",
  list: "Your local grants",
  inspectService: "View my local MCP grants for this service",
  allGrants: "Show all grants",
  noneForService: "No active grant for this service at that time.",
  wholeGrant: "Revoking a grant affects every service it covers.",
  inventoryObservation: "Server observation of these grants",
  processId: "Native process ID",
  inventoryFailed:
    "Could not refresh grant metadata. Refresh the list to check current access.",
  active: "Active",
  activeAtObservation: "Active when observed",
  revoked: "Revoked",
  expired: "Expired",
  invalidated: "Invalidated",
  unconfirmed: "Historical outcome remains unconfirmed",
  endTracking: "End current access-risk tracking",
  endHelp:
    "Server evidence shows this tracked permission cannot be used. Ending tracking allows a fresh review; it does not confirm delivery or audit success.",
  preparing: "Loading grant metadata…",
  notCurrent: "Refresh current metadata before a new review.",
  historyLimit:
    "Recovery history is near its limit. New grants are paused to reserve room for pending outcomes; metadata checks and explicit revocation remain available. No history was discarded.",
};
type Copy = typeof en;
export const mcpMessages: Record<Locale, Copy> = {
  en,
  "zh-Hans": {
    title: "MCP 本机只读访问",
    scope:
      "授权一个本机 MCP 客户端仅查看所选服务的名称、类型、启用状态与运行状态。不允许修改配置、读取文件、日志或密码，也不会连接模型或云端。",
    availability:
      "仅支持同一原生回环管理实例；此入口不支持 Docker、HTTPS 管理或远程 HTTP MCP。",
    ownerOff: "关闭原生 MCP 读取授权",
    ownerOffReview:
      "关闭会立即撤回当前令牌和待审核的授权，正常重启后也不再发放新授权。不能从网页重新启用。管理和转发照常运行。",
    ownerOffConfirm: "确认关闭原生 MCP",
    ownerOffClosed: "原生 MCP 读取授权已关闭，已核实保存状态。",
    ownerOffUnknown: "尚未确认是否保存。请刷新核对状态，不要重发关闭请求。",
    names: "允许读取的服务",
    ttl: "授权时长（秒）",
    requestedLifetime: "请求的授权时长（秒）",
    rules:
      "选择 1–32 个服务、60–600 秒。任何配置变化、会话失效、授权到期或进程重启都会终止访问。授权不允许执行模型建议的操作。",
    invalid: "请选择现有服务，并输入 60–600 之间的整数秒数。",
    preview: "审阅只读授权",
    create: "确认授权并仅显示一次凭证",
    exact: "本次精确授权范围",
    endpoint: "本机端点",
    grantExpiry: "访问到期时间",
    revoke: "撤销访问",
    sameScopeReview: "按原范围审阅新授权",
    revokeReview:
      "撤销这一项授权。即使随后保存审计失败，访问也会被拒绝；审计不确定不等于已确认成功。",
    grantId: "授权 ID",
    credential: "一次性客户端凭证",
    secretHelp:
      "这是临时秘密，不是管理密码或 Cookie。仅复制到供本机 stdio 桥接使用的新建私有文件中，不要粘贴到模型对话。关闭或离开即清除此处内容，无法再次取回。",
    copy: "复制一次凭证",
    copied: "已复制并清除此处内容。系统剪贴板仍包含秘密，请自行管理。",
    copyFailed: "剪贴板访问失败，凭证仍保留供你明确重试；没有宣称复制成功。",
    discard: "清除凭证显示",
    cleared: "已清除显示；授权仍有效，直到撤销或失效。",
    connect:
      "使用新建的 0600 私有文件运行 happy -mcp-stdio -mcp-credential-file PATH，或使用专用继承文件描述符。不要将令牌放入命令参数或环境变量。仅支持 2026-07-28 stdio 协议。",
    unknown:
      "凭证交付或审计结果尚未确认。不要重发。请查询原始元数据回执，必要时明确撤销对应授权。缺少回执或重新登录不代表操作没有发生。",
    check: "查询原始回执",
    noCredential:
      "原始回执已确认，但没有可用凭证，也不会补发。若仍需访问，请先查看该授权是否有效；若仍有效，先撤销，再提交新的授权审阅。",
    noCredentialEnded:
      "回执已确认，服务端记录显示这项授权已结束。没有可用凭证，也不会补发。若仍需访问，请提交新的授权审阅。",
    credentialRetired: "服务端记录显示该授权已结束，本页已清除此一次性凭证。",
    confirmed: "已确认原始操作回执。",
    failed: "MCP 请求未能完成，没有自动重试。",
    unavailable: "当前部署无法创建 MCP 授权。",
    owner: "仅正式登录的不受限所有者可管理授权。",
    empty: "此所有者暂无保留的授权。",
    list: "你的本机授权",
    inspectService: "查看我为此服务授予的本机 MCP 读取权限",
    allGrants: "显示全部授权",
    noneForService: "当时没有对该服务有效的授权。",
    wholeGrant: "撤销一条授权会同时撤销它涵盖的所有服务的读取权限。",
    inventoryObservation: "本机授权清单的服务端记录",
    processId: "原生进程 ID",
    inventoryFailed: "未能刷新授权信息。请刷新列表以核对当前访问权限。",
    active: "有效",
    activeAtObservation: "观测时有效",
    revoked: "已撤销",
    expired: "已到期",
    invalidated: "已失效",
    unconfirmed: "历史结果仍未确认",
    endTracking: "结束当前访问风险跟踪",
    endHelp:
      "服务器证据表明此权限已不可使用。结束跟踪后可以重新审阅，但不代表交付或审计已成功。",
    preparing: "正在读取授权元数据…",
    notCurrent: "请先刷新当前元数据，再开始新审阅。",
    historyLimit:
      "恢复记录接近上限。为保留未确认结果，已暂停新授权；仍可查询元数据并明确撤销。历史记录未被丢弃。",
  },
  "zh-Hant": {
    title: "MCP 本機唯讀存取",
    scope:
      "授權本機 MCP 用戶端僅查看所選服務的名稱、類型、啟用及執行狀態。不允許修改設定、讀取檔案、日誌或密碼，也不會連接模型或雲端。",
    availability:
      "僅支援同一原生回環管理實例；不支援 Docker、HTTPS 管理或遠端 HTTP MCP。",
    ownerOff: "關閉原生 MCP 讀取授權",
    ownerOffReview:
      "關閉會立即撤銷有效權杖和待審核的授權，正常重新啟動後也不發放新授權。無法從網頁重新啟用。管理和轉送照常運作。",
    ownerOffConfirm: "確認關閉原生 MCP",
    ownerOffClosed: "原生 MCP 讀取授權已關閉，已核實儲存狀態。",
    ownerOffUnknown: "尚未確認是否儲存。請重新整理核對狀態，不要重送關閉請求。",
    names: "允許讀取的服務",
    ttl: "授權時間（秒）",
    requestedLifetime: "請求的授權時長（秒）",
    rules:
      "選擇 1–32 個服務、60–600 秒。設定變更、工作階段失效、到期或程序重啟均會終止存取。授權不允許執行模型建議的操作。",
    invalid: "請選擇現有服務，並輸入 60–600 之間的整數秒數。",
    preview: "檢閱唯讀授權",
    create: "確認授權並僅顯示一次憑證",
    exact: "此次精確授權範圍",
    endpoint: "本機端點",
    grantExpiry: "存取到期時間",
    revoke: "撤銷存取",
    sameScopeReview: "按原範圍審閱新授權",
    revokeReview:
      "撤銷此項授權。即使後續儲存稽核失敗，存取仍被拒絕；稽核未確認並非成功。",
    grantId: "授權 ID",
    credential: "一次性用戶端憑證",
    secretHelp:
      "這是暫時祕密，不是管理密碼或 Cookie。僅複製到本機 stdio 橋接使用的新建私有檔案，不要貼入模型對話。關閉或離開即清除此處內容，無法再次取得。",
    copy: "複製一次憑證",
    copied: "已複製並清除此處內容。系統剪貼簿仍含祕密，請自行管理。",
    copyFailed: "無法存取剪貼簿，憑證仍保留供明確重試；未宣稱複製成功。",
    discard: "清除憑證顯示",
    cleared: "已清除顯示；授權仍有效，直到撤銷或失效。",
    connect:
      "以新建的 0600 私有檔案執行 happy -mcp-stdio -mcp-credential-file PATH，或使用專用繼承檔案描述符。令牌不得置於參數或環境變數。僅支援 2026-07-28 stdio 協定。",
    unknown:
      "憑證交付或稽核結果尚未確認。勿重送。請查原始中繼資料回執，必要時明確撤銷對應授權。缺回執或重新登入不代表未執行。",
    check: "查詢原始回執",
    noCredential:
      "原始回執已確認，但沒有可用憑證，也不會補發。若仍需存取，請先查看授權是否有效；若仍有效，先撤銷，再提交新的授權審閱。",
    noCredentialEnded:
      "回執已確認，伺服器記錄顯示這項授權已結束。沒有可用憑證，也不會補發。若仍需存取，請提交新的授權審閱。",
    credentialRetired: "伺服器記錄顯示這項授權已結束，本頁已清除該一次性憑證。",
    confirmed: "原始操作回執已確認。",
    failed: "MCP 請求未完成，沒有自動重試。",
    unavailable: "此部署無法建立 MCP 授權。",
    owner: "僅正式登入的不受限擁有者可管理授權。",
    empty: "此擁有者暫無保留授權。",
    list: "你的本機授權",
    inspectService: "查看我為此服務授予的本機 MCP 讀取權限",
    allGrants: "顯示全部授權",
    noneForService: "當時沒有對該服務有效的授權。",
    wholeGrant: "撤銷一項授權會一併撤銷其所涵蓋的所有服務的讀取權限。",
    inventoryObservation: "本機授權清單的伺服器記錄",
    processId: "原生行程 ID",
    inventoryFailed: "未能重新整理授權資訊。請重新整理清單以核對目前的存取權。",
    active: "有效",
    activeAtObservation: "觀測時有效",
    revoked: "已撤銷",
    expired: "已到期",
    invalidated: "已失效",
    unconfirmed: "歷史結果仍未確認",
    endTracking: "結束目前存取風險追蹤",
    endHelp:
      "伺服器證據表明此權限已不可使用。結束追蹤可重新檢閱，但不代表交付或稽核成功。",
    preparing: "正在讀取授權中繼資料…",
    notCurrent: "請先重新整理目前資料，再開始檢閱。",
    historyLimit:
      "復原記錄接近上限。為保留未確認結果，已暫停新授權；仍可查詢資料並明確撤銷。歷史記錄未遭捨棄。",
  },
  "lzh-Hant": {
    title: "MCP 本機唯讀之權",
    scope:
      "許本機 MCP 客戶端察所選服務之名、類、啟用及運行。不得改配置、讀檔案、日誌、密碼，亦不連模型雲端。",
    availability:
      "限同一原生回環管理實例；Docker、HTTPS 管理與遠端 HTTP MCP 皆未支援。",
    ownerOff: "停原生 MCP 讀權",
    ownerOffReview:
      "停之則現行令牌、待審之授權俱廢，常態重啟亦不新授。網頁不可復啟；管理、轉送如常。",
    ownerOffConfirm: "確認停原生 MCP",
    ownerOffClosed: "原生 MCP 讀權已停，存錄已驗。",
    ownerOffUnknown: "存錄未得核實。宜刷新查之，勿重送停令。",
    names: "可讀服務",
    ttl: "授權時限（秒）",
    requestedLifetime: "所請授權時限（秒）",
    rules:
      "選一至三十二服務，限六十至六百秒。配置變、會話失效、期滿或重啟，權即止。模型所言不得據此執行。",
    invalid: "須選現有服務，時限須為六十至六百之整數秒。",
    preview: "審唯讀之權",
    create: "准授權，僅示一次憑證",
    exact: "此次確定之範圍",
    endpoint: "本機端點",
    grantExpiry: "權限止時",
    revoke: "撤權",
    sameScopeReview: "依原界更審新授",
    revokeReview: "撤此一權。縱稽核存證失敗，亦拒存取；未確之稽核不得稱成。",
    grantId: "授權之識",
    credential: "僅示一次之憑證",
    secretHelp:
      "此為暫時祕密，非管理密碼或 Cookie。僅存於本機 stdio 所用新建私有檔，勿貼模型對話。關閉離頁即清，不能復取。",
    copy: "複製憑證一次",
    copied: "已複製並清此顯示；系統剪貼簿仍有祕密，須自理。",
    copyFailed: "剪貼簿不可用；憑證仍在，可明示重試，未稱複製成。",
    discard: "清憑證顯示",
    cleared: "顯示已清，權仍待撤或失效。",
    connect:
      "以新建 0600 私有檔運行 happy -mcp-stdio -mcp-credential-file PATH，或用專用繼承描述符。勿以參數、環境變數傳令牌。唯支援 2026-07-28 stdio 協定。",
    unknown:
      "交付或稽核未確，勿重送。當查原回執，必要則明撤對應之權。回執缺或重登，非未行之證。",
    check: "查原回執",
    noCredential:
      "原回執已確，無憑可用，亦不補發。仍需存取者，先查其權；若尚有效，先撤而後重審。",
    noCredentialEnded:
      "回執已確，機端記此權已終。無憑可用，亦不補發；仍需存取者，另行審請。",
    credentialRetired: "機端記此權已終，斯頁已除其憑。",
    confirmed: "原操作回執已確。",
    failed: "MCP 請求未成，未自動重試。",
    unavailable: "此部署不可授 MCP 之權。",
    owner: "唯正式登入且不受限之主可管此權。",
    empty: "此主尚無留存之權。",
    list: "本機所授之權",
    inspectService: "察吾授此務之本機 MCP 閱權",
    allGrants: "悉列所授",
    noneForService: "彼時此務無有效之權。",
    wholeGrant: "撤一權，則其所及諸務之閱權皆撤。",
    inventoryObservation: "機端所錄之授權",
    processId: "原生程序之識",
    inventoryFailed: "授權之錄未能更新。請重閱其錄，以察今權。",
    active: "有效",
    activeAtObservation: "所錄之時有效",
    revoked: "已撤",
    expired: "期滿",
    invalidated: "失效",
    unconfirmed: "往事結果仍未確",
    endTracking: "止當前存取風險追蹤",
    endHelp: "伺服器證此權不可再用。止追蹤可重審，非謂交付或稽核已成。",
    preparing: "正讀授權資料…",
    notCurrent: "須先更新現況，乃可重審。",
    historyLimit:
      "存錄將滿，須留未定之果，故暫停新授權；仍可查驗與明令撤權。舊錄未棄。",
  },
  fr: {
    title: "Accès MCP local en lecture seule",
    scope:
      "Autorisez un client MCP local à lire uniquement le nom, le type, l’activation et l’état d’exécution des services sélectionnés. Ni modification, fichier, journal, mot de passe, modèle ni cloud.",
    availability:
      "Uniquement sur la même instance native de gestion en boucle locale. Docker, la gestion HTTPS et MCP HTTP distant ne sont pas pris en charge.",
    ownerOff: "Désactiver l’accès MCP natif",
    ownerOffReview:
      "Retire immédiatement les jetons actifs et les demandes en attente. Aucun nouvel accès ne sera accordé après un redémarrage normal. Cette page ne peut pas le réactiver. La gestion et le transfert continuent.",
    ownerOffConfirm: "Confirmer la désactivation du MCP natif",
    ownerOffClosed:
      "L’accès MCP natif est désactivé. L’enregistrement du réglage a été vérifié.",
    ownerOffUnknown:
      "L’enregistrement n’est pas confirmé. Actualisez pour vérifier l’état. Ne renvoyez pas la demande.",
    names: "Services à partager",
    ttl: "Durée de l’autorisation (secondes)",
    requestedLifetime: "Durée d’autorisation demandée (secondes)",
    rules:
      "Sélectionnez 1 à 32 services et 60 à 600 secondes. Toute modification de configuration, invalidation de session, expiration ou relance du processus termine l’accès. Les suggestions d’un modèle ne sont pas autorisées.",
    invalid:
      "Choisissez des services existants et une durée entière de 60 à 600 secondes.",
    preview: "Examiner l’autorisation",
    create: "Autoriser et afficher le secret une seule fois",
    exact: "Périmètre exact approuvé",
    endpoint: "Point d’accès local",
    grantExpiry: "Expiration de l’accès",
    revoke: "Révoquer l’accès",
    sameScopeReview: "Examiner une nouvelle autorisation de même portée",
    revokeReview:
      "Révoquez cette autorisation précise. L’accès est refusé même si l’enregistrement de l’audit échoue ; un audit incertain n’est pas une réussite confirmée.",
    grantId: "Identifiant de l’autorisation",
    credential: "Identifiant client affiché une seule fois",
    secretHelp:
      "C’est un secret temporaire, pas le mot de passe ni le cookie de gestion. Copiez-le uniquement dans un nouveau fichier privé pour le pont stdio local, jamais dans une conversation avec un modèle. Quitter efface cet affichage ; aucune récupération du secret n’est possible.",
    copy: "Copier le secret une fois",
    copied:
      "Copié et effacé de cet affichage. Le presse-papiers système conserve le secret ; gérez-le vous-même.",
    copyFailed:
      "Échec d’accès au presse-papiers. Le secret reste disponible pour une nouvelle tentative explicite ; aucune copie n’est annoncée.",
    discard: "Effacer l’affichage du secret",
    cleared:
      "Affichage effacé. L’autorisation reste active jusqu’à révocation ou invalidation.",
    connect:
      "Lancez happy -mcp-stdio -mcp-credential-file PATH avec un nouveau fichier privé 0600, ou un descripteur hérité dédié. Jamais de jeton dans les arguments ni l’environnement. Protocole stdio 2026-07-28 uniquement.",
    unknown:
      "La remise ou l’audit n’est pas confirmé. Ne renvoyez pas. Consultez le reçu original, puis révoquez explicitement l’autorisation si nécessaire. L’absence de reçu ou une reconnexion ne prouve pas l’absence d’exécution.",
    check: "Vérifier le reçu original",
    noCredential:
      "Reçu original confirmé, mais aucun identifiant n’est disponible ni ne sera réémis. Si l’accès reste nécessaire, vérifiez si l’autorisation est active. Si oui, révoquez-la avant un nouvel examen.",
    noCredentialEnded:
      "Reçu confirmé. Le serveur indique que cette autorisation a pris fin. Aucun identifiant n’est disponible ni ne sera réémis. Si l’accès reste nécessaire, recommencez l’examen.",
    credentialRetired:
      "Le serveur indique que cette autorisation a pris fin. Son identifiant à usage unique a été effacé de cette vue.",
    confirmed: "Reçu de l’opération originale confirmé.",
    failed: "La demande MCP n’a pas abouti. Aucun nouvel essai automatique.",
    unavailable:
      "Création d’autorisations MCP indisponible dans ce déploiement.",
    owner:
      "Seul un propriétaire formellement connecté et sans restriction peut gérer ces autorisations.",
    empty: "Aucune autorisation conservée pour ce propriétaire.",
    list: "Vos autorisations locales",
    inspectService: "Voir mes accès MCP locaux accordés pour ce service",
    allGrants: "Toutes les autorisations",
    noneForService: "Aucune autorisation active pour ce service à cet instant.",
    wholeGrant:
      "La révocation concerne tous les services de cette autorisation.",
    inventoryObservation: "État des autorisations observé par le serveur",
    processId: "Identifiant du processus natif",
    inventoryFailed:
      "Impossible d’actualiser les autorisations. Actualisez la liste pour vérifier les accès en cours.",
    active: "Active",
    activeAtObservation: "Active lors du relevé",
    revoked: "Révoquée",
    expired: "Expirée",
    invalidated: "Invalidée",
    unconfirmed: "Résultat historique toujours non confirmé",
    endTracking: "Terminer le suivi du risque d’accès",
    endHelp:
      "Le serveur confirme que cette permission n’est plus utilisable. Terminer le suivi permet un nouvel examen, sans confirmer la remise ni l’audit.",
    preparing: "Chargement des métadonnées…",
    notCurrent: "Actualisez les métadonnées avant un nouvel examen.",
    historyLimit:
      "L’historique de récupération approche de sa limite. Les nouvelles autorisations sont suspendues pour préserver les résultats en attente ; la consultation et la révocation explicite restent disponibles. Aucun historique n’a été supprimé.",
  },
  eo: {
    title: "MCP loka nurlega aliro",
    scope:
      "Permesu al unu loka MCP-kliento legi nur nomojn, tipojn, ebligon kaj rulstaton de elektitaj servoj. Neniu ŝanĝo, dosiero, protokolo, pasvorto, modelo aŭ nubo.",
    availability:
      "Nur en la sama denaska loka administra instanco. Docker, HTTPS-administrado kaj fora HTTP MCP ne estas subtenataj.",
    ownerOff: "Malŝalti denaskan MCP-aliron",
    ownerOffReview:
      "Tuj revokas aktualajn ĵetonojn kaj atendantajn rajtigpetojn. Post normala restartigo ne eblos doni novajn rajtojn. Ĉi tiu paĝo ne povas reŝalti la aliron. Mastrumado kaj plusendado daŭras.",
    ownerOffConfirm: "Konfirmi malŝalton de denaska MCP",
    ownerOffClosed:
      "Denaska MCP-aliro estas malŝaltita. La konservita agordo estas kontrolita.",
    ownerOffUnknown:
      "Konservo ne estas konfirmita. Aktualigu por kontroli la staton. Ne resendu la peton.",
    names: "Kunhavigotaj servoj",
    ttl: "Daŭro de permeso (sekundoj)",
    requestedLifetime: "Petita alira daŭro (sekundoj)",
    rules:
      "Elektu 1–32 servojn kaj 60–600 sekundojn. Ĉiu agorda ŝanĝo, sesia malvalidigo, eksvalidiĝo aŭ proceza restartigo finas aliron. Modelaj proponoj ne rajtigas agojn.",
    invalid:
      "Elektu ekzistantajn servojn kaj entjeran daŭron inter 60 kaj 600 sekundoj.",
    preview: "Revizii nurlegan permeson",
    create: "Permesi kaj montri akreditaĵon unufoje",
    exact: "Preciza aprobita amplekso",
    endpoint: "Loka finpunkto",
    grantExpiry: "Aliro eksvalidiĝas",
    revoke: "Revoki aliron",
    sameScopeReview: "Revizii novan permeson por la sama amplekso",
    revokeReview:
      "Revoku ĉi tiun permeson. Aliro ĉesas eĉ se posta aŭdita konservado malsukcesas; necerta aŭdito ne estas konfirmita sukceso.",
    grantId: "Permesidentigilo",
    credential: "Unufoje montrata klienta akreditaĵo",
    secretHelp:
      "Jen provizora sekreto, ne administra pasvorto aŭ kuketo. Kopiu nur en novan privatan dosieron por la loka stdio-ponto, ne en modelan konversacion. Fermado aŭ foriro forviŝas la montradon; la sekreto ne estas reprenebla.",
    copy: "Kopii akreditaĵon unufoje",
    copied:
      "Kopiita kaj forviŝita el la montrado. La sistema tondujo ankoraŭ enhavas la sekreton; mastrumu ĝin mem.",
    copyFailed:
      "Aliro al tondujo malsukcesis. La akreditaĵo restas por eksplicita reprovo; nenio estis deklarita kopiita.",
    discard: "Forviŝi montratan akreditaĵon",
    cleared: "Montrado forviŝita. La permeso restas ĝis revoko aŭ malvalidigo.",
    connect:
      "Rulu happy -mcp-stdio -mcp-credential-file PATH kun nova privata 0600-dosiero aŭ aparta heredita dosierpriskribilo. Neniam metu ĵetonon en argumentojn aŭ medion. Nur stdio-protokolo 2026-07-28 estas subtenata.",
    unknown:
      "Transdono aŭ aŭdito estas nekonfirmita. Ne resendu. Kontrolu la originalan kvitancon kaj eksplicite revoku la permeson laŭbezone. Mankanta kvitanco aŭ reensaluto ne pruvas neekzekuton.",
    check: "Kontroli originalan kvitancon",
    noCredential:
      "La origina kvitanco estas konfirmita, sed neniu akreditaĵo haveblas aŭ estos reeldonita. Se aliro ankoraŭ necesas, kontrolu ĉu la permeso aktivas. Se jes, revoku ĝin antaŭ nova revizio.",
    noCredentialEnded:
      "La kvitanco estas konfirmita. La servilo montras, ke ĉi tiu permeso finiĝis. Neniu akreditaĵo haveblas aŭ estos reeldonita. Se aliro ankoraŭ necesas, komencu novan revizion.",
    credentialRetired:
      "La servilo montras, ke ĉi tiu permeso finiĝis. Ĝia unufoja akreditaĵo estis forigita el ĉi tiu vido.",
    confirmed: "Originala operacia kvitanco konfirmita.",
    failed: "MCP-peto ne plenumiĝis. Neniu aŭtomata reprovo.",
    unavailable: "MCP-permeskreado ne disponeblas en ĉi tiu deplojo.",
    owner:
      "Nur formale ensalutinta senlima posedanto rajtas mastrumi ĉi tiujn permesojn.",
    empty: "Neniu konservita permeso por ĉi tiu posedanto.",
    list: "Viaj lokaj permesoj",
    inspectService: "Montri miajn lokajn MCP-permesojn por ĉi tiu servo",
    allGrants: "Montri ĉiujn permesojn",
    noneForService: "Tiam neniu permeso estis aktiva por ĉi tiu servo.",
    wholeGrant: "Nuligo koncernas ĉiujn servojn de tiu permeso.",
    inventoryObservation: "Servila observado de ĉi tiuj permesoj",
    processId: "Indiĝena procezidentigilo",
    inventoryFailed:
      "Ne eblis ĝisdatigi la permesojn. Refreŝigu la liston por kontroli la nunan aliron.",
    active: "Aktiva",
    activeAtObservation: "Aktiva dum observado",
    revoked: "Revokita",
    expired: "Eksvalidiĝinta",
    invalidated: "Malvalidigita",
    unconfirmed: "Historia rezulto restas nekonfirmita",
    endTracking: "Fini aktualan alirriskan sekvadon",
    endHelp:
      "Servila pruvo montras ke ĉi tiu permeso ne plu uzeblas. Fino permesas novan revizion, sed ne konfirmas transdonon aŭ aŭditon.",
    preparing: "Legante permesajn metadatumojn…",
    notCurrent: "Aktualigu metadatumojn antaŭ nova revizio.",
    historyLimit:
      "La reakiro-historio proksimiĝas al sia limo. Novaj permesoj estas paŭzigitaj por konservi pritraktatajn rezultojn; metadatumaj kontroloj kaj eksplicita revoko restas disponeblaj. Neniu historio estis forĵetita.",
  },
};
