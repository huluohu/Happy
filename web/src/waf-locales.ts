import type { Locale } from "./preferences.ts";
const en = {
  title: "HTTP WAF",
  scope:
    "Bounded HTTP proxy protection only. No complete OWASP CRS, streaming, WebSocket/gRPC, transfer, multipart or compression support.",
  ledgerHelp:
    "Permanent evidence: 16 accepted changes per service lifetime, 128 total, 96 KiB. Each restart restore consumes one. No automatic cleanup or quota reset. Failed or unknown accepted intents also consume allowance.",
  service: "Service name",
  read: "Read current WAF state",
  selectHelp:
    "Choose an authorized HTTP proxy or enter a historical name. This reads management data, never probes upstream.",
  empty: "No current WAF state loaded.",
  policy: "Typed policy",
  policyHelp:
    "Only the selected typed rules run. The initial SQLi rule is not a complete attack ruleset. Patterns and exception reasons use printable ASCII; patterns reject quotes, backslashes, newlines and dynamic macros.",
  mode: "Mode",
  reviewInventory: "Configured policy inventory",
  compareSaved: "Compare saved revision",
  compareRetained: "Selected historical revision",
  compareCurrent: "Current saved revision",
  compareSavedHelp:
    "Read-only summaries of saved policy, not live defense. Matching IDs and counts do not prove identical rules.",
  reviewRuleIDs: "Rule IDs",
  reviewExceptionsDiffer: "Exception definitions differ in this review.",
  reviewInventoryHelp:
    "Matching IDs and counts do not prove identical protection. Review the complete policy below.",
  rules: "Rules",
  addRule: "Add rule",
  removeRule: "Remove rule",
  exceptions: "Exact exceptions",
  addException: "Add exception",
  removeException: "Remove exception",
  exceptionHelp:
    "Exact method/path only; ruleIDs is a comma-separated subset of existing rule IDs. No encoded aliases or wildcard bypass.",
  reason: "Reason",
  limits: "Resource limits",
  requestBudget: "Request bytes",
  responseBudget: "Response bytes",
  headerBudget: "Header bytes",
  concurrentBudget: "Concurrent transactions",
  timeBudget: "Duration (ms)",
  prepare: "Review protection",
  prepareRestore: "Review restart protection",
  disable: "Review disabling WAF",
  restoreDisabled: "Review unprotected restart restore",
  disableHelp:
    "Disabling removes inspection, not the HTTP service. Restoring a disabled WAF policy may reopen an enabled service without WAF protection.",
  history: "Retained policy versions",
  rollback: "Review policy rollback",
  rollbackHelp:
    "Rollback reuses rules only, against current service, authority and limits. It does not restore an old target or permission.",
  restartHelp:
    "All previously WAF-managed services restart locked, including confirmed disabled policies. A new owner approval is required. TLS key locks remain independent.",
  unknown:
    "Original outcome is still unknown. Never replay the old plan or key. Check only its original receipt.",
  orphanHelp:
    "Historical deny-only name. No service is adopted. Create the same name stopped in HTTP management, then return for fresh WAF approval.",
  recoveryAction: "Old result stays unknown: start a new recovery review",
  recoveryBlocked:
    "New recovery is blocked until a fresh dedicated read, current service/owner/allowance and the root recovery fence all agree.",
  recoveryOpen:
    "New recovery channel opened for this service only. Old unknown evidence remains unchanged.",
  check: "Check original receipt",
  oldEvidence: "Retained unresolved evidence",
  success:
    "Original receipt verified. This is policy state, not upstream health.",
  invalid: "Correct the highlighted typed field and review again.",
  failed: "The current request could not be verified. Input is retained.",
  currentRequired: "Current authorized owner state is required.",
  capacity:
    "No remaining lifetime allowance. New changes are refused; evidence is not erased.",
  reviewHelp:
    "Review the exact policy, current service, mode, exception scope, resource limits and restart/disable consequence before applying once.",
  cancelled: "Review discarded. The policy draft is retained.",
  enabledIntent: "Configured protection",
  remaining: "Available allowance (lower service/global limit)",
  requests: "Observed requests",
  blockedRequests: "Blocked requests",
  receipt: "Original receipt",
  reading: "Reading current state…",
  readOnly: "Historical state only; read again before a new action.",
  draftHelp:
    "Editing invalidates its stage and review. No policy, key or approval is stored in the browser.",
  status_unconfigured: "Not configured",
  status_disabled: "Disabled in this process",
  status_stopped: "Service stopped",
  status_approval_required: "Fresh binding approval required",
  status_active: "Engine active",
  status_recovery_required: "Recovery required",
  status_restart_locked: "Restart locked, including disabled policy",
  status_unknown: "Outcome unknown and restart locked",
  status_orphan_locked: "Historical name locked",
  discardDraft: "Discard policy draft",
  draftServiceHold:
    "Discard the current policy draft before reading a different service. Refreshing the same service keeps it.",
  receiptHelp:
    "If execution or readback is unverified, keep the original receipt. Never resend execution to discover its result.",
} as const;
export type WAFMessageKey = keyof typeof en;
export const wafMessages: Record<Locale, Record<WAFMessageKey, string>> = {
  en,
  "zh-Hans": {
    title: "HTTP WAF",
    scope:
      "仅保护有界 HTTP 代理。不支持完整 OWASP CRS、流式、WebSocket/gRPC、长传输、多段表单或压缩。",
    ledgerHelp:
      "永久证据额度：每服务终身16次、总计128条、96 KiB。每次重启恢复也占1次。不自动清理或重置额度。已受理但失败或结果未知的意图也占额度。",
    service: "服务名称",
    read: "读取当前 WAF 状态",
    selectHelp:
      "选择已授权 HTTP 代理或输入历史名称。仅读取管理数据，不探测上游。",
    empty: "尚未读取当前 WAF 状态。",
    policy: "类型化策略",
    policyHelp:
      "仅运行所选类型化规则。初始 SQLi 规则不是完整攻击规则集。pattern 与例外原因须用可打印 ASCII；pattern 不允许引号、反斜线、换行或动态宏。",
    mode: "模式",
    reviewInventory: "配置规则概览",
    compareSaved: "对照已保存修订",
    compareRetained: "选定的历史修订",
    compareCurrent: "当前保存的修订",
    compareSavedHelp:
      "只读摘要，不代表正在生效的防护。数量和 ID 相同不代表规则相同。",
    reviewRuleIDs: "规则 ID",
    reviewExceptionsDiffer: "本次审批中的例外定义有变化。",
    reviewInventoryHelp:
      "ID 和数量相同不代表防护相同，请继续核对下方完整策略。",
    rules: "规则",
    addRule: "添加规则",
    removeRule: "移除规则",
    exceptions: "精确例外",
    addException: "添加例外",
    removeException: "移除例外",
    exceptionHelp:
      "仅精确 method/path；ruleIDs 为已有规则 ID 的逗号分隔子集。不提供编码别名或通配绕过。",
    reason: "原因",
    limits: "资源限制",
    requestBudget: "请求字节数",
    responseBudget: "响应字节数",
    headerBudget: "头部字节数",
    concurrentBudget: "并发事务数",
    timeBudget: "时限（毫秒）",
    prepare: "审查保护策略",
    prepareRestore: "审查重启保护恢复",
    disable: "审查停用 WAF",
    restoreDisabled: "审查无保护重启恢复",
    disableHelp:
      "停用只移除检查，不停用 HTTP 服务。恢复已停用的 WAF 策略，可能使已启用服务在无 WAF 保护下重新开放。",
    history: "保留的策略版本",
    rollback: "审查策略回滚",
    rollbackHelp:
      "回滚仅复用规则，仍按当前服务、权限和限制审批，不恢复旧目标或旧权限。",
    restartHelp:
      "曾受 WAF 管理的服务重启后均锁闭，包括已确认停用的策略。必须重新由当前所有者审批；TLS 密钥锁闭独立保留。",
    unknown: "原结果仍未知。不要重放旧审批或旧 key；仅核对原回执。",
    orphanHelp:
      "历史名称仅保留拒绝性锁闭，不认领服务。同名服务须先在 HTTP 管理中以停用状态建立，再回来重新审批 WAF。",
    recoveryAction: "保留旧结果未知，开始全新恢复审查",
    recoveryBlocked:
      "须重新专用读取，且当前服务、所有者、剩余额度及根恢复围栏一致，方可新建恢复审批。",
    recoveryOpen: "仅为该服务开启新恢复通道，旧未知证据保持不变。",
    check: "核对原回执",
    oldEvidence: "保留的未决证据",
    success: "原回执已验证。这是策略状态，不代表上游健康。",
    invalid: "请修正标记的类型化字段后重新审查。",
    failed: "当前请求无法验证，输入已保留。",
    currentRequired: "须有当前已授权所有者状态。",
    capacity: "终身额度已用尽。拒绝新变更，不删除证据。",
    reviewHelp:
      "应用一次前，请核对精确策略、当前服务、模式、例外范围、资源限制以及恢复或停用后果。",
    cancelled: "审查已丢弃，策略草稿仍保留。",
    enabledIntent: "已配置的保护意图",
    remaining: "可用剩余额度（服务/全局取较少者）",
    requests: "已观察请求",
    blockedRequests: "已阻断请求",
    receipt: "原回执",
    reading: "正在读取当前状态…",
    readOnly: "仅为历史状态；新操作前须重新读取。",
    draftHelp: "编辑使 stage 和审批失效。浏览器不持久保存策略、key 或审批。",
    status_unconfigured: "尚未配置",
    status_disabled: "本进程中已停用",
    status_stopped: "服务已停止",
    status_approval_required: "须重新审批绑定",
    status_active: "引擎已运行",
    status_recovery_required: "须恢复",
    status_restart_locked: "重启锁闭，停用策略也锁闭",
    status_unknown: "结果未知且重启锁闭",
    status_orphan_locked: "历史名称已锁闭",
    discardDraft: "丢弃策略草稿",
    draftServiceHold:
      "读取其它服务前请先明确丢弃当前策略草稿；刷新同一服务会保留草稿。",
    receiptHelp:
      "若执行或读取回执无法验证，保留原回执，不要重发执行来试探结果。",
  },
  "zh-Hant": {
    title: "HTTP WAF",
    scope:
      "僅保護有界 HTTP 代理。不支援完整 OWASP CRS、串流、WebSocket/gRPC、長傳輸、多段表單或壓縮。",
    ledgerHelp:
      "永久證據額度：每服務終身16次、合計128筆、96 KiB。每次重啟恢復亦占1次。不自動清理或重設額度。已受理但失敗或結果未知的意圖亦占額度。",
    service: "服務名稱",
    read: "讀取目前 WAF 狀態",
    selectHelp:
      "選擇已授權 HTTP 代理或輸入歷史名稱。僅讀取管理資料，不探測上游。",
    empty: "尚未讀取目前 WAF 狀態。",
    policy: "型別化策略",
    policyHelp:
      "僅執行所選型別化規則。初始 SQLi 規則不是完整攻擊規則集。pattern 與例外原因須用可列印 ASCII；pattern 不允許引號、反斜線、換行或動態巨集。",
    mode: "模式",
    reviewInventory: "設定規則總覽",
    compareSaved: "比對已儲存修訂",
    compareRetained: "選取的歷史修訂",
    compareCurrent: "目前儲存的修訂",
    compareSavedHelp:
      "唯讀摘要，不代表生效中的防護。數量及 ID 相同不代表規則相同。",
    reviewRuleIDs: "規則 ID",
    reviewExceptionsDiffer: "此核准內容的例外定義有變化。",
    reviewInventoryHelp:
      "ID 與數量相同不代表防護相同，請繼續核對下方完整原則。",
    rules: "規則",
    addRule: "新增規則",
    removeRule: "移除規則",
    exceptions: "精確例外",
    addException: "新增例外",
    removeException: "移除例外",
    exceptionHelp:
      "僅精確 method/path；ruleIDs 為既有規則 ID 的逗號分隔子集。不提供編碼別名或萬用繞過。",
    reason: "原因",
    limits: "資源限制",
    requestBudget: "請求位元組",
    responseBudget: "回應位元組",
    headerBudget: "標頭位元組",
    concurrentBudget: "並行交易數",
    timeBudget: "時限（毫秒）",
    prepare: "審查保護策略",
    prepareRestore: "審查重啟保護恢復",
    disable: "審查停用 WAF",
    restoreDisabled: "審查無保護重啟恢復",
    disableHelp:
      "停用僅移除檢查，不停用 HTTP 服務。恢復已停用 WAF 策略，可能讓已啟用服務在無 WAF 保護下重新開放。",
    history: "保留的策略版本",
    rollback: "審查策略回復",
    rollbackHelp:
      "回復僅重用規則，仍按目前服務、權限與限制審批，不恢復舊目標或舊權限。",
    restartHelp:
      "曾受 WAF 管理的服務重啟後皆鎖閉，包括已確認停用的策略。必須由目前擁有者重新審批；TLS 金鑰鎖閉獨立保留。",
    unknown: "原結果仍未知。請勿重送舊審批或舊 key；僅核對原回執。",
    orphanHelp:
      "歷史名稱僅保留拒絕性鎖閉，不認領服務。同名服務須先於 HTTP 管理中以停用狀態建立，再返回重新審批 WAF。",
    recoveryAction: "保留舊結果未知，開始全新恢復審查",
    recoveryBlocked:
      "須重新專用讀取，且目前服務、擁有者、剩餘額度及根恢復圍欄一致，方可建立恢復審批。",
    recoveryOpen: "僅為此服務開啟新恢復通道，舊未知證據維持不變。",
    check: "核對原回執",
    oldEvidence: "保留的未決證據",
    success: "原回執已驗證。此為策略狀態，不代表上游健康。",
    invalid: "請修正標記的型別化欄位後重新審查。",
    failed: "目前請求無法驗證，已保留輸入。",
    currentRequired: "須有目前已授權擁有者狀態。",
    capacity: "終身額度已用盡。拒絕新變更，不刪除證據。",
    reviewHelp:
      "套用一次前，請核對精確策略、目前服務、模式、例外範圍、資源限制與恢復或停用後果。",
    cancelled: "已捨棄審查，仍保留策略草稿。",
    enabledIntent: "已設定的保護意圖",
    remaining: "可用剩餘額度（服務/全域取較少者）",
    requests: "已觀察請求",
    blockedRequests: "已阻斷請求",
    receipt: "原回執",
    reading: "正在讀取目前狀態…",
    readOnly: "僅為歷史狀態；新操作前須重新讀取。",
    draftHelp: "編輯使 stage 與審批失效。瀏覽器不持久儲存策略、key 或審批。",
    status_unconfigured: "尚未設定",
    status_disabled: "本程序中已停用",
    status_stopped: "服務已停止",
    status_approval_required: "須重新審批繫結",
    status_active: "引擎執行中",
    status_recovery_required: "須恢復",
    status_restart_locked: "重啟鎖閉，停用策略亦鎖閉",
    status_unknown: "結果未知且重啟鎖閉",
    status_orphan_locked: "歷史名稱已鎖閉",
    discardDraft: "捨棄策略草稿",
    draftServiceHold:
      "讀取其他服務前，請先明確捨棄目前策略草稿；重新整理同一服務會保留草稿。",
    receiptHelp:
      "若執行或讀取回執無法驗證，請保留原回執，勿重送執行以試探結果。",
  },
  "lzh-Hant": {
    title: "HTTP WAF",
    scope:
      "惟護有界 HTTP 代理。全套 OWASP CRS、串流、WebSocket/gRPC、長傳輸、多段表單與壓縮，皆未具。",
    ledgerHelp:
      "證據永久存：每服務終身16次，總128筆、96 KiB。重啟後復行亦耗1次。不得自清或重置。已受而敗或未明者，亦耗額。",
    service: "服務名",
    read: "讀取今 WAF 狀態",
    selectHelp: "擇已授權 HTTP 代理，或填舊名。惟讀管理資料，不探上游。",
    empty: "今 WAF 狀態尚未讀。",
    policy: "定型策略",
    policyHelp:
      "惟行所選定型規則。初設 SQLi 一則，非全套攻防。pattern 與例外之由，須用可印 ASCII；pattern 禁引號、反斜線、換行與動態巨集。",
    mode: "模式",
    reviewInventory: "護策所設之概",
    compareSaved: "對勘存本",
    compareRetained: "所選舊本",
    compareCurrent: "今之存本",
    compareSavedHelp: "但觀存本摘要，非今行之防。數與識同，規未必同。",
    reviewRuleIDs: "律號",
    reviewExceptionsDiffer: "此覽所載例外有異。",
    reviewInventoryHelp: "律號與數同，未必護策同；當覽下列全策。",
    rules: "規則",
    addRule: "增規則",
    removeRule: "去規則",
    exceptions: "精確例外",
    addException: "增例外",
    removeException: "去例外",
    exceptionHelp:
      "惟精確 method/path；ruleIDs 須為現有規則 ID 子集，以逗號分。禁編碼別名與通配繞行。",
    reason: "由",
    limits: "資源限度",
    requestBudget: "請求位元組",
    responseBudget: "回應位元組",
    headerBudget: "標頭位元組",
    concurrentBudget: "並行數",
    timeBudget: "時限（毫秒）",
    prepare: "審護策略",
    prepareRestore: "審重啟復護",
    disable: "審停 WAF",
    restoreDisabled: "審無護復行",
    disableHelp:
      "停 WAF 惟去檢查，非停 HTTP。復已停策略，或使已啟服務無 WAF 而開。",
    history: "所留策略版本",
    rollback: "審策略回復",
    rollbackHelp:
      "回復惟用舊規則；仍審今服務、權限與限度，不復舊目標、舊權限。",
    restartHelp:
      "凡曾由 WAF 管者，重啟皆鎖，已確認停用者亦然。須今主重審；TLS 金鑰之鎖另守。",
    unknown: "原果未明。勿重送舊審批、舊 key，惟核原執。",
    orphanHelp:
      "舊名惟存拒行之鎖，不認領服務。欲同名，先於 HTTP 管理停用而建，乃返重審 WAF。",
    recoveryAction: "舊果仍未明，另起復行之審",
    recoveryBlocked:
      "須專讀新態，今服務、今主、餘額與根復行圍欄皆合，乃得新審。",
    recoveryOpen: "惟為此服務另開復行之道，舊未明證據不改。",
    check: "核原執",
    oldEvidence: "所留未決證據",
    success: "原執已驗。此乃策略之態，非上游康健之證。",
    invalid: "請正所標定型欄位，而後重審。",
    failed: "今請求未能驗，所填皆留。",
    currentRequired: "須今已授權之主。",
    capacity: "終身額盡，拒新變，不刪證。",
    reviewHelp:
      "行一次前，核精確策略、今服務、模式、例外、資源限度及復行或停用之果。",
    cancelled: "審已棄，草稿仍存。",
    enabledIntent: "已設護意",
    remaining: "可用餘額（服務與全局取少者）",
    requests: "所察請求",
    blockedRequests: "所阻請求",
    receipt: "原執",
    reading: "正讀今態…",
    readOnly: "此惟舊態，新行前當重讀。",
    draftHelp: "改稿則 stage 與審批失效。瀏覽器不久存策略、key、審批。",
    status_unconfigured: "未設",
    status_disabled: "本程序已停",
    status_stopped: "服務已止",
    status_approval_required: "繫結須重審",
    status_active: "引擎行中",
    status_recovery_required: "須復行",
    status_restart_locked: "重啟鎖閉，停者亦鎖",
    status_unknown: "果未明且重啟鎖閉",
    status_orphan_locked: "舊名鎖閉",
    discardDraft: "棄策略草稿",
    draftServiceHold: "欲讀他服務，先明棄今稿；重讀同服務則稿仍留。",
    receiptHelp: "執行或讀執未驗，當留原執，勿重送以探其果。",
  },
  fr: {
    title: "WAF HTTP",
    scope:
      "Protection HTTP bornée uniquement. Pas de CRS OWASP complet, flux, WebSocket/gRPC, transfert, multipart ni compression.",
    ledgerHelp:
      "Preuves permanentes : 16 changements acceptés par service pour toute sa durée de vie, 128 au total, 96 Kio. Chaque reprise consomme une entrée. Aucun nettoyage ou réarmement automatique. Les intentions acceptées en échec ou au résultat inconnu consomment aussi le quota.",
    service: "Nom du service",
    read: "Lire l’état WAF actuel",
    selectHelp:
      "Choisissez un proxy HTTP autorisé ou un ancien nom. Lecture de gestion uniquement, sans sonder la destination.",
    empty: "Aucun état WAF actuel chargé.",
    policy: "Politique typée",
    policyHelp:
      "Seules les règles choisies sont exécutées. La règle SQLi initiale ne remplace pas un jeu complet. Motifs et raisons en ASCII imprimable ; guillemets, antislashs, sauts de ligne et macros dynamiques interdits dans les motifs.",
    mode: "Mode",
    reviewInventory: "Inventaire de la politique configurée",
    compareSaved: "Comparer la révision enregistrée",
    compareRetained: "Révision historique choisie",
    compareCurrent: "Révision actuellement enregistrée",
    compareSavedHelp:
      "Résumés en lecture seule, pas de la protection active. Des nombres et identifiants identiques ne garantissent pas des règles identiques.",
    reviewRuleIDs: "Identifiants des règles",
    reviewExceptionsDiffer:
      "Les définitions des exceptions diffèrent dans cet aperçu.",
    reviewInventoryHelp:
      "Des identifiants et totaux identiques ne prouvent pas une protection identique. Examinez la politique complète ci-dessous.",
    rules: "Règles",
    addRule: "Ajouter une règle",
    removeRule: "Retirer la règle",
    exceptions: "Exceptions exactes",
    addException: "Ajouter une exception",
    removeException: "Retirer l’exception",
    exceptionHelp:
      "method/path exacts seulement ; ruleIDs est un sous-ensemble des identifiants existants, séparés par des virgules. Aucun alias encodé ni joker.",
    reason: "Raison",
    limits: "Limites de ressources",
    requestBudget: "Octets de requête",
    responseBudget: "Octets de réponse",
    headerBudget: "Octets d’en-tête",
    concurrentBudget: "Transactions simultanées",
    timeBudget: "Durée (ms)",
    prepare: "Examiner la protection",
    prepareRestore: "Examiner la reprise protégée",
    disable: "Examiner la désactivation du WAF",
    restoreDisabled: "Examiner la reprise sans protection",
    disableHelp:
      "La désactivation retire les contrôles, pas le service HTTP. Reprendre une politique désactivée peut rouvrir un service activé sans protection WAF.",
    history: "Versions conservées",
    rollback: "Examiner le retour de politique",
    rollbackHelp:
      "Le retour réutilise les règles avec le service, les droits et les limites actuels. Il ne restaure pas une ancienne destination ou autorisation.",
    restartHelp:
      "Tous les services déjà gérés par WAF restent verrouillés après redémarrage, même si leur politique a été désactivée. Nouvelle approbation requise. Le verrou TLS reste indépendant.",
    unknown:
      "Résultat original inconnu. Ne renvoyez jamais le plan ou la clé. Vérifiez uniquement le reçu original.",
    orphanHelp:
      "Ancien nom conservé uniquement pour bloquer. Créez le même nom à l’arrêt dans HTTP, puis approuvez à nouveau le WAF.",
    recoveryAction:
      "Garder l’ancien résultat inconnu et préparer une nouvelle reprise",
    recoveryBlocked:
      "Reprise bloquée tant qu’une lecture dédiée récente, le service, le propriétaire, le quota et la protection racine ne concordent pas.",
    recoveryOpen:
      "Nouvelle reprise ouverte pour ce seul service. Les anciennes preuves restent inchangées.",
    check: "Vérifier le reçu original",
    oldEvidence: "Preuves non résolues conservées",
    success:
      "Reçu original vérifié. Ceci décrit la politique, pas la santé de la destination.",
    invalid: "Corrigez le champ typé indiqué et recommencez l’examen.",
    failed: "La requête actuelle n’a pas pu être vérifiée. Saisie conservée.",
    currentRequired: "État actuel du propriétaire autorisé requis.",
    capacity:
      "Quota à vie épuisé. Nouveaux changements refusés, preuves conservées.",
    reviewHelp:
      "Avant l’application unique, vérifiez la politique exacte, le service actuel, le mode, les exceptions, les limites et les conséquences de reprise ou désactivation.",
    cancelled: "Examen abandonné. Brouillon conservé.",
    enabledIntent: "Protection configurée",
    remaining: "Quota disponible (minimum service/global)",
    requests: "Requêtes observées",
    blockedRequests: "Requêtes bloquées",
    receipt: "Reçu original",
    reading: "Lecture de l’état actuel…",
    readOnly: "État historique uniquement ; relisez avant une nouvelle action.",
    draftHelp:
      "Toute modification invalide le stage et l’approbation. Aucune politique, clé ou approbation n’est conservée durablement dans le navigateur.",
    status_unconfigured: "Non configuré",
    status_disabled: "Désactivé dans ce processus",
    status_stopped: "Service arrêté",
    status_approval_required: "Nouvelle approbation de liaison requise",
    status_active: "Moteur actif",
    status_recovery_required: "Reprise requise",
    status_restart_locked: "Verrouillé au redémarrage, même désactivé",
    status_unknown: "Résultat inconnu et verrouillé",
    status_orphan_locked: "Ancien nom verrouillé",
    discardDraft: "Abandonner le brouillon",
    draftServiceHold:
      "Abandonnez explicitement le brouillon avant de lire un autre service. Relire le même service le conserve.",
    receiptHelp:
      "Si l’exécution ou sa relecture ne peut être vérifiée, conservez le reçu original. Ne renvoyez jamais l’exécution pour connaître son résultat.",
  },
  eo: {
    title: "HTTP WAF",
    scope:
      "Nur limigita HTTP-prokura protekto. Ne plena OWASP CRS, fluado, WebSocket/gRPC, longa transigo, plurpartaj datumoj aŭ kunpremo.",
    ledgerHelp:
      "Konstantaj pruvoj: 16 akceptitaj ŝanĝoj dum la tuta vivo de servo, 128 entute, 96 KiB. Ĉiu restart-restarigo uzas unu. Neniu aŭtomata purigo aŭ kvota rekomenco. Ankaŭ malsukcesaj aŭ nekonataj akceptitaj intencoj konsumas kvoton.",
    service: "Servonomo",
    read: "Legi aktualan WAF-staton",
    selectHelp:
      "Elektu permesitan HTTP-prokurilon aŭ historian nomon. Nur administraj datumoj; neniu esploro de la cela servo.",
    empty: "Neniu aktuala WAF-stato legita.",
    policy: "Tipigita politiko",
    policyHelp:
      "Nur la elektitaj reguloj funkcias. La komenca SQLi-regulo ne estas plena regularo. Ŝablonoj kaj escepkialoj uzas preseblan ASCII; ŝablonoj malpermesas citilojn, inversajn oblikvojn, novliniojn kaj dinamikajn makroojn.",
    mode: "Reĝimo",
    reviewInventory: "Inventaro de la agordita politiko",
    compareSaved: "Kompari konservitan revizion",
    compareRetained: "Elektita historia revizio",
    compareCurrent: "Aktuale konservita revizio",
    compareSavedHelp:
      "Nurlegeblaj resumoj, ne aktuala protekto. Samaj nombroj kaj identigiloj ne garantias samajn regulojn.",
    reviewRuleIDs: "Regulidentigiloj",
    reviewExceptionsDiffer:
      "La difinoj de esceptoj malsamas en ĉi tiu revizio.",
    reviewInventoryHelp:
      "Samaj identigiloj kaj nombroj ne pruvas saman protekton. Kontrolu la plenan politikon sube.",
    rules: "Reguloj",
    addRule: "Aldoni regulon",
    removeRule: "Forigi regulon",
    exceptions: "Ekzaktaj esceptoj",
    addException: "Aldoni escepton",
    removeException: "Forigi escepton",
    exceptionHelp:
      "Nur ekzaktaj method/path; ruleIDs estas komapartigita subaro de ekzistantaj regulaj identigiloj. Neniuj koditaj kaŝnomoj aŭ ĵokeraj preteriroj.",
    reason: "Kialo",
    limits: "Rimedlimoj",
    requestBudget: "Petaj bajtoj",
    responseBudget: "Respondaj bajtoj",
    headerBudget: "Ĉapaj bajtoj",
    concurrentBudget: "Samtempaj transakcioj",
    timeBudget: "Daŭro (ms)",
    prepare: "Revizii protekton",
    prepareRestore: "Revizii protektitan restarton",
    disable: "Revizii malŝalton de WAF",
    restoreDisabled: "Revizii senprotektan restarton",
    disableHelp:
      "Malŝalto forigas kontroladon, ne la HTTP-servon. Restarigo de malŝaltita WAF-politiko povas remalfermi ŝaltitan servon sen WAF-protekto.",
    history: "Konservitaj politikaj versioj",
    rollback: "Revizii politikan revenon",
    rollbackHelp:
      "Reveno reuzas nur regulojn kun la aktualaj servo, permesoj kaj limoj. Ĝi ne restarigas malnovan celon aŭ permeson.",
    restartHelp:
      "Ĉiuj iam WAF-administritaj servoj estas ŝlositaj post restartigo, inkluzive konfirmitajn malŝaltitajn politikojn. Nova posedanta aprobo necesas. TLS-ŝlosiloj restas sendependaj.",
    unknown:
      "La origina rezulto restas nekonata. Neniam resendu la malnovan planon aŭ ŝlosilon. Kontrolu nur la originalan kvitancon.",
    orphanHelp:
      "Historia nomo konservas nur malpermeson, ne adoptas servon. Kreu la saman nomon haltigita en HTTP-administrado, poste nove aprobu WAF.",
    recoveryAction:
      "Konservi la malnovan nekonatan rezulton kaj komenci novan restarigon",
    recoveryBlocked:
      "Nova restarigo estas blokita ĝis freŝa aparta lego, aktuala servo/posedanto/kvoto kaj la radika barilo kongruas.",
    recoveryOpen:
      "Nova restariga vojo estas malfermita nur por ĉi tiu servo. Malnovaj nekonataj pruvoj restas senŝanĝaj.",
    check: "Kontroli originalan kvitancon",
    oldEvidence: "Konservitaj nesolvitaj pruvoj",
    success:
      "Origina kvitanco kontrolita. Tio estas politika stato, ne sano de la cela servo.",
    invalid: "Korektu la markitan tipigitan kampon kaj reviziu denove.",
    failed: "La aktuala peto ne povis esti kontrolita. Enigo konservita.",
    currentRequired: "Aktuala permesita posedanta stato necesas.",
    capacity:
      "La dumviva kvoto elĉerpiĝis. Novaj ŝanĝoj estas rifuzitaj; pruvoj restas.",
    reviewHelp:
      "Antaŭ unuopa aplikado, kontrolu la ekzaktan politikon, aktualan servon, reĝimon, esceptojn, limojn kaj restartajn aŭ malŝaltajn sekvojn.",
    cancelled: "Revizio forĵetita. Malneto konservita.",
    enabledIntent: "Agordita protekto",
    remaining: "Disponebla kvoto (pli malgranda servo/tuta limo)",
    requests: "Observitaj petoj",
    blockedRequests: "Blokitaj petoj",
    receipt: "Origina kvitanco",
    reading: "Legante aktualan staton…",
    readOnly: "Nur historia stato; relegu antaŭ nova ago.",
    draftHelp:
      "Redakto nuligas stage kaj aprobon. Neniu politiko, ŝlosilo aŭ aprobo estas persiste konservata en la retumilo.",
    status_unconfigured: "Ne agordita",
    status_disabled: "Malŝaltita en ĉi tiu procezo",
    status_stopped: "Servo haltigita",
    status_approval_required: "Nova liga aprobo necesas",
    status_active: "Motoro aktiva",
    status_recovery_required: "Restarigo necesas",
    status_restart_locked: "Restart-ŝlosita, ankaŭ se malŝaltita",
    status_unknown: "Rezulto nekonata kaj restart-ŝlosita",
    status_orphan_locked: "Historia nomo ŝlosita",
    discardDraft: "Forĵeti politikan malneton",
    draftServiceHold:
      "Antaŭ legado de alia servo, eksplicite forĵetu la nunan malneton. Relegado de la sama servo konservas ĝin.",
    receiptHelp:
      "Se plenumo aŭ relego ne estas kontrolita, konservu la originalan kvitancon. Neniam resendu plenumon por eltrovi ĝian rezulton.",
  },
};
