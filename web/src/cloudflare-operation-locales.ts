import type { Locale } from "./preferences";
const en = {
  title: "Cloudflare DNS update",
  load: "Check credentials and unresolved operations",
  unavailable: "Provider unavailable. No credentials are collected here.",
  consent: "Allow one Cloudflare GET to inspect this record",
  preview: "Inspect and prepare review",
  patch: "Confirm one DNS PATCH",
  boundary:
    "This changes the external DNS record. There is no external compare-and-swap guarantee. Saving configuration does not synchronize DNS.",
  recover: "Read original operation receipt",
  observe: "Allow one GET to observe current DNS",
  unresolved: "Recent unresolved operations (up to 8)",
  unknown:
    "Outcome unconfirmed. Observing matching DNS does not prove this operation succeeded and does not permit another PATCH.",
  failed: "Request failed or context changed. No automatic retry.",
  noOp: "The observed record already matches. No PATCH is allowed.",
  cancel: "Cancel review",
  done: "Start another review",
  observed: "Observed DNS (not historical proof)",
  target: "Original target",
  matches: "Matches the original target",
  differs: "Differs from the original target",
  service: "Service",
  before: "Before",
  after: "After",
  status: "Operation status",
};
export const cloudflareOperationText: Record<Locale, typeof en> = {
  en,
  "zh-Hans": {
    title: "Cloudflare DNS 更新",
    load: "检查凭据和未确认操作",
    unavailable: "提供方不可用。此处不收集凭据。",
    consent: "允许一次 Cloudflare GET 查询此记录",
    preview: "查询并生成审阅",
    patch: "确认一次 DNS PATCH",
    boundary:
      "此操作更改外部 DNS 记录，不提供外部原子比较交换保证。保存配置不等于同步 DNS。",
    recover: "查询原操作回执",
    observe: "允许一次 GET 观察当前 DNS",
    unresolved: "最近结果未确认的操作（最多 8 条）",
    unknown: "结果未确认。当前 DNS 相符不证明原操作成功，也不允许再次 PATCH。",
    failed: "请求失败或上下文已改变，不自动重试。",
    noOp: "查询值已与目标相符，不允许 PATCH。",
    cancel: "取消审阅",
    done: "开始另一项审阅",
    observed: "当前 DNS 观察值（非历史证明）",
    target: "原目标值",
    matches: "与原目标值一致",
    differs: "与原目标值不同",
    service: "服务",
    before: "变更前",
    after: "目标值",
    status: "操作状态",
  },
  "zh-Hant": {
    title: "Cloudflare DNS 更新",
    load: "檢查憑據和未確認操作",
    unavailable: "提供方不可用。此處不收集憑據。",
    consent: "允許一次 Cloudflare GET 查詢此記錄",
    preview: "查詢並產生審閱",
    patch: "確認一次 DNS PATCH",
    boundary:
      "此操作變更外部 DNS 記錄，不提供外部原子比較交換保證。儲存設定不等於同步 DNS。",
    recover: "查詢原操作回執",
    observe: "允許一次 GET 觀察目前 DNS",
    unresolved: "最近結果未確認的操作（最多 8 筆）",
    unknown: "結果未確認。目前 DNS 相符不證明原操作成功，亦不允許再次 PATCH。",
    failed: "請求失敗或上下文已改變，不自動重試。",
    noOp: "查詢值已符合目標，不允許 PATCH。",
    cancel: "取消審閱",
    done: "開始另一項審閱",
    observed: "目前 DNS 觀察值（非歷史證明）",
    target: "原目標值",
    matches: "與原目標值相符",
    differs: "與原目標值不同",
    service: "服務",
    before: "變更前",
    after: "目標值",
    status: "操作狀態",
  },
  "lzh-Hant": {
    title: "Cloudflare DNS 更新",
    load: "驗憑據及未明之事",
    unavailable: "供應未備，此處不納密鑰。",
    consent: "許一次 Cloudflare GET 察此記錄",
    preview: "查詢而呈審",
    patch: "確許一次 DNS PATCH",
    boundary: "此舉更外部 DNS，無外部原子比換之保。存設定非同步 DNS。",
    recover: "讀原事回執",
    observe: "許一次 GET 察今 DNS",
    unresolved: "近事未明（至多八條）",
    unknown: "結果未明。今值相符非原事成功之證，亦不得再 PATCH。",
    failed: "請求失敗或情境已易，不自重試。",
    noOp: "今值已合目標，不許 PATCH。",
    cancel: "撤審",
    done: "另起審閱",
    observed: "今 DNS 所見（非往事之證）",
    target: "原擬之值",
    matches: "今與原擬相符",
    differs: "今與原擬相異",
    service: "服務",
    before: "原值",
    after: "目標",
    status: "事態",
  },
  fr: {
    title: "Mise à jour DNS Cloudflare",
    load: "Vérifier les identifiants et les opérations non résolues",
    unavailable: "Fournisseur indisponible. Aucun secret n’est demandé ici.",
    consent: "Autoriser un GET Cloudflare pour examiner cet enregistrement",
    preview: "Examiner et préparer la validation",
    patch: "Confirmer un PATCH DNS",
    boundary:
      "Cette action modifie le DNS externe, sans garantie de comparaison atomique externe. Enregistrer la configuration ne synchronise pas le DNS.",
    recover: "Lire le reçu de l’opération originale",
    observe: "Autoriser un GET pour observer le DNS actuel",
    unresolved: "Opérations récentes non résolues (8 au plus)",
    unknown:
      "Résultat non confirmé. Une valeur correspondante ne prouve pas la réussite et n’autorise pas un autre PATCH.",
    failed: "Échec ou contexte modifié. Aucun nouvel essai automatique.",
    noOp: "La valeur observée correspond déjà. PATCH interdit.",
    cancel: "Annuler la validation",
    done: "Préparer une autre validation",
    observed: "DNS observé (pas une preuve historique)",
    target: "Valeur cible initiale",
    matches: "Conforme à la cible initiale",
    differs: "Diffère de la cible initiale",
    service: "Service",
    before: "Avant",
    after: "Cible",
    status: "État de l’opération",
  },
  eo: {
    title: "Ĝisdatigo de Cloudflare DNS",
    load: "Kontroli atestilojn kaj nekonfirmitajn operaciojn",
    unavailable:
      "Provizanto ne disponeblas. Sekretoj ne estas kolektataj ĉi tie.",
    consent: "Permesi unu Cloudflare GET por kontroli ĉi tiun rikordon",
    preview: "Kontroli kaj prepari revizion",
    patch: "Konfirmi unu DNS PATCH",
    boundary:
      "Tio ŝanĝas eksteran DNS-rikordon sen ekstera atoma kompar-interŝanĝa garantio. Konservi agordon ne sinkronigas DNS.",
    recover: "Legi la kvitancon de la origina operacio",
    observe: "Permesi unu GET por observi nunan DNS",
    unresolved: "Lastaj nekonfirmitaj operacioj (ĝis 8)",
    unknown:
      "Rezulto nekonfirmita. Kongrua nuna DNS ne pruvas sukceson kaj ne permesas plian PATCH.",
    failed: "Peto malsukcesis aŭ kunteksto ŝanĝiĝis. Neniu aŭtomata reprovo.",
    noOp: "La observita valoro jam kongruas. PATCH malpermesita.",
    cancel: "Nuligi revizion",
    done: "Komenci alian revizion",
    observed: "Observita DNS (ne historia pruvo)",
    target: "Origina celvaloro",
    matches: "Kongruas kun la origina celo",
    differs: "Diferencas de la origina celo",
    service: "Servo",
    before: "Antaŭe",
    after: "Celo",
    status: "Operacia stato",
  },
};

export const cloudflareOperationLabels: Record<
  Locale,
  {
    empty: string;
    permission: string;
    missingReference: string;
    wrongZone: string;
    provider: string;
    reference: string;
    observedWhen: string;
    running: string;
    succeeded: string;
    unknown: string;
    capacity: string;
  }
> = {
  en: {
    empty:
      "Create and enable a Cloudflare configuration first. Saving it does not update DNS.",
    permission:
      "An active full-owner session and current writable state are required.",
    missingReference:
      "The server did not list this credential reference. Check Credential reference in Edit configuration.",
    wrongZone:
      "The selected reference is listed for a different zone. Check Zone ID and Credential reference in Edit configuration.",
    provider: "Provider / origin",
    reference: "Credential reference / zone / record",
    observedWhen: "Observed at",
    running: "Running",
    succeeded: "Provider response verified",
    unknown: "Unconfirmed",
    capacity:
      "Recovery capacity reached. Existing unconfirmed operations are retained; no new operation can start.",
  },
  "zh-Hans": {
    empty: "请先创建并启用 Cloudflare 配置。保存配置不会更新 DNS。",
    permission: "需要有效的完整所有者会话及当前可写状态。",
    missingReference:
      "服务器返回的列表里没有这个凭据引用。请在“编辑配置”中核对“凭据引用”。",
    wrongZone:
      "这个凭据引用对应其他区域。请在“编辑配置”中核对“区域 ID”和“凭据引用”。",
    provider: "提供方 / 来源",
    reference: "凭据引用 / 区域 / 记录",
    observedWhen: "观察时间",
    running: "运行中",
    succeeded: "提供方响应已验证",
    unknown: "未确认",
    capacity: "恢复记录已满。保留已有未确认操作，不允许创建新操作。",
  },
  "zh-Hant": {
    empty: "請先建立並啟用 Cloudflare 設定。儲存設定不會更新 DNS。",
    permission: "需要有效的完整擁有者會話及目前可寫狀態。",
    missingReference:
      "伺服器回傳的清單中沒有此憑據參照。請在「編輯設定」中核對「憑據參照」。",
    wrongZone:
      "此憑據參照對應其他區域。請在「編輯設定」中核對「區域 ID」和「憑據參照」。",
    provider: "提供方 / 來源",
    reference: "憑據參照 / 區域 / 記錄",
    observedWhen: "觀察時間",
    running: "執行中",
    succeeded: "提供方回應已驗證",
    unknown: "未確認",
    capacity: "恢復記錄已滿。保留已有未確認操作，不允許建立新操作。",
  },
  "lzh-Hant": {
    empty: "先建而啟 Cloudflare 設定。存之不更 DNS。",
    permission: "須有效之完整所有者會話及今可寫狀態。",
    missingReference: "所報之錄無此憑據名。請於「編輯設定」核「憑據名」。",
    wrongZone:
      "此憑據名所屬之區異。請於「編輯設定」核「區域 ID」及「憑據名」。",
    provider: "供應 / 來源",
    reference: "憑據之名 / 區 / 記錄",
    observedWhen: "觀察之時",
    running: "行中",
    succeeded: "供應回應已驗",
    unknown: "未明",
    capacity: "恢復錄已滿。留未明之事，不另起新事。",
  },
  fr: {
    empty:
      "Créez et activez une configuration Cloudflare. L’enregistrer ne modifie pas le DNS.",
    permission:
      "Une session active de propriétaire complet et un état actuel modifiable sont requis.",
    missingReference:
      "Cette référence est absente de la liste du serveur. Vérifiez la référence d’identifiant dans « Modifier la configuration ».",
    wrongZone:
      "Cette référence correspond à une autre zone. Vérifiez l’ID de zone et la référence d’identifiant dans « Modifier la configuration ».",
    provider: "Fournisseur / origine",
    reference: "Référence / zone / enregistrement",
    observedWhen: "Date d’observation",
    running: "En cours",
    succeeded: "Réponse du fournisseur vérifiée",
    unknown: "Non confirmé",
    capacity:
      "Capacité de récupération atteinte. Les opérations non confirmées restent conservées ; aucune nouvelle opération n’est permise.",
  },
  eo: {
    empty:
      "Unue kreu kaj aktivigu Cloudflare-agordon. Konservado ne ĝisdatigas DNS.",
    permission:
      "Aktiva plena-posedanta seanco kaj nuna skribebla stato estas postulataj.",
    missingReference:
      "La servilo ne listigis ĉi tiun referencon. Kontrolu la legitimilreferencon en « Redakti agordon ».",
    wrongZone:
      "La referenco rilatas al alia zono. Kontrolu la zonan ID kaj la legitimilreferencon en « Redakti agordon ».",
    provider: "Provizanto / origino",
    reference: "Atestila referenco / zono / rikordo",
    observedWhen: "Observita je",
    running: "Rulanta",
    succeeded: "Provizanta respondo kontrolita",
    unknown: "Nekonfirmita",
    capacity:
      "Reakira kapacito atingita. Nekonfirmitaj operacioj restas konservitaj; nova operacio ne povas komenciĝi.",
  },
};
