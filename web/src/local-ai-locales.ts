import type { Locale } from "./preferences.ts";
const en = {
  title: "Read-only local AI",
  boundary:
    "AI answers are plain text, never service or preference commands. Only your explicit commands use the separate approval flow.",
  unavailable:
    "The fixed native model is not enabled in this service. AI requires explicitly configured native assets; Docker AI is unavailable. No cloud or test-answer fallback is used.",
  owner:
    "A current formal account session is required. The server decides owner access.",
  availability: "Check model availability",
  pending: "Working…",
  evidence: "Optional service context",
  evidenceHelp:
    "Select 0–8 currently authorized service names. Only their status is sent, never configuration or credentials.",
  review: "Review the exact task input",
  run: "Confirm this one local inference",
  cancelReview: "Discard this review",
  limits:
    "1024 context tokens; at most {tokens} generated tokens; input 4000 bytes; output 16384 bytes; 2 threads. These are configured limits, not observed usage.",
  loopbackNotice:
    "This sends the reviewed input to a separately managed service on this device. That service may keep or forward your input. Do not send secrets.",
  network:
    "Native local execution; network isolation and Docker support are not verified.",
  input: "Task input (plus fixed trusted local framing)",
  originalInput: "Original approved task input (not the editable new draft)",
  budget: "Requests remaining in the rolling five-minute budget",
  questionInvalid:
    "Use a nonempty question within 4000 UTF-8 bytes and at most 8 service names. Reserved model framing is not accepted.",
  reviewStale:
    "The input or authorized context changed. Review it again before any new inference.",
  busy: "Resolve the original request before asking another question.",
  running: "The original inference is running.",
  cancel_requested: "Cancellation requested; completion is not yet confirmed.",
  succeeded: "The original inference completed.",
  failed: "The original inference failed.",
  cancelled: "The original inference is cancelled.",
  unknown:
    "The original outcome is unconfirmed. A missing response is not proof that inference did not run.",
  recover: "Recover the original request",
  recoverHelp:
    "Reuse only its original plan and key. If the first request was not admitted, this may start that already-confirmed inference. No new question or key is created.",
  check: "Check original status",
  cancel: "Request cancellation",
  read: "Read the original result",
  result: "Local model answer",
  finish:
    "Completion reason is unspecified. The answer may be limited or incomplete; its claims are not operation receipts.",
  clear: "Clear this finished request",
  requestFailed:
    "The request could not be verified. No automatic retry or new inference was started.",
  denied: "This session is not allowed to use local AI.",
  cancelUnknown:
    "Cancellation could not be confirmed. Closing or timing out does not prove that the process has stopped.",
  resultCleared:
    "Private input and output were cleared. Only the original request metadata remains for status or cancellation.",
  questionOnly: "Clear service context and use the question alone",
  selectionLimit: "Choose at most 8 services.",
};
export const localAIText: Record<Locale, typeof en> = {
  en,
  "zh-Hans": {
    title: "只读本地 AI",
    boundary:
      "AI 回答仅为文本，不是服务或偏好指令。只有您明确输入的指令才走独立审批流程。",
    unavailable:
      "当前服务未启用固定原生模型。AI 需要显式配置本机资产，Docker AI 不可用；不会回退云模型或测试答复。",
    owner: "需要有效的正式账户会话；owner 权限由服务器判定。",
    availability: "检查模型可用性",
    pending: "处理中…",
    evidence: "可选服务上下文",
    evidenceHelp:
      "选择 0–8 个当前已授权的服务名，只发送其状态，不发送配置或凭据。",
    review: "审阅精确任务输入",
    run: "确认这一次本地推理",
    cancelReview: "放弃此审阅",
    limits:
      "上下文 1024 tokens；最多生成 {tokens} tokens；输入 4000 字节；输出 16384 字节；2 线程。这些是配置上限，不是实测用量。",
    loopbackNotice:
      "经你确认的输入会发给本机另行管理的推理服务。该服务可能保留或转发输入，请勿发送秘密信息。",
    network: "本机原生执行；未验证网络隔离或 Docker 支持。",
    input: "任务输入（另加固定可信的本地提示包装）",
    originalInput: "原已确认的任务输入（不是新编辑的草稿）",
    budget: "滚动五分钟额度内剩余请求",
    questionInvalid:
      "问题须非空且不超过 4000 UTF-8 字节，最多选择 8 个服务；不接受保留的模型提示标记。",
    reviewStale: "输入或授权上下文已变化，新的推理前须重新审阅。",
    busy: "请先处理原请求，再提出新问题。",
    running: "原推理正在运行。",
    cancel_requested: "已请求取消，尚未确认结束。",
    succeeded: "原推理已完成。",
    failed: "原推理失败。",
    cancelled: "原推理已取消。",
    unknown: "原请求结果尚未确认；缺少响应不等于没有执行推理。",
    recover: "恢复原请求",
    recoverHelp:
      "仅使用原计划与原 key；若首次请求未被接收，可能启动此前已确认的推理，不创建新问题或新 key。",
    check: "核对原请求状态",
    cancel: "请求取消",
    read: "读取原结果",
    result: "本地模型回答",
    finish: "结束原因未指定，回答可能受限或不完整；其中的陈述不是操作回执。",
    clear: "清除此已结束请求",
    requestFailed: "请求无法核实，未自动重试或启动新推理。",
    denied: "当前会话无权使用本地 AI。",
    cancelUnknown: "无法确认取消；关闭或超时不代表进程已停止。",
    resultCleared: "私密输入与输出已清除，仅保留原请求元数据供核对或取消。",
    questionOnly: "仅保留问题，清除服务信息",
    selectionLimit: "最多选择 8 个服务。",
  },
  "zh-Hant": {
    title: "唯讀本地 AI",
    boundary:
      "AI 回答僅為文字，不是服務或偏好指令。只有您明確輸入的指令才走獨立審批流程。",
    unavailable:
      "目前服務未啟用固定原生模型。AI 需要明確設定本機資產，Docker AI 不可用；不會退回雲端模型或測試答覆。",
    owner: "需要有效的正式帳戶工作階段；owner 權限由伺服器判定。",
    availability: "檢查模型可用性",
    pending: "處理中…",
    evidence: "可選服務情境",
    evidenceHelp:
      "選擇 0–8 個目前已授權的服務名稱，只傳送其狀態，不傳送設定或憑據。",
    review: "審閱精確任務輸入",
    run: "確認這一次本地推理",
    cancelReview: "放棄此審閱",
    limits:
      "情境 1024 tokens；最多產生 {tokens} tokens；輸入 4000 位元組；輸出 16384 位元組；2 執行緒。這些是設定上限，不是實測用量。",
    loopbackNotice:
      "經你確認的輸入會傳給本機另行管理的推理服務。該服務可能保留或轉送輸入，請勿傳送機密資訊。",
    network: "本機原生執行；未驗證網路隔離或 Docker 支援。",
    input: "任務輸入（另加固定可信的本地提示包裝）",
    originalInput: "原已確認的任務輸入（不是新編輯的草稿）",
    budget: "滾動五分鐘額度內剩餘請求",
    questionInvalid:
      "問題須非空且不超過 4000 UTF-8 位元組，最多選擇 8 個服務；不接受保留的模型提示標記。",
    reviewStale: "輸入或授權情境已變化，新的推理前須重新審閱。",
    busy: "請先處理原請求，再提出新問題。",
    running: "原推理正在執行。",
    cancel_requested: "已請求取消，尚未確認結束。",
    succeeded: "原推理已完成。",
    failed: "原推理失敗。",
    cancelled: "原推理已取消。",
    unknown: "原請求結果尚未確認；缺少回應不等於沒有執行推理。",
    recover: "恢復原請求",
    recoverHelp:
      "僅使用原計畫與原 key；若首次請求未被接收，可能啟動先前已確認的推理，不建立新問題或新 key。",
    check: "核對原請求狀態",
    cancel: "請求取消",
    read: "讀取原結果",
    result: "本地模型回答",
    finish: "結束原因未指定，回答可能受限或不完整；其中的陳述不是操作回執。",
    clear: "清除此已結束請求",
    requestFailed: "請求無法核實，未自動重試或啟動新推理。",
    denied: "目前工作階段無權使用本地 AI。",
    cancelUnknown: "無法確認取消；關閉或逾時不代表程序已停止。",
    resultCleared: "私密輸入與輸出已清除，僅保留原請求中繼資料供核對或取消。",
    questionOnly: "僅保留問題，清除服務資訊",
    selectionLimit: "最多選擇 8 個服務。",
  },
  "lzh-Hant": {
    title: "唯讀本機 AI",
    boundary: "AI 所答唯文字，非服務或偏好之令。唯君明下之令別經審批。",
    unavailable:
      "此服務未啟固定原生模型。須明設本機資產；Docker AI 不可用，不退用雲模型或試答。",
    owner: "須有效正式帳戶會話；owner 之權由伺服器斷定。",
    availability: "察模型可用否",
    pending: "正處理…",
    evidence: "可擇服務情境",
    evidenceHelp: "可擇已授權服務名零至八個，唯送其狀態，不送設定與憑據。",
    review: "審其確切任務輸入",
    run: "確認此次本機推理",
    cancelReview: "棄此審閱",
    limits:
      "情境 1024 tokens；至多產生 {tokens} tokens；輸入 4000 位元組；輸出 16384 位元組；2 執行緒。皆設定之限，非實測用量。",
    loopbackNotice:
      "所審之詞將交本機另管之推理服務。彼或留存、轉送，勿傳機密。",
    network: "本機原生施行；未驗網路隔離及 Docker 支援。",
    input: "任務輸入（另有固定可信本機提示包裝）",
    originalInput: "原已確認之任務輸入（非新改之草稿）",
    budget: "滾動五分鐘所餘請求額",
    questionInvalid:
      "問題不得空，至多 4000 UTF-8 位元組，可擇八服務；不受保留模型提示標記。",
    reviewStale: "輸入或授權情境已變，另推理前須重審。",
    busy: "先處原請求，再問新題。",
    running: "原推理正行。",
    cancel_requested: "已求取消，未證其終。",
    succeeded: "原推理已成。",
    failed: "原推理失敗。",
    cancelled: "原推理已取消。",
    unknown: "原請求未得確證；無回應非未推理之證。",
    recover: "復原請求",
    recoverHelp:
      "唯用原計畫原 key；首次若未受理，或啟先前已確認之推理，不另立題與 key。",
    check: "核原請求狀態",
    cancel: "求取消",
    read: "讀原結果",
    result: "本機模型之答",
    finish: "未指定終止之由，答或有限未全；其言非操作回執。",
    clear: "清此已終請求",
    requestFailed: "未能核請求，未自重試或啟新推理。",
    denied: "此會話無本機 AI 之權。",
    cancelUnknown: "未證取消；關閉或逾時非程序已止之證。",
    resultCleared: "私密輸入輸出已清，唯留原請求中繼資料供核查或取消。",
    questionOnly: "去服務之訊，唯留所問",
    selectionLimit: "至多擇八服務。",
  },
  fr: {
    title: "IA locale en lecture seule",
    boundary:
      "Les réponses sont du texte, jamais des commandes de service ou de préférences. Seules vos commandes explicites suivent l’approbation séparée.",
    unavailable:
      "Le modèle natif fixe n’est pas activé. Il exige des ressources natives explicitement configurées ; l’IA Docker est indisponible. Aucun repli vers le cloud ou des réponses de test.",
    owner:
      "Une session de compte formel valide est requise. Le serveur décide de l’accès propriétaire.",
    availability: "Vérifier la disponibilité du modèle",
    pending: "Traitement…",
    evidence: "Contexte de services facultatif",
    evidenceHelp:
      "Choisissez 0 à 8 noms de services autorisés. Seul leur état est envoyé, jamais la configuration ni les identifiants.",
    review: "Vérifier l’entrée exacte de la tâche",
    run: "Confirmer cette inférence locale unique",
    cancelReview: "Abandonner cette vérification",
    limits:
      "Contexte de 1024 tokens ; au plus {tokens} tokens générés ; entrée de 4000 octets ; sortie de 16384 octets ; 2 threads. Limites configurées, pas consommation observée.",
    loopbackNotice:
      "Le texte confirmé est envoyé à un service local géré séparément. Il peut conserver ou transférer votre texte. N’envoyez pas de secrets.",
    network:
      "Exécution native locale ; isolation réseau et prise en charge Docker non vérifiées.",
    input: "Entrée de la tâche (avec encadrement local fixe et fiable)",
    originalInput:
      "Entrée initiale approuvée (pas le nouveau brouillon modifiable)",
    budget: "Requêtes restantes dans la fenêtre glissante de cinq minutes",
    questionInvalid:
      "Question non vide, au plus 4000 octets UTF-8 et 8 services. Les marqueurs réservés du modèle sont refusés.",
    reviewStale:
      "L’entrée ou le contexte autorisé a changé. Vérifiez à nouveau avant une nouvelle inférence.",
    busy: "Résolvez la requête initiale avant de poser une autre question.",
    running: "L’inférence initiale est en cours.",
    cancel_requested: "Annulation demandée ; fin non encore confirmée.",
    succeeded: "L’inférence initiale est terminée.",
    failed: "L’inférence initiale a échoué.",
    cancelled: "L’inférence initiale est annulée.",
    unknown:
      "Résultat initial non confirmé. Une réponse absente ne prouve pas l’absence d’inférence.",
    recover: "Récupérer la requête initiale",
    recoverHelp:
      "Réutilise uniquement son plan et sa clé. Si elle n’avait pas été admise, cela peut démarrer l’inférence déjà confirmée. Aucune nouvelle question ou clé.",
    check: "Vérifier l’état initial",
    cancel: "Demander l’annulation",
    read: "Lire le résultat initial",
    result: "Réponse du modèle local",
    finish:
      "Motif de fin non précisé. La réponse peut être limitée ou incomplète ; ses affirmations ne sont pas des reçus d’opération.",
    clear: "Effacer cette requête terminée",
    requestFailed:
      "Requête non vérifiable. Aucun nouvel essai automatique ni nouvelle inférence.",
    denied: "Cette session n’est pas autorisée à utiliser l’IA locale.",
    cancelUnknown:
      "Annulation non confirmée. Fermer ou atteindre un délai ne prouve pas l’arrêt du processus.",
    resultCleared:
      "Entrée et sortie privées effacées. Seules les métadonnées initiales restent pour vérification ou annulation.",
    questionOnly: "Garder la question seule, sans données de service",
    selectionLimit: "Choisissez au plus 8 services.",
  },
  eo: {
    title: "Nurlega loka AI",
    boundary:
      "AI-respondoj estas nur teksto, neniam servaj aŭ preferaj komandoj. Nur viaj eksplicitaj komandoj uzas la apartan aprobon.",
    unavailable:
      "La fiksa denaska modelo ne estas ebligita. Ĝi bezonas eksplicite agorditajn lokajn dosierojn; Docker-AI ne disponeblas. Neniu nuba aŭ prova responda anstataŭigo.",
    owner:
      "Valida formala konta sesio necesas. La servilo decidas pri posedanta aliro.",
    availability: "Kontroli modelan disponeblon",
    pending: "Prilaborante…",
    evidence: "Laŭvola serva kunteksto",
    evidenceHelp:
      "Elektu 0–8 rajtigitajn servnomojn. Nur ilia stato estas sendata, neniam agordoj aŭ akreditaĵoj.",
    review: "Reviziu la precizan taskan enigon",
    run: "Konfirmi ĉi tiun unu lokan inferencon",
    cancelReview: "Forĵeti ĉi tiun revizion",
    limits:
      "1024 kuntekstaj tokenoj; maksimume {tokens} generitaj tokenoj; enigo 4000 bajtoj; eligo 16384 bajtoj; 2 fadenoj. Agorditaj limoj, ne observita uzo.",
    loopbackNotice:
      "La konfirmita enigo estas sendata al aparte administrata loka servo. Ĝi povas konservi aŭ plusendi ĝin. Ne sendu sekretojn.",
    network:
      "Loka denaska rulado; reta izoliteco kaj Docker-subteno ne estas kontrolitaj.",
    input: "Taska enigo (kun fiksa fidata loka enkadrigo)",
    originalInput: "Origina aprobita taskenigo (ne la nova redaktebla malneto)",
    budget: "Restantaj petoj en la glitanta kvinminuta kvoto",
    questionInvalid:
      "Uzu ne malplenan demandon de maksimume 4000 UTF-8-bajtoj kaj 8 servnomojn. Rezervitaj modelaj markiloj ne estas akceptataj.",
    reviewStale:
      "La enigo aŭ rajtigita kunteksto ŝanĝiĝis. Reviziu denove antaŭ nova inferenco.",
    busy: "Solvu la originan peton antaŭ alia demando.",
    running: "La origina inferenco ruliĝas.",
    cancel_requested: "Nuligo petita; fino ankoraŭ ne konfirmita.",
    succeeded: "La origina inferenco finiĝis.",
    failed: "La origina inferenco malsukcesis.",
    cancelled: "La origina inferenco estas nuligita.",
    unknown:
      "La origina rezulto ne estas konfirmita. Mankanta respondo ne pruvas, ke inferenco ne okazis.",
    recover: "Retrovi la originan peton",
    recoverHelp:
      "Reuzu nur ĝiajn originajn planon kaj ŝlosilon. Se ĝi ne estis akceptita, tio eble komencos la jam konfirmitan inferencon. Neniu nova demando aŭ ŝlosilo.",
    check: "Kontroli originan staton",
    cancel: "Peti nuligon",
    read: "Legi la originan rezulton",
    result: "Respondo de la loka modelo",
    finish:
      "Fina kialo estas nespecifita. La respondo povas esti limigita aŭ nekompleta; ĝiaj asertoj ne estas operaciaj kvitancoj.",
    clear: "Forigi ĉi tiun finitan peton",
    requestFailed:
      "La peto ne povis esti kontrolita. Neniu aŭtomata reprovo aŭ nova inferenco komenciĝis.",
    denied: "Ĉi tiu sesio ne rajtas uzi lokan AI.",
    cancelUnknown:
      "Nuligo ne povis esti konfirmita. Fermo aŭ tempolimo ne pruvas, ke la procezo haltis.",
    resultCleared:
      "Privataj enigo kaj eligo estas forigitaj. Nur originaj petmetadatenoj restas por stato aŭ nuligo.",
    questionOnly: "Uzi nur la demandon, sen servaj datumoj",
    selectionLimit: "Elektu maksimume 8 servojn.",
  },
};
