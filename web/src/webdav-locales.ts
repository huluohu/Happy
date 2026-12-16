import type { Locale } from "./preferences";
const en = {
  title: "WebDAV",
  help: "Create a separately approved private resource, then configure its HTTPS service. Management login never grants business file access.",
  boundary:
    "Controlled WebDAV: positive single-token If only; process-memory locks expire within five minutes. OS mount, litmus and target-device compatibility are not yet qualified.",
  resources: "Approved private resources",
  empty: "No approved resource is available.",
  refresh: "Refresh resources",
  initialize: "Initialize a new private resource",
  service: "Service identity",
  users: "Approved business usernames, one exact name per line",
  usersHelp:
    "Names bind new random subjects to this owner account epoch. Credential rotation retains files; removing and recreating a user cannot claim an old subject. This is not a password field.",
  readerLabel: "Read-only accounts (optional)",
  readerHelp:
    "Enter reader=writer on each line. A reader can list and download only the chosen writer’s files. Set a separate password when configuring the HTTPS service.",
  grantBusy:
    "Storage or review capacity is unavailable. No new reader was approved.",
  grantReader: "Add a new read-only account",
  grantReaderHelp:
    "This grants only the chosen writer’s directory. The service stays stopped. Configure a separate business password for the new account and explicitly approve starting the service before it can connect.",
  grantReaderWriter: "Existing writer whose directory will be shared",
  readerFor: "Read-only access to",
  noBinding:
    "No usable account binding could be verified for this resource. Cancel and check the accounts and resource.",
  retirementImpact:
    "These visible accounts will permanently lose access to the listed resources. Removing a writer also removes its readers. Reusing a name does not restore access.",
  confirmRetirements: "I confirm these account removals.",
  initializePreview: "Review resource initialization",
  configure: "Configure HTTPS WebDAV service",
  retainedResource:
    "Another resource is enabled for this service. Select that resource to review a stop before switching.",
  selectAgain:
    "The binding changed or became unavailable. Select the current resource again.",
  operationFailed: "The original receipt confirms that the change failed",
  select: "Use resource",
  resource: "Resource identity",
  listen: "Loopback listener",
  host: "Exact business Host and listener port",
  mount: "Non-root mount path",
  bytes: "Maximum request bytes",
  seconds: "Absolute request timeout, seconds",
  enabled: "Enable service",
  preview: "Review service configuration",
  tls: "Open shared TLS settings",
  tlsHelp:
    "Reserve the stopped service first. Pair a public certificate and private key in the existing shared TLS workflow. Enabling requires fresh business credentials. Restart requires re-pairing and credential staging.",
  limits:
    "Approved resource limits: 64 MiB per file, 256 MiB total payload, 1024 entries. Initialization is new-root only; no OS path can be selected.",
  impact:
    "Creates a privately held root and immutable subject bindings under schema floor 22. Once durably accepted, initialization may finish after logout. Canceling a preview does not delete files.",
  configImpact:
    "Review the exact service and request limits. A running service requires an independently approved stop before policy edits. Applying staged credentials replaces the entire business credential set.",
  unknown:
    "The original outcome remains unknown. Check only its original receipt; do not initialize again, adopt a directory, replay or delete evidence.",
  check: "Check original receipt",
  readonly: "An enrolled unrestricted owner is required.",
  stale:
    "State or authority changed. Read current state and cancel the old review before creating another.",
  invalid: "Check the indicated field and the exact resource binding.",
  failed:
    "The request was not confirmed. Input is retained; no success is assumed.",
  cancelStage: "Cancel credential staging",
  readOnly: "Read-only record",
  blocked: "Unavailable or unresolved",
  retired: "Retired subject",
  active: "Approved subject",
  status: "Recorded status",
  saved: "Confirmed by the original receipt",
  cancelled: "Preview canceled",
  scope:
    "No automatic directory creation, public port or anonymous writes. Shared TLS and business credentials remain separately controlled.",
};
export type WebDAVMessageKey = keyof typeof en;
type Row = Record<WebDAVMessageKey, string>;
const zh: Row = {
  title: "WebDAV",
  help: "先单独审批私有资源，再配置 HTTPS 服务。管理登录不授予业务文件权限。",
  boundary:
    "受控 WebDAV：If 仅支持单个正向锁令牌；进程内锁最长五分钟。尚未完成系统挂载、litmus 与目标设备兼容验收。",
  resources: "已审批私有资源",
  empty: "暂无可用的已审批资源。",
  refresh: "刷新资源",
  initialize: "初始化新私有资源",
  service: "服务标识",
  users: "审批的业务用户名，每行一个精确名称",
  usersHelp:
    "名称将随机新主体绑定到本所有者账户世代。更换凭据保留文件；删除再重建用户不能认领旧主体。此处不是密码输入框。",
  readerLabel: "只读账号（可选）",
  readerHelp:
    "每行填 只读账号=写入账号。只读账号仅能浏览和下载所指定账号的文件；在 HTTPS 服务中为它单独设置密码。",
  grantBusy: "当前存储或审阅容量不足，未批准新读者。",
  grantReader: "新增只读账号",
  grantReaderHelp:
    "仅授权指定写入账号的目录，服务仍保持停止。另行给新账号配置独立的业务密码，并明确批准启动服务后才能连接。",
  grantReaderWriter: "选择要分享目录的现有写入账号",
  readerFor: "只读访问",
  noBinding: "未能核实此资源有可用账号。请取消并核对账号与资源。",
  retirementImpact:
    "以下账号会永久失去对所列资源的访问权。撤销写入账号也会撤销其只读账号，以后添加同名账号无法恢复权限。",
  confirmRetirements: "我确认撤销上述权限。",
  initializePreview: "审阅资源初始化",
  configure: "配置 HTTPS WebDAV 服务",
  retainedResource:
    "本服务已启用其他资源。请先选择正在使用的资源，审阅并停用服务后再切换。",
  selectAgain: "资源绑定已变更或不可用。请重新选择当前资源。",
  operationFailed: "原始回执确认变更失败",
  select: "使用资源",
  resource: "资源标识",
  listen: "回环监听地址",
  host: "精确业务 Host 与监听端口",
  mount: "非根挂载路径",
  bytes: "请求最大字节数",
  seconds: "绝对请求超时（秒）",
  enabled: "启用服务",
  preview: "审阅服务配置",
  tls: "打开共享 TLS 设置",
  tlsHelp:
    "先保存停止的服务，再在现有共享 TLS 流程中配对公开证书与私钥。启用须重新提交业务凭据；重启后须重新配对和提交凭据。",
  limits:
    "已审批资源上限：单文件 64 MiB、总载荷 256 MiB、1024 条目。只能初始化新根，不能选取系统路径。",
  impact:
    "在格式下限 22 创建受保管私有根和不可变主体绑定。持久接受后，即使退出登录仍可能完成。取消预览不会删除文件。",
  configImpact:
    "核对精确服务与请求限制。运行中的服务须另行审批停止才能改策略。提交凭据会替换整组业务凭据。",
  unknown:
    "原操作结果仍不确定。只能核对原始回执，不得再次初始化、认领目录、重放或删除证据。",
  check: "核对原始回执",
  readonly: "需要已登记且不受范围限制的所有者。",
  stale: "状态或权限已变化。请读取当前状态并取消旧审阅，再建立新预览。",
  invalid: "请检查标示字段与精确资源绑定。",
  failed: "请求未获确认。保留输入，不推断成功。",
  cancelStage: "取消凭据暂存",
  readOnly: "只读记录",
  blocked: "不可用或待核对",
  retired: "已撤销主体",
  active: "已审批主体",
  status: "记录状态",
  saved: "原始回执已确认",
  cancelled: "预览已取消",
  scope:
    "不会自动创建目录、开放公开端口或允许匿名写入。共享 TLS 与业务凭据仍需分别受控。",
};
const zht: Row = {
  ...zh,
  help: "先獨立核准私有資源，再設定 HTTPS 服務。管理登入不授予業務檔案權限。",
  boundary:
    "受控 WebDAV：If 僅支援單一正向鎖定權杖；程序內鎖最長五分鐘。尚未完成系統掛載、litmus 與目標裝置相容驗收。",
  resources: "已核准私有資源",
  empty: "暫無可用的已核准資源。",
  refresh: "重新讀取資源",
  initialize: "初始化新私有資源",
  service: "服務識別碼",
  users: "核准的業務使用者名稱，每行一個精確名稱",
  usersHelp:
    "名稱將隨機新主體綁定至此擁有者帳戶世代。更換憑證保留檔案；刪除再重建使用者不可認領舊主體。此處不是密碼欄位。",
  readerLabel: "唯讀帳號（選填）",
  readerHelp:
    "每行填 唯讀帳號=寫入帳號。唯讀帳號只能瀏覽及下載指定帳號的檔案，請在 HTTPS 服務中為它另設密碼。",
  grantBusy: "目前儲存或審閱容量不足，未批准新讀者。",
  grantReader: "新增唯讀帳號",
  grantReaderHelp:
    "僅授權指定寫入帳號的目錄，服務保持停止。另行為新帳號配置獨立的業務密碼，並明確批准啟動服務後才能連線。",
  grantReaderWriter: "選取要分享目錄的既有寫入帳號",
  readerFor: "唯讀存取",
  noBinding: "未能核實此資源有可用帳號。請取消並核對帳號與資源。",
  retirementImpact:
    "以下帳號會永久失去對所列資源的存取權。撤銷寫入帳號也會撤銷其唯讀帳號，重新加入同名帳號無法恢復權限。",
  confirmRetirements: "我確認撤銷上述權限。",
  initializePreview: "檢視資源初始化",
  configure: "設定 HTTPS WebDAV 服務",
  retainedResource:
    "本服務已啟用其他資源。請先選取使用中的資源，審閱並停用服務再切換。",
  selectAgain: "資源綁定已變更或無法使用。請重新選取目前資源。",
  operationFailed: "原始收據確認變更失敗",
  select: "使用資源",
  resource: "資源識別碼",
  listen: "回環監聽位址",
  host: "精確業務 Host 與監聽連接埠",
  mount: "非根掛載路徑",
  bytes: "請求位元組上限",
  seconds: "絕對請求逾時（秒）",
  enabled: "啟用服務",
  preview: "檢視服務設定",
  tls: "開啟共用 TLS 設定",
  tlsHelp:
    "先儲存停止的服務，再於現有共用 TLS 流程配對公開憑證與私密金鑰。啟用須重新提交業務憑證；重啟後須重新配對及提交憑證。",
  limits:
    "核准上限：單檔 64 MiB、總載荷 256 MiB、1024 項。僅可初始化新根，不可選取系統路徑。",
  impact:
    "於格式下限 22 建立受保管私有根及不可變主體綁定。持久接受後，即使登出仍可能完成。取消預覽不會刪除檔案。",
  configImpact:
    "核對精確服務與請求限制。運行中的服務須另行核准停止才能修改策略。提交憑證會替換整組業務憑證。",
  unknown:
    "原操作結果仍不確定。僅能核對原始收據，不可重新初始化、認領目錄、重放或刪除證據。",
  check: "核對原始收據",
  readonly: "需要已登記且不受範圍限制的擁有者。",
  stale: "狀態或權限已變更。請讀取現況並取消舊檢視後再建立新預覽。",
  invalid: "請檢查標示欄位與精確資源綁定。",
  failed: "請求尚未確認。保留輸入，不推斷成功。",
  cancelStage: "取消憑證暫存",
  readOnly: "唯讀紀錄",
  blocked: "不可用或待核對",
  retired: "已撤銷主體",
  active: "已核准主體",
  status: "紀錄狀態",
  saved: "原始收據已確認",
  cancelled: "預覽已取消",
  scope:
    "不會自動建立目錄、開放公開連接埠或允許匿名寫入。共用 TLS 與業務憑證仍需各自受控。",
};
const fr: Row = {
  ...en,
  title: "WebDAV",
  help: "Approuvez une ressource privée, puis configurez son service HTTPS. La session de gestion ne donne aucun accès aux fichiers métier.",
  resources: "Ressources privées approuvées",
  empty: "Aucune ressource approuvée disponible.",
  refresh: "Actualiser les ressources",
  initialize: "Initialiser une ressource privée",
  service: "Identifiant du service",
  users: "Noms métier approuvés, un nom exact par ligne",
  readerLabel: "Comptes en lecture seule (facultatif)",
  readerHelp:
    "Saisissez lecteur=compte_en_écriture par ligne. Le lecteur peut seulement lister et télécharger les fichiers du compte choisi. Définissez son propre mot de passe dans le service HTTPS.",
  grantBusy:
    "La capacité de stockage ou d’examen est indisponible. Aucun nouveau lecteur n’a été autorisé.",
  grantReader: "Ajouter un nouveau compte en lecture seule",
  grantReaderHelp:
    "Seul le dossier du compte autorisé à écrire est partagé. Le service reste arrêté. Configurez un mot de passe professionnel distinct pour le nouveau compte et approuvez explicitement le démarrage du service avant toute connexion.",
  grantReaderWriter: "Compte autorisé à écrire dont le dossier sera partagé",
  readerFor: "Accès en lecture à",
  noBinding:
    "Aucun compte utilisable n’a pu être vérifié pour cette ressource. Annulez et vérifiez les comptes et la ressource.",
  retirementImpact:
    "Les comptes indiqués perdront définitivement l’accès aux ressources listées. Retirer un compte en écriture révoque aussi ses lecteurs. Recréer le même nom ne rétablit pas l’accès.",
  confirmRetirements: "Je confirme ces révocations.",
  initializePreview: "Examiner l’initialisation",
  configure: "Configurer le service HTTPS WebDAV",
  retainedResource:
    "Ce service utilise une autre ressource. Sélectionnez-la pour examiner et approuver son arrêt avant de changer de ressource.",
  selectAgain:
    "La liaison a changé ou est indisponible. Resélectionnez la ressource actuelle.",
  operationFailed: "Le reçu original confirme que la modification a échoué",
  select: "Utiliser la ressource",
  resource: "Identifiant de ressource",
  listen: "Écoute en boucle locale",
  host: "Host métier exact et port",
  mount: "Chemin de montage non racine",
  bytes: "Octets maximum par requête",
  seconds: "Délai absolu, secondes",
  enabled: "Activer le service",
  preview: "Examiner la configuration",
  tls: "Ouvrir les réglages TLS partagés",
  check: "Vérifier le reçu original",
  readonly: "Un propriétaire inscrit sans restriction est requis.",
  stale: "État ou droits modifiés. Relisez l’état et annulez l’ancien examen.",
  invalid: "Vérifiez le champ indiqué et la liaison exacte.",
  failed:
    "Requête non confirmée. Les données sont conservées sans présumer du succès.",
  cancelStage: "Annuler la préparation des identifiants",
  readOnly: "Enregistrement en lecture seule",
  blocked: "Indisponible ou non résolu",
  retired: "Sujet révoqué",
  active: "Sujet approuvé",
  status: "État enregistré",
  saved: "Confirmé par le reçu original",
  cancelled: "Aperçu annulé",
  boundary:
    "WebDAV contrôlé : If accepte seulement un jeton positif ; les verrous en mémoire expirent sous cinq minutes. Montage système, litmus et appareils cibles restent non qualifiés.",
  usersHelp:
    "Les noms lient de nouveaux sujets aléatoires à cette génération du propriétaire. Une rotation conserve les fichiers ; supprimer puis recréer un utilisateur ne reprend pas son ancien sujet. Ce champ ne reçoit aucun mot de passe.",
  tlsHelp:
    "Enregistrez d’abord le service arrêté. Associez certificat public et clé privée dans le parcours TLS partagé existant. L’activation exige de nouveaux identifiants métier ; un redémarrage exige une nouvelle association.",
  limits:
    "Limites approuvées : 64 Mio par fichier, 256 Mio de données, 1024 entrées. Nouvelle racine uniquement, sans choix de chemin système.",
  impact:
    "Crée une racine privée et des liaisons immuables au format minimum 22. Après acceptation durable, le travail peut finir après déconnexion. Annuler un aperçu ne supprime aucun fichier.",
  configImpact:
    "Examinez le service et les limites exactes. Arrêtez un service actif par approbation séparée avant modification. Les identifiants préparés remplacent l’ensemble des identifiants métier.",
  unknown:
    "Le résultat original reste inconnu. Vérifiez seulement son reçu ; ne réinitialisez, adoptez, rejouez ou supprimez aucune preuve.",
  scope:
    "Aucune création automatique de répertoire, aucun port public ni écriture anonyme. TLS partagé et identifiants métier restent séparément contrôlés.",
};
const eo: Row = {
  ...en,
  help: "Unue aprobu apartan privatan rimedon, poste agordu ĝian HTTPS-servon. Administra ensaluto ne donas komercan dosieraliron.",
  resources: "Aprobitaj privataj rimedoj",
  empty: "Neniu aprobita rimedo disponeblas.",
  refresh: "Relegi rimedojn",
  initialize: "Pravalorizi novan privatan rimedon",
  service: "Serva identigilo",
  users: "Aprobitaj komercaj uzantnomoj, unu ekzakta nomo en ĉiu linio",
  readerLabel: "Nurlegaj kontoj (nedevige)",
  readerHelp:
    "Enigu leganto=verkanto en ĉiu linio. Leganto povas nur listigi kaj elŝuti la dosierojn de la elektita verkanto. Agordu apartan pasvorton en la HTTPS-servo.",
  grantBusy:
    "Stoka aŭ revizia kapacito ne disponeblas. Neniu nova leganto estis aprobita.",
  grantReader: "Aldoni novan nurlegan konton",
  grantReaderHelp:
    "Nur la dosierujo de la elektita skriba konto estas kunhavigita. La servo restas haltigita. Agordu apartan pasvorton por la nova servo-konto kaj eksplicite aprobu startigon antaŭ konekto.",
  grantReaderWriter:
    "Ekzistanta skriba konto, kies dosierujo estos kunhavigita",
  readerFor: "Nurlega aliro al",
  noBinding:
    "Neniu uzebla konto estis konfirmita por ĉi tiu rimedo. Nuligu kaj kontrolu la kontojn kaj la rimedon.",
  retirementImpact:
    "La montritaj kontoj definitive perdos aliron al la listigitaj rimedoj. Forigo de skribanto ankaŭ nuligas la aliron de ĝiaj legantoj. Reuzo de la nomo ne restarigas aliron.",
  confirmRetirements: "Mi konfirmas ĉi tiujn revokojn.",
  initializePreview: "Revizii pravalorizon",
  configure: "Agordi HTTPS WebDAV-servon",
  retainedResource:
    "Alia rimedo estas aktiva por ĉi tiu servo. Elektu ĝin por revizii kaj aprobi ĝian haltigon antaŭ la ŝanĝo.",
  selectAgain:
    "La ligo ŝanĝiĝis aŭ ne disponeblas. Reelektu la aktualan rimedon.",
  operationFailed: "La originala kvitanco konfirmas malsukceson de la ŝanĝo",
  select: "Uzi rimedon",
  resource: "Rimeda identigilo",
  listen: "Bukla aŭskultadreso",
  host: "Ekzakta komerca Host kaj pordo",
  mount: "Neradika muntvojo",
  bytes: "Maksimumaj bajtoj por peto",
  seconds: "Absoluta petotemplimo, sekundoj",
  enabled: "Ebligi servon",
  preview: "Revizii servagordon",
  tls: "Malfermi komunajn TLS-agordojn",
  check: "Kontroli originalan kvitancon",
  readonly: "Necesas registrita senlima posedanto.",
  stale:
    "Stato aŭ rajtoj ŝanĝiĝis. Relegu staton kaj nuligu la malnovan revizion.",
  invalid: "Kontrolu la markitan kampon kaj ekzaktan rimedligon.",
  failed:
    "La peto ne estas konfirmita. Enigo restas; sukceso ne estas supozata.",
  cancelStage: "Nuligi akreditaĵan preparon",
  readOnly: "Nurlega registro",
  blocked: "Nedisponebla aŭ nesolvita",
  retired: "Revokita subjekto",
  active: "Aprobita subjekto",
  status: "Registrita stato",
  saved: "Konfirmita per originala kvitanco",
  cancelled: "Antaŭrigardo nuligita",
  boundary:
    "Regata WebDAV: If akceptas nur unu pozitivan ŝlosĵetonon; memoraj ŝlosoj eksvalidiĝas post maksimume kvin minutoj. OS-muntado, litmus kaj celaparatoj ankoraŭ ne estas kvalifikitaj.",
  usersHelp:
    "Nomoj ligas novajn hazardajn subjektojn al la generacio de ĉi tiu posedanto. Ŝanĝo de akreditaĵoj konservas dosierojn; forigo kaj rekreo ne reprenas malnovan subjekton. Ĉi tio ne estas pasvortkampo.",
  tlsHelp:
    "Unue konservu haltigitan servon. Parigu publikan atestilon kaj privatan ŝlosilon per la ekzistanta komuna TLS-fluo. Ebligo bezonas freŝajn komercajn akreditaĵojn; restartigo bezonas reparigon kaj novan preparon.",
  limits:
    "Aprobitaj limoj: 64 MiB por dosiero, 256 MiB entute, 1024 eroj. Nur nova radiko; neniu OS-vojo povas esti elektita.",
  impact:
    "Kreas privatan radikon kaj neŝanĝeblajn subjektligojn kun formata minimumo 22. Post daŭra akcepto la laboro povas finiĝi post elsaluto. Nuligo de antaŭrigardo ne forigas dosierojn.",
  configImpact:
    "Reviziu la ekzaktan servon kaj petolimojn. Aparta aprobita haltigo necesas antaŭ ŝanĝoj de aktiva servo. Preparitaj akreditaĵoj anstataŭigas la tutan aron.",
  unknown:
    "La originala rezulto restas nekonata. Kontrolu nur ĝian originalan kvitancon; ne repravalorizu, alproprigu dosierujon, ripetu aŭ forigu pruvojn.",
  scope:
    "Neniu aŭtomata dosierujkreado, publika pordo aŭ anonima skribado. Komuna TLS kaj komercaj akreditaĵoj restas aparte regataj.",
};
export const webdavMessages: Record<Locale, Row> = {
  "zh-Hans": zh,
  "zh-Hant": zht,
  "lzh-Hant": {
    ...zht,
    retainedResource: "此役用他資。先擇所用，審而停之，乃可更易。",
    selectAgain: "所繫已易或不可用，請重擇其資。",
    operationFailed: "據原收據，此變未成",
    readerLabel: "唯讀之帳（可闕）",
    readerHelp:
      "每行書 讀帳=寫帳。讀帳止得覽取所指之檔，須於 HTTPS 服務另設密語。",
    grantBusy: "存處或審閱之額不足，未允新閱者。",
    grantReader: "增置唯讀之帳",
    grantReaderHelp:
      "只授所擇書錄者一目錄，服務仍止。須另立新帳專用之業務密語，明允啟行，乃可接入。",
    grantReaderWriter: "擇所欲共覽目錄之原書錄者",
    readerFor: "唯讀",
    noBinding: "此資未見可用之帳，請罷而覆核。",
    retirementImpact:
      "下列諸帳將永失所列之權。撤寫帳，所繫讀帳亦撤；重立同名之帳，不復舊權。",
    confirmRetirements: "確撤上列諸權。",
    help: "先核私有之資，乃設 HTTPS 之役。管理登入非業務檔案之權。",
    initialize: "立新私有資源",
    initializePreview: "審資源之立",
    preview: "審服務之設",
    check: "核原始收據",
    readonly: "須已登記且無範圍所限之主。",
  },
  en,
  fr,
  eo,
};
