import type { Locale } from "./preferences.ts";
export const grpcMessages: Record<Locale, Record<GrpcMessageKey, string>> = {
  en: {
    copy: "Copy to disabled draft",
    copyHelp:
      "Copied backend settings only. Choose a new name and listener before review; frontend TLS is not copied.",
    editChanged:
      "The saved service changed or was removed. Your draft is here for comparison. Reopen the latest service to edit, or choose New configuration.",
    copyDiscard: "Discard copied draft",
    title: "Local gRPC",
    new: "New configuration",
    edit: "Edit",
    stop: "Prepare exact stop",
    enable: "Preview saved enable",
    enableDraft:
      "Finish or discard the current draft before reviewing an enable.",
    prepare: "Prepare configuration",
    check: "Check original receipt",
    effect:
      "Saved listener configuration is not upstream health. Stop before editing an enabled service.",
    access:
      "By default listens on a high loopback port. The optional private listener requires TLS and exact client CIDRs. No public/IPv6 listener or client identity authentication.",
    tls: "The fixed upstream uses verified TLS 1.2+ and h2. serverName is validation/SNI/authority only, not DNS resolution. Public rootPEM affects this policy only, not system trust. Certificate parsing remains server-side.",
    protocol:
      "Supports uncompressed and negotiated gzip messages. No gRPC-Web, HTTP/1 Upgrade, transcoding, automatic health/reflection, retries or unbounded streams. grpc-status-details-bin structured details are not forwarded.",
    limits:
      "Default 60s, maximum 300s; concurrency default 8, maximum 16. Each message 4 MiB; each direction per RPC 16 MiB / 1024 messages; headers and trailers each 8 KiB. Shared global budget 128 includes listener connections and RPCs; enabled does not reserve capacity. SDK undeclared-trailer limits do not promise complete detection or hard RSS isolation.",
    recovery:
      "Sent RPCs and partial responses cannot be recalled. Cancellation/timeouts may prevent final status delivery. Logout does not stop background listeners. Older-reader compatibility is qualified only for the tested exact reader, not arbitrary versions.",
    history:
      "Read-only public configuration history; applying historical gRPC to the ordinary editor is unavailable.",
    invalid:
      "Correct the indicated field. Use loopback high ports, a lowercase ASCII certificate name and public CERTIFICATE PEM only (16 KiB / 8 blocks).",
    blocked:
      "Current authorized state is required. Another draft, review or unresolved receipt blocks new writes.",
    unknown:
      "Outcome unknown. Check only the original receipt; never resend execution.",
    success: "Configuration receipt succeeded. This is not upstream health.",
    failed: "Configuration receipt failed.",
    details: "Public protocol limits",
    namedRoutes: "Named service routes",
    namedRouteHelp:
      "When you add routes, give the original endpoint its exact Protobuf service name. Only the listed services are forwarded; each endpoint verifies its own TLS identity.",
    primaryService: "Primary upstream service name",
    routeService: "Protobuf service",
    addRoute: "Add service route",
    removeRoute: "Remove this route",
    upstreamMode: "Upstream network scope",
    upstreamLocal: "Same host only",
    upstreamPrivate: "Explicit private subnet",
    upstreamCIDR: "Approved IPv4 CIDR",
    upstreamScopeHelp:
      "Only literal addresses within a private /24–/32, with verified TLS. This setting does not change the listener.",
    privateIngress: "Private TLS client access",
    ingressHost: "Client TLS hostname:port",
    ingressSources: "Allowed client CIDRs (one per line)",
    ingressHelp:
      "Bind an exact private IPv4 address. Before enabling, approve its certificate under HTTPS listeners. No plaintext fallback.",
    enabled: "Desired enabled",
    empty: "No authorized configurations",
  },
  "zh-Hans": {
    copy: "复制为停用草稿",
    copyHelp: "仅复制上游设置。审阅前请填写新名称和监听地址，前端 TLS 未复制。",
    editChanged:
      "原服务已更改或移除。草稿保留供对照。请重新打开最新服务编辑，或选择新建配置。",
    copyDiscard: "丢弃复制草稿",
    title: "本机 gRPC",
    new: "新建配置",
    edit: "编辑",
    stop: "准备精确停用",
    enable: "预览按原配置启用",
    enableDraft: "请先完成或放弃当前草稿，再预览启用。",
    prepare: "准备配置",
    check: "核对原回执",
    effect: "监听配置生效不等于上游健康。已启用服务须先独立停用再编辑。",
    access:
      "默认监听本机高端口。可选的内网入口必须使用 TLS 和明确的客户端网段。不开放公网、IPv6 或客户端身份认证。",
    tls: "固定上游采用 TLS 1.2+ 证书验证与 h2。serverName仅作验证、SNI及固定authority，不解析DNS。公开rootPEM只用于本策略，不修改系统信任；证书解析由服务器负责。",
    protocol:
      "支持不压缩及协商后的 gzip 压缩；不支持gRPC-Web、HTTP/1 Upgrade、转码、自动health/reflection、重试或无界长期流。grpc-status-details-bin结构化错误details不转发。",
    limits:
      "默认60秒、最多300秒；并发默认8、最多16。单消息4MiB；每方向每RPC16MiB/1024消息；header、trailer各8KiB。入口连接与RPC共享全局128预算，启用不保证剩余容量。SDK未声明trailer的边界不保证完整检测或硬RSS隔离。",
    recovery:
      "已发送RPC及部分响应不可撤回。取消或超时可能无法送达最终状态。退出管理会话不会停用后台监听。旧reader兼容仅限已测试的精确版本，不保证任意旧版本。",
    history: "公开配置历史只读；不可将历史gRPC应用到普通编辑器。",
    invalid:
      "请修正所示字段：使用本机高端口、小写ASCII证书名和公开CERTIFICATE PEM（16KiB、最多8块）。",
    blocked: "须有当前授权状态。其它草稿、审批或未决回执会阻止新写入。",
    unknown: "结果未知。仅可核对原回执，不得重发执行。",
    success: "配置回执成功，不代表上游健康。",
    failed: "配置回执失败。",
    details: "公开协议限额",
    namedRoutes: "按服务名路由",
    namedRouteHelp:
      "添加路由后，为原上游填写完整 Protobuf 服务名。只转发清单内的服务，每个上游独立校验 TLS 身份。",
    primaryService: "原上游服务名",
    routeService: "Protobuf 服务",
    addRoute: "添加服务路由",
    removeRoute: "移除此路由",
    upstreamMode: "上游网络范围",
    upstreamLocal: "仅本机上游",
    upstreamPrivate: "显式指定内网上游",
    upstreamCIDR: "批准的 IPv4 网段",
    upstreamScopeHelp:
      "只接受私网 /24 到 /32 内的数字地址，继续校验证书。此设置不改变入口监听。",
    privateIngress: "内网客户端 TLS 入口",
    ingressHost: "客户端连接域名:端口",
    ingressSources: "允许的客户端网段（每行一个）",
    ingressHelp:
      "填写一个固定内网 IPv4 监听地址。启用前先在 HTTPS 监听器中批准证书；不会降级为明文。",
    enabled: "期望启用",
    empty: "无授权配置",
  },
  "zh-Hant": {
    copy: "複製為停用草稿",
    copyHelp: "只複製上游設定。審閱前請填寫新名稱和監聽位址；未複製前端 TLS。",
    editChanged:
      "原服務已變更或移除。草稿保留供比對。請重新開啟最新服務編輯，或選擇新增設定。",
    copyDiscard: "捨棄複製草稿",
    title: "本機 gRPC",
    new: "新增設定",
    edit: "編輯",
    stop: "準備精確停用",
    enable: "預覽按原設定啟用",
    enableDraft: "請先完成或捨棄目前的草稿，再預覽啟用。",
    prepare: "準備設定",
    check: "核對原回執",
    effect: "監聽設定生效不等於上游健康。啟用中的服務須先獨立停用再編輯。",
    access:
      "預設只在本機監聽。選用內網入口時必須用 TLS 與核准的用戶端網段。不開放公網、IPv6 或用戶端身分認證。",
    tls: "固定上游採 TLS 1.2+ 憑證驗證與 h2。serverName僅供驗證、SNI及固定authority，不解析DNS。公開rootPEM僅用於本策略，不變更系統信任；憑證解析由伺服器負責。",
    protocol:
      "支援不壓縮及協商後的 gzip 壓縮；不支援gRPC-Web、HTTP/1 Upgrade、轉碼、自動health/reflection、重試或無界長期串流。grpc-status-details-bin結構化錯誤details不轉送。",
    limits:
      "預設60秒、最多300秒；並行預設8、最多16。單訊息4MiB；每方向每RPC16MiB/1024訊息；header、trailer各8KiB。入口連線與RPC共用全域128預算，啟用不保證剩餘容量。SDK未宣告trailer邊界不保證完整偵測或硬RSS隔離。",
    recovery:
      "已送出RPC與部分回應不可撤回。取消或逾時可能無法送達最終狀態。登出管理不會停用背景監聽。舊reader相容僅限已測精確版本，不保證任意舊版。",
    history: "公開設定歷史唯讀；不可將歷史gRPC套用至一般編輯器。",
    invalid:
      "請修正所示欄位：本機高連接埠、小寫ASCII憑證名稱與公開CERTIFICATE PEM（16KiB、最多8塊）。",
    blocked: "須有目前授權狀態。其他草稿、審核或未決回執阻擋新寫入。",
    unknown: "結果未知。僅核對原回執，不得重送執行。",
    success: "設定回執成功，並非上游健康。",
    failed: "設定回執失敗。",
    details: "公開協定限額",
    namedRoutes: "依服務名稱路由",
    namedRouteHelp:
      "新增路由後，為原上游填寫完整 Protobuf 服務名稱。只轉送清單中的服務，每個上游各自驗證 TLS。",
    primaryService: "原上游服務名稱",
    routeService: "Protobuf 服務",
    addRoute: "新增服務路由",
    removeRoute: "移除此路由",
    upstreamMode: "上游網路範圍",
    upstreamLocal: "僅本機上游",
    upstreamPrivate: "明確指定內網上游",
    upstreamCIDR: "核准的 IPv4 網段",
    upstreamScopeHelp:
      "僅接受私網 /24 到 /32 內的數字位址，並驗證憑證。此設定不變更入口監聽。",
    privateIngress: "內網用戶端 TLS 入口",
    ingressHost: "用戶端連線網域:連接埠",
    ingressSources: "允許的用戶端網段（每行一個）",
    ingressHelp:
      "填入固定內網 IPv4 監聽位址。啟用前先於 HTTPS 監聽器核准憑證；不會降級至明文。",
    enabled: "期望啟用",
    empty: "無授權設定",
  },
  "lzh-Hant": {
    copy: "複作停用草稿",
    copyHelp: "惟複上游之定。審前別填新名及監聽位址，前端 TLS 不承。",
    editChanged: "舊制已改或已除，留稿以校。請重啟新制而編，或另設。",
    copyDiscard: "棄此草稿",
    title: "本機 gRPC",
    new: "新設",
    edit: "編訂",
    stop: "備精確停用",
    enable: "審循原設定啟用",
    enableDraft: "請先成或棄今草稿，再審啟用。",
    prepare: "備設定",
    check: "核原回執",
    effect: "監聽已設，非謂上游康健。已啟者，須先另批停用，乃可改。",
    access:
      "惟127.0.0.1高埠。別之本機程序亦可至，非按OS使用者驗權。不開區域網、公網、IPv6監聽，亦無用戶端驗身。",
    tls: "上游固址，以 TLS 1.2+ 驗憑證及 h2。serverName惟供驗證、SNI與固定authority，不解DNS。公開rootPEM惟本策略所用，不改系統信任；憑證由伺服器析驗。",
    protocol:
      "可不壓縮，亦可議用 gzip；無gRPC-Web、HTTP/1 Upgrade、轉碼、自動health/reflection、重試及無界長流。grpc-status-details-bin結構化錯誤details不轉。",
    limits:
      "常限60秒、至多300秒；並行常8、至多16。單訊息4MiB；各向每RPC16MiB/1024訊息；header、trailer各8KiB。入口連線與RPC共用全域128額，啟用非保餘額。SDK未宣trailer之界不保盡檢，亦非硬RSS隔離。",
    recovery:
      "已發RPC與部分應答不可收回。取消、逾時，末狀態未必可達。退出管理不止背景監聽。舊reader惟所測確版可論，不保任意舊版。",
    history: "公開設定史惟讀；歷史gRPC不可施於普通編輯器。",
    invalid:
      "請正所示欄：本機高埠、小寫ASCII憑證名、公開CERTIFICATE PEM（16KiB、至多8塊）。",
    blocked: "須據當前授權狀態。別稿、待批及未決回執皆阻新寫。",
    unknown: "結果未明。惟核原回執，不可再發執行。",
    success: "設定回執成，非謂上游康健。",
    failed: "設定回執敗。",
    details: "公開協定限額",
    namedRoutes: "循服務之名分途",
    namedRouteHelp: "既增路由，須署原上游之全名。唯轉所列服務，各自驗其 TLS。",
    primaryService: "原上游之名",
    routeService: "Protobuf 服務",
    addRoute: "增一路由",
    removeRoute: "去此路由",
    upstreamMode: "上游之網界",
    upstreamLocal: "唯本機",
    upstreamPrivate: "明定私網上游",
    upstreamCIDR: "所許 IPv4 網段",
    upstreamScopeHelp:
      "惟取私網 /24 至 /32 內之數址，仍驗憑證。此設不易其聽址。",
    privateIngress: "私網客端 TLS 之門",
    ingressHost: "客端所連之名與埠",
    ingressSources: "客端所許網段（每行一段）",
    ingressHelp: "先定私網 IPv4 聽址，再於 HTTPS 允其憑證，毋降為明文。",
    enabled: "期望啟用",
    empty: "無授權設定",
  },
  fr: {
    copy: "Copier vers un brouillon désactivé",
    copyHelp:
      "Seuls les réglages amont sont copiés. Indiquez un nouveau nom et une nouvelle adresse d’écoute avant validation ; le TLS frontal n’est pas copié.",
    editChanged:
      "Le service a changé ou a été supprimé. Le brouillon reste disponible pour comparaison. Rouvrez le service à jour ou créez une configuration.",
    copyDiscard: "Abandonner le brouillon copié",
    title: "gRPC local",
    new: "Nouvelle configuration",
    edit: "Modifier",
    stop: "Préparer l’arrêt exact",
    enable: "Prévisualiser l’activation enregistrée",
    enableDraft:
      "Terminez ou abandonnez le brouillon avant de prévisualiser l’activation.",
    prepare: "Préparer la configuration",
    check: "Vérifier le reçu initial",
    effect:
      "Une écoute configurée ne prouve pas la santé amont. Arrêter séparément avant toute modification.",
    access:
      "Ports élevés de 127.0.0.1 uniquement. Les autres processus locaux peuvent accéder : aucune authentification par utilisateur OS. Aucune écoute LAN, publique ou IPv6 ni authentification client.",
    tls: "Amont fixe avec TLS 1.2+ vérifié et h2. serverName sert à la vérification, au SNI et à l’authority fixe, sans résolution DNS. rootPEM public ne modifie que cette politique, jamais la confiance système. Le serveur analyse les certificats.",
    protocol:
      "Messages non compressés ou compressés avec gzip après négociation. Pas de gRPC-Web, HTTP/1 Upgrade, transcodage, health/reflection automatique, nouvelle tentative ni flux illimité. Les détails structurés grpc-status-details-bin ne sont pas transmis.",
    limits:
      "60 s par défaut, 300 s maximum ; concurrence 8 par défaut, 16 maximum. Message 4 MiB ; par direction et RPC 16 MiB / 1024 messages ; en-têtes et trailers chacun 8 KiB. Budget global partagé de 128 pour connexions et RPC ; activation sans garantie de capacité. Les limites SDK des trailers non déclarés ne garantissent ni détection complète ni isolation RSS stricte.",
    recovery:
      "RPC envoyés et réponses partielles irrévocables. Annulation ou délai peuvent empêcher le statut final. La déconnexion ne ferme pas les écoutes. Compatibilité des anciens lecteurs limitée à la version exacte testée.",
    history:
      "Historique public en lecture seule ; application de gRPC historique à l’éditeur ordinaire indisponible.",
    invalid:
      "Corriger le champ indiqué : ports locaux élevés, nom de certificat ASCII minuscule et CERTIFICATE PEM public uniquement (16 KiB / 8 blocs).",
    blocked:
      "État autorisé à jour requis. Autre brouillon, validation ou reçu non résolu bloque l’écriture.",
    unknown:
      "Résultat inconnu. Vérifier uniquement le reçu initial ; ne jamais relancer.",
    success: "Reçu de configuration réussi, sans preuve de santé amont.",
    failed: "Reçu de configuration échoué.",
    details: "Limites publiques du protocole",
    namedRoutes: "Routes par service",
    namedRouteHelp:
      "Après ajout, indiquez le nom Protobuf exact du premier serveur. Seuls les services listés sont relayés ; chaque serveur a sa propre vérification TLS.",
    primaryService: "Service du serveur principal",
    routeService: "Service Protobuf",
    addRoute: "Ajouter une route",
    removeRoute: "Retirer cette route",
    upstreamMode: "Périmètre réseau amont",
    upstreamLocal: "Sur le même hôte",
    upstreamPrivate: "Sous-réseau privé explicite",
    upstreamCIDR: "CIDR IPv4 approuvé",
    upstreamScopeHelp:
      "Adresses littérales d’un réseau privé /24 à /32 avec TLS vérifié. Ce réglage ne modifie pas l’écoute.",
    privateIngress: "Accès TLS des clients privés",
    ingressHost: "Nom TLS et port du client",
    ingressSources: "CIDR clients autorisés (un par ligne)",
    ingressHelp:
      "L’adresse d’écoute IPv4 est fixe et privée. Approuvez son certificat dans les écouteurs HTTPS avant activation. Aucun repli en clair.",
    enabled: "Activation souhaitée",
    empty: "Aucune configuration autorisée",
  },
  eo: {
    copy: "Kopii al malaktiva skizo",
    copyHelp:
      "Nur kontraŭfluaj agordoj estas kopiitaj. Elektu novajn nomon kaj aŭskultan adreson antaŭ ol revizii; la fronta TLS ne estas kopiita.",
    editChanged:
      "La konservita servo ŝanĝiĝis aŭ estis forigita. La malneto restas por komparo. Remalfermu la aktualan servon aŭ kreu novan agordon.",
    copyDiscard: "Forĵeti kopiitan skizon",
    title: "Loka gRPC",
    new: "Nova agordo",
    edit: "Redakti",
    stop: "Prepari precizan haltigon",
    enable: "Antaŭrigardi aktivigon laŭ la konservitaj agordoj",
    enableDraft: "Finu aŭ forĵetu la malneton antaŭ ol antaŭrigardi aktivigon.",
    prepare: "Prepari agordon",
    check: "Kontroli originan kvitancon",
    effect:
      "Agordita aŭskultado ne pruvas sanon de la supra servo. Unue aparte haltigu antaŭ redaktado.",
    access:
      "Nur altaj pordoj de 127.0.0.1. Aliaj lokaj procezoj povas aliri; tio ne estas aŭtentikigo laŭ OS-uzanto. Neniu LAN, publika aŭ IPv6-aŭskultado aŭ klienta aŭtentikigo.",
    tls: "Fiksa supra servo uzas kontrolitan TLS 1.2+ kaj h2. serverName estas nur por kontrolo, SNI kaj fiksa authority, ne DNS-solvado. Publika rootPEM influas nur ĉi tiun politikon, ne sisteman fidon. La servilo analizas atestilojn.",
    protocol:
      "Nekunpremitaj mesaĝoj aŭ gzip laŭ interkonsento. Neniu gRPC-Web, HTTP/1 Upgrade, transkodigo, aŭtomata health/reflection, reprovo aŭ senlima fluo. Strukturitaj erardetaloj grpc-status-details-bin ne estas plusendataj.",
    limits:
      "Defaŭlte 60 s, maksimume 300 s; samtempeco 8, maksimume 16. Mesaĝo 4 MiB; ĉiu direkto de RPC 16 MiB / 1024 mesaĝoj; kapoj kaj trailers po 8 KiB. Komuna tutmonda buĝeto 128 por konektoj kaj RPC; aktivigo ne garantias kapaciton. SDK-limoj pri nedeklaritaj trailers ne garantias kompletan detekton aŭ striktan RSS-izoladon.",
    recovery:
      "Senditaj RPC kaj partaj respondoj ne estas revokeblaj. Nuligo aŭ tempolimo povas malebligi finan staton. Elsaluto ne haltigas fonajn aŭskultilojn. Kongrueco kun malnova legilo validas nur por la precize testita versio.",
    history:
      "Publika historio nurlegebla; historia gRPC ne aplikeblas al ordinara redaktilo.",
    invalid:
      "Korektu la indikitan kampon: altaj lokaj pordoj, minuskla ASCII-atestilnomo kaj nur publika CERTIFICATE PEM (16 KiB / 8 blokoj).",
    blocked:
      "Aktuala rajtigita stato necesas. Alia malneto, aprobo aŭ nesolvita kvitanco blokas novan skribon.",
    unknown:
      "Rezulto nekonata. Nur kontrolu la originan kvitancon; neniam resendu.",
    success: "Agorda kvitanco sukcesis; tio ne pruvas sanon de la supra servo.",
    failed: "Agorda kvitanco malsukcesis.",
    details: "Publikaj protokolaj limoj",
    namedRoutes: "Envojigo laŭ servo",
    namedRouteHelp:
      "Aldoninte vojojn, donu la ĝustan Protobuf-nomon al la ĉefa servo. Nur listigitaj servoj estas plusendataj kaj ĉiu servilo havas propran TLS-kontrolon.",
    primaryService: "Nomo de la ĉefa servo",
    routeService: "Protobuf-servo",
    addRoute: "Aldoni servovojon",
    removeRoute: "Forigi ĉi tiun vojon",
    upstreamMode: "Supra retamplekso",
    upstreamLocal: "Nur sama maŝino",
    upstreamPrivate: "Eksplicita privata subreto",
    upstreamCIDR: "Aprobita IPv4-reto",
    upstreamScopeHelp:
      "Nur adresoj en privata /24 ĝis /32 kun kontrolita TLS. Ĉi tiu agordo ne ŝanĝas la aŭskultilon.",
    privateIngress: "Privata TLS-aliro por klientoj",
    ingressHost: "Klienta TLS-nomo kaj pordo",
    ingressSources: "Permesitaj klientaj CIDR-oj (po unu linie)",
    ingressHelp:
      "Uzu fiksan privatan IPv4-adreson. Antaŭ ŝalto aprobu atestilon ĉe HTTPS-aŭskultiloj. Neniu neĉifrita alternativo.",
    enabled: "Dezirata aktivigo",
    empty: "Neniu rajtigita agordo",
  },
};
export type GrpcMessageKey =
  | "title"
  | "new"
  | "edit"
  | "copy"
  | "copyHelp"
  | "editChanged"
  | "copyDiscard"
  | "stop"
  | "enable"
  | "enableDraft"
  | "prepare"
  | "check"
  | "effect"
  | "access"
  | "tls"
  | "protocol"
  | "limits"
  | "recovery"
  | "history"
  | "invalid"
  | "blocked"
  | "unknown"
  | "success"
  | "failed"
  | "details"
  | "namedRoutes"
  | "namedRouteHelp"
  | "primaryService"
  | "routeService"
  | "addRoute"
  | "removeRoute"
  | "upstreamMode"
  | "upstreamLocal"
  | "upstreamPrivate"
  | "upstreamCIDR"
  | "upstreamScopeHelp"
  | "privateIngress"
  | "ingressHost"
  | "ingressSources"
  | "ingressHelp"
  | "enabled"
  | "empty";
