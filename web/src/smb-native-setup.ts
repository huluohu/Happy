import type { Locale } from "./preferences.ts";

export function nativePort(value: string) {
  return (
    /^[1-9][0-9]{3,4}$/.test(value) &&
    Number(value) >= 1024 &&
    Number(value) <= 65535 &&
    String(Number(value)) === value
  );
}

// This renders a template only. Private paths and the actual deployment
// remain with the Linux operator and the native startup checks.
export function dedicatedTemplate(
  port: string,
  management: string,
  accounts = 1,
) {
  if (
    !Number.isInteger(accounts) ||
    accounts < 1 ||
    accounts > 3 ||
    !nativePort(port) ||
    !nativePort(management) ||
    port === management
  )
    return "";
  return JSON.stringify(
    {
      version: 1,
      directory: "<SMB_SHARE_DIR>",
      credentialFile: "<SMB_CREDENTIAL_INPUT>",
      ...(accounts === 1
        ? {}
        : {
            readerCredentialFiles: [
              "<SMB_READER_1_CREDENTIAL_INPUT>",
              "<SMB_READER_2_CREDENTIAL_INPUT>",
            ].slice(0, accounts - 1),
          }),
      port: Number(port),
      dedicatedAccountTransports: true,
    },
    null,
    2,
  );
}

type Copy = readonly [
  first: string,
  edit: string,
  impact: string,
  port: string,
  management: string,
  validation: string,
  generate: string,
  fresh: string,
  existing: string,
  check: string,
  verify: string,
  digest: string,
  confirm: string,
  restart: string,
  accounts: string,
  readers: string,
  migration: string,
  receipt: string,
  reviewCopy: string,
  confirmCopy: string,
];
export const smbSetup: Record<Locale, Copy> = {
  "zh-Hans": [
    "新建专属连接模板（仅限首次配置）",
    "现有配置改用专属连接",
    "每个账号必须单独建立 TCP 连接，才能只断开该账号。若客户端必须复用同一连接，请保留原模式。重启会断开所有旧连接，不会拆分共享连接。本次临时暂停也会失效，登录权限由启动配置决定。",
    "新 SMB 端口",
    "原生 HTTPS 管理端口",
    "请填写两个不同的端口（1024–65535）。",
    "生成专属连接配置",
    "仅供首次设置 Linux 本机只读共享，不要覆盖已有配置。请在本机将所有占位符换成共享目录和凭据文件的绝对路径。配置和凭据文件须归服务用户所有，权限 0600，置于共享目录和大喜数据目录之外。不要填入口令。 在同一个 Bash 终端中，将 SMB_PROFILE 设为新保存的配置文件的绝对路径，HAPPY_APP_DATA 设为原生部署的数据目录绝对路径，HAPPY_HTTPS_LISTEN 设为原生 HTTPS 管理监听地址（含端口）。",
    "先保存步骤。仅限配置所有者确认大喜已停服后，在 Linux 主机以原非 root 服务用户执行。SMB_PROFILE 保持为原 v1/v2 配置的绝对路径，REVIEWED_SHA256 使用先前单独保存的原摘要。保留原件和原摘要以便停服回退。",
    "尚未应用。在原生主机准备并审核最终配置，再用原部署参数离线检查。检查不启动服务，也不输出摘要：",
    "如需锁定启动配置，在可信终端另行计算这份文件的摘要。网页不读取或验证文件。请勿粘贴配置、路径或凭据。",
    "仅填审核时记录的 SHA-256（64 位小写十六进制）",
    "我已审核同一文件且专属检查通过，生成启动参数",
    "将这两个参数各用一次，保留原 HTTPS 参数。不要在启动时自动重算；内容变化须重新审核。摘要仅锁定配置，不锁定外部凭据或临时暂停。重启后重新登录并核实监听状态。",
    "只读账号总数",
    "每个账号使用不同的用户名和独立的凭据文件，分别连接到同一个 happy 共享。",
    "查看离线迁移步骤（不执行）",
    "只创建同目录下的新副本，不会应用。仅在命令成功并返回以下原文后，才检查副本。失败或结果不明时停止，不覆盖或重试：",
    "在本机核对副本的共享、权限和停用名单，将审核时另存的副本新摘要赋给 CANDIDATE_SHA256。用新版程序成对核对，仅在成功并返回下方完整回执后继续。网页不验证文件，勿粘贴路径或凭据。",
    "已确认停服并审核副本，显示供管理员手动启动的参数",
  ],
  "zh-Hant": [
    "建立專屬連線範本（僅限初次設定）",
    "現有設定改用專屬連線",
    "每個帳號須分別建立 TCP 連線，才能只中斷該帳號。用戶端若只能共用連線，請保留原模式。重新啟動會中斷所有舊連線，不會拆分共用連線。暫停也會失效，登入權限依啟動設定而定。",
    "新 SMB 連接埠",
    "原生 HTTPS 管理連接埠",
    "請輸入兩個不同的連接埠（1024–65535）。",
    "產生專屬連線設定",
    "僅供初次設定 Linux 本機唯讀共用，勿覆蓋既有設定。在本機將所有預留位置換成共用目錄及憑證檔的絕對路徑。設定與憑證檔須歸服務使用者所有，權限 0600，位於共用目錄和大喜資料目錄之外。勿輸入密碼。 在同一個 Bash 終端中，將 SMB_PROFILE 設為新儲存的設定檔絕對路徑，HAPPY_APP_DATA 設為原生部署的資料目錄絕對路徑，HAPPY_HTTPS_LISTEN 設為原生 HTTPS 管理監聽位址（含連接埠）。",
    "請先儲存步驟。僅限設定擁有者確認大喜已停機後，在 Linux 主機以原非 root 服務使用者執行。SMB_PROFILE 保持原 v1/v2 設定的絕對路徑，REVIEWED_SHA256 使用先前另存的原摘要。保留原檔和摘要，以便停機還原。",
    "尚未套用。在原生主機準備並審核最終設定，再用原部署參數離線檢查。檢查不啟動服務，也不輸出摘要：",
    "如需鎖定啟動設定，請在可信終端另算此檔摘要。網頁不讀取或驗證檔案，請勿貼入設定、路徑或憑證。",
    "僅填審核時記錄的 SHA-256（64 位小寫十六進位）",
    "我已審核同一檔案且專屬檢查通過，產生啟動參數",
    "兩個參數各用一次，保留原 HTTPS 參數。勿於啟動時重算；內容異動須再審。摘要只鎖定設定，不鎖定外部憑證或暫停。重新啟動後登入查驗監聽狀態。",
    "唯讀帳號總數",
    "每個帳號使用不同的使用者名稱及獨立的憑證檔，分別連線至同一個 happy 共用。",
    "查看離線移轉步驟（不執行）",
    "只在同一目錄建立新副本，不會套用。僅於命令成功並傳回下列原文後才檢查副本。失敗或結果不明時停止，勿覆寫或重試：",
    "在本機核對副本的共用、權限和停用名單，將審核時另存的副本新摘要指定給 CANDIDATE_SHA256。用新版程式成對核對，僅在成功並傳回下方完整回執後繼續。網頁不驗證檔案，勿貼上路徑或憑據。",
    "已確認停機並審核副本，顯示供管理員手動啟動的參數",
  ],
  "lzh-Hant": [
    "初設專線之範",
    "舊制改用專線",
    "一戶一 TCP 線，乃可獨斷其戶。若必共線，宜仍其舊。重啟則舊連俱斷，非析共線也。暫止亦除，依啟時之制。",
    "新 SMB 埠",
    "原 HTTPS 管理埠",
    "兩埠須異，限 1024–65535。",
    "製專線之式",
    "惟供 Linux 本機初設唯讀共享，勿覆舊制。於本機以共享目錄及憑據檔絕對徑代諸標。設定及憑據各檔歸服務者，權 0600，置共享及大喜資料目錄之外。勿書密語。 於同一 Bash 中，以新存設定檔之絕對徑置 SMB_PROFILE，以原生部署資料目錄之絕對徑置 HAPPY_APP_DATA，以原 HTTPS 管理所聽之址（含埠）置 HAPPY_HTTPS_LISTEN。",
    "先錄其法。惟檔主得行，必先驗大喜已停，於 Linux 以原役戶（非 root）行之。SMB_PROFILE 仍指 v1/v2 原檔全徑，REVIEWED_SHA256 用前審別存之原摘要。原檔及摘要勿棄，停機乃可復舊。",
    "尚未施行。於本機審定其檔，以原參數離線驗之。不啟服，亦不出摘要：",
    "欲鎖啟用之檔，別於可信終端取其摘要。此頁不讀不驗其檔。勿貼私檔、路徑、憑據。",
    "惟填審時所錄 SHA-256（六十四位小寫十六進數）",
    "此檔已審，專線之驗已過，製啟用參數",
    "二項各用一次，兼舊 HTTPS 參數。勿於啟時重算，改檔必再審。惟鎖其檔，外憑與暫停不在其內。重啟後復入驗監聽。",
    "唯讀戶數",
    "各戶異名，憑據各存一檔，分途連於同一 happy 共享。",
    "覽離線遷移之法（不執行）",
    "惟於同目別立副本，尚未施行。命令既成且所得如下，方可驗副本。若敗若疑，即止，勿覆勿重試：",
    "就本機審副本之共用、權限及停用名冊，以審時別存之新摘要置 CANDIDATE_SHA256。用新版合驗二檔，必成且得下列全文乃續。網頁不驗檔，勿貼路徑或憑據。",
    "已驗停機並審副本，示管理者親啟所需參數",
  ],
  en: [
    "New dedicated template (first setup only)",
    "Use dedicated connections in an existing profile",
    "Each account needs its own TCP connection for independent disconnects. Keep the current mode if your client must share one connection. Restarting closes all old connections; it does not split them. Temporary pauses end and the startup profile controls sign-in.",
    "New SMB port",
    "Native HTTPS management port",
    "Enter two different ports from 1024 to 65535.",
    "Generate dedicated settings",
    "First-time, read-only Linux loopback share only. Never replace an existing profile. On the host, replace all placeholders with absolute paths to the share directory and credential files. Keep the profile and credential files outside the share and Happy data, owned by the service user with mode 0600. Do not enter a password. In the same Bash session, set SMB_PROFILE to the absolute path of the newly saved profile, HAPPY_APP_DATA to the absolute path of the existing native data directory, and HAPPY_HTTPS_LISTEN to the native HTTPS management listen address (including its port).",
    "Save these steps first. Only the profile owner should proceed, as the original non-root Linux service user, after confirming Happy is stopped. Keep SMB_PROFILE set to the original absolute v1/v2 path and REVIEWED_SHA256 to its previously saved digest. Retain both for rollback while stopped.",
    "Not applied. Review the final file on the native host. Check it offline with your deployment settings. This neither starts a service nor prints a digest:",
    "Optional startup pin: hash the same file separately in a trusted terminal. The browser cannot read or verify it. Do not paste configuration, paths or credentials.",
    "Only the SHA-256 recorded at review (64 lowercase hex digits)",
    "I reviewed this file and it passed the dedicated check. Generate startup arguments.",
    "Use each argument once alongside your HTTPS settings. Never recompute at startup. Review edits again. Only the profile is pinned, not external credentials or temporary pauses. Sign in after restart and check listener status.",
    "Read-only accounts",
    "Use a distinct username and credential file for each account. Connect each account separately to the same happy share.",
    "Show offline migration steps only",
    "This creates a sibling copy without applying it. Check the copy only if the command succeeds with this exact receipt. On failure or uncertainty, stop. Do not overwrite or retry:",
    "Review the copy’s shares, permissions and suspended accounts locally. Set CANDIDATE_SHA256 to the new digest saved at review. Check both files with the new binary. Continue only on success with the exact response below. This page cannot verify files. Never paste paths or credentials.",
    "I confirmed shutdown and reviewed the copy. Show manual startup arguments",
  ],
  fr: [
    "Modèle dédié (première configuration)",
    "Connexions dédiées pour un profil existant",
    "Une connexion TCP par compte permet de déconnecter ce seul compte. Si le client exige une connexion commune, gardez le mode actuel. Le redémarrage ferme toutes les anciennes connexions sans les séparer. Les suspensions temporaires prennent fin et le profil de démarrage régit les accès.",
    "Nouveau port SMB",
    "Port HTTPS natif de gestion",
    "Deux ports distincts de 1024 à 65535.",
    "Générer les paramètres dédiés",
    "Premier partage Linux local en lecture seule. Ne remplacez pas de profil existant. Sur l’hôte, indiquez les chemins absolus du dossier partagé et des fichiers d’identifiants à la place de tous les marqueurs. Profil et identifiants doivent appartenir au compte du service, en mode 0600, hors du partage et des données Happy. Aucun mot de passe ici. Dans la même session Bash, définissez SMB_PROFILE sur le chemin absolu du profil que vous venez d’enregistrer, HAPPY_APP_DATA sur le chemin absolu du dossier de données natif existant et HAPPY_HTTPS_LISTEN sur l’adresse d’écoute HTTPS de gestion (port inclus).",
    "Enregistrez les étapes. Seul le propriétaire du profil doit agir après avoir confirmé l’arrêt de Happy, avec le compte Linux du service, hors root. Gardez dans SMB_PROFILE le chemin absolu du profil v1/v2 d’origine et dans REVIEWED_SHA256 son empreinte déjà conservée. Gardez les deux pour revenir en arrière à l’arrêt.",
    "Non appliqué. Relisez le fichier définitif sur l’hôte natif et vérifiez-le hors ligne avec vos paramètres. Ce contrôle ne démarre rien et ne fournit pas d’empreinte :",
    "Pour verrouiller le démarrage, calculez séparément l’empreinte du même fichier dans un terminal de confiance. Le navigateur ne le lit ni ne le vérifie. Ne collez ni configuration, ni chemin, ni identifiant.",
    "Uniquement le SHA-256 relevé lors de la revue (64 chiffres hexadécimaux minuscules)",
    "J’ai relu ce fichier et le contrôle dédié a réussi. Générer les arguments.",
    "Utilisez chaque argument une seule fois avec vos paramètres HTTPS. Ne recalculez pas au démarrage. Revérifiez toute modification. Seul le profil est verrouillé, pas les identifiants externes ni les suspensions temporaires. Après redémarrage, reconnectez-vous et vérifiez l’écoute.",
    "Nombre de comptes en lecture seule",
    "Utilisez un nom d’utilisateur et un fichier d’identifiants distincts par compte. Connectez chaque compte séparément au même partage happy.",
    "Afficher les étapes hors ligne sans les exécuter",
    "La commande crée une copie dans le même dossier sans l’activer. Vérifiez la copie seulement si la commande réussit avec ce reçu exact. En cas d’échec ou de doute, arrêtez-vous, sans écraser ni réessayer :",
    "Vérifiez localement les partages, les droits et les comptes suspendus de la copie. Affectez à CANDIDATE_SHA256 la nouvelle empreinte conservée lors de la revue. Vérifiez les deux fichiers avec la nouvelle version. Continuez uniquement en cas de succès avec la réponse exacte ci-dessous. Cette page ne vérifie pas les fichiers. Ne collez ni chemin ni identifiants.",
    "Arrêt confirmé et copie vérifiée : afficher les paramètres du démarrage manuel",
  ],
  eo: [
    "Nova dediĉita ŝablono (nur unua agordo)",
    "Dediĉitaj konektoj por ekzistanta profilo",
    "Ĉiu konto bezonas apartan TCP-konekton por sendependa malkonekto. Se la kliento devas kundividi unu konekton, konservu la nunan reĝimon. Rekomenco fermas ĉiujn malnovajn konektojn sen dividi ilin. Provizoraj paŭzoj finiĝas kaj la starta profilo regas la ensalutojn.",
    "Nova SMB-pordo",
    "Denaska mastruma HTTPS-pordo",
    "Enigu du malsamajn pordojn de 1024 ĝis 65535.",
    "Generi dediĉitajn agordojn",
    "Nur por la unua loka nurlega Linuksa komunaĵo. Ne anstataŭigu ekzistantan profilon. En la gastiganto anstataŭigu ĉiujn markilojn per absolutaj vojoj al la komuna dosierujo kaj la atestilaj dosieroj. Konservu la profilon kaj atestilojn ekster la komunaĵo kaj datumoj de Happy, posedataj de la serva uzanto kun reĝimo 0600. Neniu pasvorto ĉi tie. En la sama Bash-seanco agordu SMB_PROFILE al la absoluta vojo de la ĵus konservita profilo, HAPPY_APP_DATA al la absoluta vojo de la ekzistanta denaska datumdosierujo, kaj HAPPY_HTTPS_LISTEN al la denaska administra HTTPS-aŭskultadreso (kun pordo).",
    "Konservu la paŝojn. Nur la posedanto de la profilo daŭrigu post konfirmo, ke Happy haltis. Uzu la originan Linuksan servokonton, ne root. Lasu en SMB_PROFILE la absolutan vojon al la origina v1/v2 profilo kaj en REVIEWED_SHA256 ĝian antaŭe konservitan haketon. Konservu ambaŭ por restarigo dum halto.",
    "Ne aplikita. Reviziu la finan dosieron en la denaska gastiganto kaj kontrolu ĝin eksterrete per la instalaj agordoj. La kontrolo nek startas servon nek eldonas haketaĵon:",
    "Por fiksi la startan profilon, aparte kalkulu la haketaĵon de la sama dosiero en fidata terminalo. La retumilo ne legas aŭ kontrolas ĝin. Ne algluu agordojn, vojojn aŭ identigilojn.",
    "Nur la reviziita SHA-256 (64 minusklaj deksesumaj ciferoj)",
    "Mi reviziis tiun dosieron kaj ĝi trapasis la dediĉitan kontrolon. Generi argumentojn.",
    "Uzu ĉiun argumenton unufoje kun la HTTPS-agordoj. Ne rekalkulu ĉe starto. Reviziu denove post ŝanĝoj. Nur la profilo estas fiksita, ne eksteraj atestiloj aŭ provizoraj paŭzoj. Post rekomenco reensalutu kaj kontrolu la aŭskultadon.",
    "Nombro de nurlegaj kontoj",
    "Uzu apartajn uzantnomon kaj atestilan dosieron por ĉiu konto. Konektu ĉiun konton aparte al la sama komunaĵo happy.",
    "Montri la paŝojn eksterrete sen plenumi ilin",
    "La komando kreas kopion en la sama dosierujo sen aktivigi ĝin. Kontrolu la kopion nur post sukceso kun ĉi tiu preciza respondo. Se la rezulto estas malsukcesa aŭ necerta, haltu. Ne superskribu aŭ reprovu:",
    "Loke kontrolu la kunhavojn, permesojn kaj suspenditajn kontojn de la kopio. Agordu CANDIDATE_SHA256 al la nova haketo konservita dum la kontrolo. Kontrolu ambaŭ dosierojn per la nova versio. Daŭrigu nur post sukceso kun la preciza suba respondo. La paĝo ne kontrolas dosierojn. Ne algluu vojojn aŭ akreditaĵojn.",
    "Mi konfirmis la halton kaj kontrolis la kopion. Montri argumentojn por mana starto",
  ],
};

type ListenerCheck = {
  encrypted: string;
  encryptedLocal: string;
  policy: string;
  port: string;
  title: string;
  action: string;
  limit: string;
  match: string;
  offline: string;
  address: string;
  shares: string;
  dedicated: string;
};
export const smbListenerCheck: Record<Locale, ListenerCheck> = {
  "zh-Hans": {
    port: "预期的 SMB 端口",
    encryptedLocal: "报告的是本机强制加密监听，不是此模板对应的监听配置。",
    encrypted: "报告的是加密局域网监听，不是预期的本机监听 {address}。",
    policy: "主共享、只读或强制签名与模板不符。",
    title: "重启后核对新建的本机只读模板",
    action: "按预期端口核对一次",
    limit:
      "只对照 Happy 报告的监听信息，不连接共享，也不验证配置文件、账号或访问权限。",
    match:
      "报告与模板的监听条件相符：{address}，仅 happy，只读、强制签名、账号独立连接。",
    offline: "未报告正在监听的 SMB 服务。",
    address: "监听地址不符，预期为 {address}。",
    shares: "模板只有 happy，实际还报告了额外共享或可写工作区。",
    dedicated: "未报告账号独立连接，不能确认已切换。",
  },
  "zh-Hant": {
    port: "預期的 SMB 連接埠",
    encryptedLocal: "回報的是本機強制加密監聽，並非此範本對應的監聽設定。",
    encrypted: "回報的是加密區域網路監聽，並非預期的本機監聽 {address}。",
    policy: "主要共用資料夾、唯讀或強制簽署與範本不符。",
    title: "重新啟動後核對新建的本機唯讀範本",
    action: "依預期連接埠核對一次",
    limit:
      "只核對 Happy 回報的監聽資訊，不連線至共用資料夾，也不驗證設定檔、帳號或存取權限。",
    match:
      "回報符合範本的監聽條件：{address}，僅 happy，唯讀、強制簽署、帳號獨立連線。",
    offline: "未回報監聽中的 SMB 服務。",
    address: "監聽位址不符，預期為 {address}。",
    shares: "範本只有 happy，實際還回報了額外共用資料夾或可寫入工作區。",
    dedicated: "未回報帳號獨立連線，無法確認已切換。",
  },
  "lzh-Hant": {
    port: "所期 SMB 埠",
    encryptedLocal: "所報乃本機必加密之聽，與此式異。",
    encrypted: "所報乃內網加密之聽，非所期本機 {address}。",
    policy: "主共享處、唯讀或必署之制與式異。",
    title: "重啟後，核本機新立唯讀之式",
    action: "依所期埠核一次",
    limit: "惟核 Happy 所報，不連共享處，亦不驗設定檔、帳戶及其權。",
    match: "所報合式：{address}，惟 happy，唯讀、必署、各戶分連。",
    offline: "未報 SMB 方聽。",
    address: "所聽異，所期乃 {address}。",
    shares: "式惟 happy，今另報共享處或可寫之區。",
    dedicated: "未報各戶分連，未可言已易。",
  },
  en: {
    port: "Expected SMB port",
    encryptedLocal:
      "A local listener requiring encryption was reported. It does not match this template.",
    encrypted:
      "An encrypted LAN listener was reported instead of the expected local {address}.",
    policy:
      "The primary share, read-only mode or signing requirement differs from the template.",
    title: "Check the new local read-only template after restart",
    action: "Check once against the expected port",
    limit:
      "Compares only what Happy reports. It does not connect to the share or verify the profile, accounts or access.",
    match:
      "Reported listener matches the template: {address}, happy only, read-only, signing required, separate connections per account.",
    offline: "No listening SMB service reported.",
    address: "Different listener address. Expected {address}.",
    shares:
      "The template has only happy. Another share or a writable workspace was reported.",
    dedicated:
      "Separate connections per account were not reported. The switch is unconfirmed.",
  },
  fr: {
    port: "Port SMB attendu",
    encryptedLocal:
      "Une écoute locale avec chiffrement obligatoire est signalée. Elle ne correspond pas à ce modèle.",
    encrypted:
      "Une écoute chiffrée sur le réseau local est signalée au lieu de la boucle locale {address}.",
    policy:
      "Le partage principal, la lecture seule ou la signature requise diffère du modèle.",
    title:
      "Vérifier le nouveau modèle local en lecture seule après redémarrage",
    action: "Vérifier une fois le port attendu",
    limit:
      "Compare uniquement les informations de Happy, sans connexion au partage ni vérification du profil, des comptes ou des accès.",
    match:
      "Écoute conforme au modèle déclaré : {address}, happy uniquement, lecture seule, signature requise et connexions distinctes par compte.",
    offline: "Aucun service SMB en écoute signalé.",
    address: "Adresse d’écoute différente. Adresse attendue : {address}.",
    shares:
      "Le modèle ne prévoit que happy. Un autre partage ou un espace accessible en écriture est signalé.",
    dedicated:
      "Connexions distinctes par compte non signalées. Changement non confirmé.",
  },
  eo: {
    port: "Atendata SMB-pordo",
    encryptedLocal:
      "Raportiĝis loka aŭskultado kun deviga ĉifrado. Ĝi ne kongruas kun ĉi tiu ŝablono.",
    encrypted:
      "Raportiĝis ĉifrita aŭskultado en la loka reto anstataŭ la atendata loka adreso {address}.",
    policy:
      "La ĉefa komunaĵo, nurlega reĝimo aŭ deviga subskribo diferencas de la ŝablono.",
    title: "Kontroli la novan lokan nurlegan ŝablonon post restartigo",
    action: "Kontroli unufoje laŭ la atendata pordo",
    limit:
      "Komparu nur la raporton de Happy, sen konekti al la komunaĵo aŭ kontroli la profilon, kontojn aŭ alirrajtojn.",
    match:
      "Raportita aŭskultado kongruas kun la ŝablono: {address}, nur happy, nurlega, subskribo deviga, apartaj konektoj por ĉiu konto.",
    offline: "Neniu aŭskultanta SMB-servo raportita.",
    address: "Malsama aŭskulta adreso. Atendata: {address}.",
    shares:
      "La ŝablono enhavas nur happy. La raporto montras alian komunaĵon aŭ skribeblan laborspacon.",
    dedicated:
      "Apartaj konektoj por ĉiu konto ne estas raportitaj. Ŝanĝo ne konfirmita.",
  },
};

export const smbCandidateCopy: Record<Locale, readonly [string, string]> = {
  "zh-Hans": [
    "新副本文件名前缀",
    "执行前，先选原目录中不存在且与原件不同的名称。前缀用 1–64 个英文字母、数字、_ 或 -，以字母或数字开头。网页不能检查文件是否存在；若已执行但结果不明，停止并核对，勿换名重试。",
  ],
  "zh-Hant": [
    "新副本檔名前綴",
    "執行前，先選原目錄中不存在且與原檔不同的名稱。前綴用 1–64 個英文字母、數字、_ 或 -，以字母或數字開頭。網頁無法檢查檔案是否存在；若執行結果不明，請停止並核對，勿換名重試。",
  ],
  "lzh-Hant": [
    "副本名前綴",
    "行前，取同目中未有且異於原檔之名。前綴一至六十四位，用英文字母、數、_ 或 -，首用字母或數。此頁不察檔之有無；既行而所成未明，當止而核之，勿更名重試。",
  ],
  en: [
    "New copy filename prefix",
    "Before running, choose an unused name in the original directory, different from the source. Use 1–64 ASCII letters, digits, _ or -, starting with a letter or digit. This page cannot check files. If a previous result is uncertain, stop and inspect it. Do not retry under a different name.",
  ],
  fr: [
    "Préfixe du nom de la nouvelle copie",
    "Avant de commencer, choisissez un nom libre dans le dossier d’origine, distinct de la source. Utilisez 1 à 64 lettres ASCII, chiffres, _ ou -, en commençant par une lettre ou un chiffre. Cette page ne vérifie pas les fichiers. Si le résultat est incertain, arrêtez-vous et vérifiez-le sans réessayer sous un autre nom.",
  ],
  eo: [
    "Prefikso de la nomo de la nova kopio",
    "Antaŭ ol komenci, elektu neuzatan nomon en la origina dosierujo, malsaman ol la fonto. Uzu 1–64 Askiajn literojn, ciferojn, _ aŭ -, komencante per litero aŭ cifero. Ĉi tiu paĝo ne kontrolas dosierojn. Se la rezulto estas necerta, haltu kaj kontrolu ĝin. Ne reprovu per alia nomo.",
  ],
};

export const smbOfflinePin: Record<Locale, string> = {
  "zh-Hans":
    "停服前另存下面的 Bash 片段。停服后，只有创建副本成功、收到上述回执并独立审核副本和权限后，才在原终端运行。依次输入审核时记录的副本新摘要和 REVIEWED。复查通过后只显示两个参数，不启动服务。手动替换原参数，保留 HTTPS 设置；没有输出就停止。",
  "zh-Hant":
    "停服前另存以下 Bash 片段。停服後，僅在建立副本成功、收到上述回執且獨立審核副本及權限後，才於原終端執行。依序輸入審核時記錄的副本新摘要及 REVIEWED。複查通過只顯示兩個參數，不啟動服務。手動替換舊參數，保留 HTTPS 設定；無輸出即停止。",
  "lzh-Hant":
    "停服前另存下列 Bash 文。既停，得副本及上列憑據，親驗其文與權限，始於原終端行之。依次輸入審時所記副本新摘要及 REVIEWED。複核無誤，僅示二參，不啟服務。手易舊參，守原 HTTPS 設定；無所示則止。",
  en: "Save this Bash snippet before shutdown. Once stopped, run it in the same terminal only after staging succeeds with the receipt above and you independently review the copy and permissions. Enter the new digest saved during review, then REVIEWED. It rechecks and prints two arguments only, never starts Happy. Replace the old arguments manually and keep HTTPS settings. Stop if no arguments appear.",
  fr: "Enregistrez ce bloc Bash avant l’arrêt. Service arrêté, ne l’exécutez dans le même terminal qu’après création réussie, reçu ci-dessus et vérification indépendante de la copie et des droits. Saisissez la nouvelle empreinte notée lors de la vérification, puis REVIEWED. Après contrôle, seuls deux arguments sont affichés, sans démarrage. Remplacez manuellement les anciens et gardez HTTPS. Sans arguments, arrêtez-vous.",
  eo: "Konservu ĉi tiun Bash-fragmenton antaŭ haltigo. Post halto rulu ĝin en la sama terminalo nur post sukcesa kreado, la supra kvitanco kaj sendependa kontrolo de la kopio kaj rajtoj. Enigu la novan haketon notitan dum kontrolo, poste REVIEWED. Ĝi rekontrolas kaj montras nur du argumentojn sen startigo. Mane anstataŭigu la malnovajn kaj konservu HTTPS. Se mankas argumentoj, haltu.",
};

export const smbBinaryHelp: Record<Locale, string> = {
  "zh-Hans":
    "仅限手动启动的 Linux 版，不适用于托管的 happy.service。先核验便携包或原生程序，在同一 Bash 终端把 HAPPY_BIN 设为该程序的绝对路径（非软链接）。检查和重启均用同一份程序，网页不验证本机程序。",
  "zh-Hant":
    "僅限手動啟動的 Linux 版，不適用於託管的 happy.service。先核驗可攜包或原生程式，在同一 Bash 終端將 HAPPY_BIN 設為該程式的絕對路徑（非符號連結）。檢查和重新啟動須用同一程式，網頁不驗證本機程式。",
  "lzh-Hant":
    "惟 Linux 手啟者可用，託管之 happy.service 不可。先驗便攜包或本機程式，於同一 Bash 中置 HAPPY_BIN 為其絕對路徑，勿用符號連結。核驗、重啟皆用此本，網頁不驗本機程式。",
  en: "For manual Linux launches only, not managed happy.service. Verify the portable archive or native binary first. In one Bash session, set HAPPY_BIN to the executable’s absolute path (not a symlink). Use that same binary for checks and restart. This page cannot verify local binaries.",
  fr: "Lancement Linux manuel uniquement, hors service géré happy.service. Vérifiez l’archive portable ou le binaire natif. Dans une même session Bash, définissez HAPPY_BIN sur le chemin absolu de l’exécutable (sans lien symbolique). Utilisez le même binaire pour les contrôles et le redémarrage. La page ne vérifie pas le binaire local.",
  eo: "Nur por mana lanĉo en Linukso, ne por administrata happy.service. Kontrolu la porteblan arkivon aŭ la plenumeblan dosieron. En unu seanco de Bash agordu HAPPY_BIN al la absoluta vojo de tiu dosiero (ne simbola ligilo). Uzu ĝin por kontroloj kaj relanĉo. La paĝo ne kontrolas lokajn programojn.",
};
