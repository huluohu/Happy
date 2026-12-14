import type { Locale } from "./preferences.ts";

function nativePort(value: string) {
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
    "仅供首次设置 Linux 本机只读共享，不要覆盖已有配置。请在本机将所有占位符换成共享目录和凭据文件的绝对路径。配置和凭据文件须归服务用户所有，权限 0600，置于共享目录和大喜数据目录之外。不要填入口令。",
    "仅在原 v1/v2 私有配置的顶层添加此字段，按需加逗号；已有该字段时不要重复添加。保留全部共享、权限和停用账号。恢复默认模式时删除此字段，不填 false。",
    "尚未应用。在原生主机准备并审核最终配置，再用原部署参数离线检查。检查不启动服务，也不输出摘要：",
    "如需锁定启动配置，在可信终端另行计算这份文件的摘要。网页不读取或验证文件。请勿粘贴配置、路径或凭据。",
    "仅填审核时记录的 SHA-256（64 位小写十六进制）",
    "我已审核同一文件且专属检查通过，生成启动参数",
    "将这两个参数各用一次，保留原 HTTPS 参数。不要在启动时自动重算；内容变化须重新审核。摘要仅锁定配置，不锁定外部凭据或临时暂停。重启后重新登录并核实监听状态。",
    "只读账号总数",
    "每个账号使用不同的用户名和独立的凭据文件，分别连接到同一个 happy 共享。",
  ],
  "zh-Hant": [
    "建立專屬連線範本（僅限初次設定）",
    "現有設定改用專屬連線",
    "每個帳號須分別建立 TCP 連線，才能只中斷該帳號。用戶端若只能共用連線，請保留原模式。重新啟動會中斷所有舊連線，不會拆分共用連線。暫停也會失效，登入權限依啟動設定而定。",
    "新 SMB 連接埠",
    "原生 HTTPS 管理連接埠",
    "請輸入兩個不同的連接埠（1024–65535）。",
    "產生專屬連線設定",
    "僅供初次設定 Linux 本機唯讀共用，勿覆蓋既有設定。在本機將所有預留位置換成共用目錄及憑證檔的絕對路徑。設定與憑證檔須歸服務使用者所有，權限 0600，位於共用目錄和大喜資料目錄之外。勿輸入密碼。",
    "僅在原 v1/v2 私有設定頂層加入此欄位，按需加逗號，已有時勿重複。保留共用、權限及停用帳號。恢復預設請刪除此欄位，勿填 false。",
    "尚未套用。在原生主機準備並審核最終設定，再用原部署參數離線檢查。檢查不啟動服務，也不輸出摘要：",
    "如需鎖定啟動設定，請在可信終端另算此檔摘要。網頁不讀取或驗證檔案，請勿貼入設定、路徑或憑證。",
    "僅填審核時記錄的 SHA-256（64 位小寫十六進位）",
    "我已審核同一檔案且專屬檢查通過，產生啟動參數",
    "兩個參數各用一次，保留原 HTTPS 參數。勿於啟動時重算；內容異動須再審。摘要只鎖定設定，不鎖定外部憑證或暫停。重新啟動後登入查驗監聽狀態。",
    "唯讀帳號總數",
    "每個帳號使用不同的使用者名稱及獨立的憑證檔，分別連線至同一個 happy 共用。",
  ],
  "lzh-Hant": [
    "初設專線之範",
    "舊制改用專線",
    "一戶一 TCP 線，乃可獨斷其戶。若必共線，宜仍其舊。重啟則舊連俱斷，非析共線也。暫止亦除，依啟時之制。",
    "新 SMB 埠",
    "原 HTTPS 管理埠",
    "兩埠須異，限 1024–65535。",
    "製專線之式",
    "惟供 Linux 本機初設唯讀共享，勿覆舊制。於本機以共享目錄及憑據檔絕對徑代諸標。設定及憑據各檔歸服務者，權 0600，置共享及大喜資料目錄之外。勿書密語。",
    "於舊 v1/v2 私檔最外層增此項，酌加逗點，勿重列。共享、權限、停戶悉仍其舊。還原則刪此項，勿填 false。",
    "尚未施行。於本機審定其檔，以原參數離線驗之。不啟服，亦不出摘要：",
    "欲鎖啟用之檔，別於可信終端取其摘要。此頁不讀不驗其檔。勿貼私檔、路徑、憑據。",
    "惟填審時所錄 SHA-256（六十四位小寫十六進數）",
    "此檔已審，專線之驗已過，製啟用參數",
    "二項各用一次，兼舊 HTTPS 參數。勿於啟時重算，改檔必再審。惟鎖其檔，外憑與暫停不在其內。重啟後復入驗監聽。",
    "唯讀戶數",
    "各戶異名，憑據各存一檔，分途連於同一 happy 共享。",
  ],
  en: [
    "New dedicated template (first setup only)",
    "Use dedicated connections in an existing profile",
    "Each account needs its own TCP connection for independent disconnects. Keep the current mode if your client must share one connection. Restarting closes all old connections; it does not split them. Temporary pauses end and the startup profile controls sign-in.",
    "New SMB port",
    "Native HTTPS management port",
    "Enter two different ports from 1024 to 65535.",
    "Generate dedicated settings",
    "First-time, read-only Linux loopback share only. Never replace an existing profile. On the host, replace all placeholders with absolute paths to the share directory and credential files. Keep the profile and credential files outside the share and Happy data, owned by the service user with mode 0600. Do not enter a password.",
    "Add only this top-level field to the private v1/v2 profile, with a comma as needed. Never duplicate it. Keep all shares, permissions and suspended accounts. Remove the field to revert; do not set false.",
    "Not applied. Review the final file on the native host. Check it offline with your deployment settings. This neither starts a service nor prints a digest:",
    "Optional startup pin: hash the same file separately in a trusted terminal. The browser cannot read or verify it. Do not paste configuration, paths or credentials.",
    "Only the SHA-256 recorded at review (64 lowercase hex digits)",
    "I reviewed this file and it passed the dedicated check. Generate startup arguments.",
    "Use each argument once alongside your HTTPS settings. Never recompute at startup. Review edits again. Only the profile is pinned, not external credentials or temporary pauses. Sign in after restart and check listener status.",
    "Read-only accounts",
    "Use a distinct username and credential file for each account. Connect each account separately to the same happy share.",
  ],
  fr: [
    "Modèle dédié (première configuration)",
    "Connexions dédiées pour un profil existant",
    "Une connexion TCP par compte permet de déconnecter ce seul compte. Si le client exige une connexion commune, gardez le mode actuel. Le redémarrage ferme toutes les anciennes connexions sans les séparer. Les suspensions temporaires prennent fin et le profil de démarrage régit les accès.",
    "Nouveau port SMB",
    "Port HTTPS natif de gestion",
    "Deux ports distincts de 1024 à 65535.",
    "Générer les paramètres dédiés",
    "Premier partage Linux local en lecture seule. Ne remplacez pas de profil existant. Sur l’hôte, indiquez les chemins absolus du dossier partagé et des fichiers d’identifiants à la place de tous les marqueurs. Profil et identifiants doivent appartenir au compte du service, en mode 0600, hors du partage et des données Happy. Aucun mot de passe ici.",
    "Ajoutez uniquement ce champ à la racine du profil privé v1/v2, avec une virgule si nécessaire. Pas de doublon. Conservez les partages, droits et comptes suspendus. Supprimez le champ pour revenir au mode initial, sans écrire false.",
    "Non appliqué. Relisez le fichier définitif sur l’hôte natif et vérifiez-le hors ligne avec vos paramètres. Ce contrôle ne démarre rien et ne fournit pas d’empreinte :",
    "Pour verrouiller le démarrage, calculez séparément l’empreinte du même fichier dans un terminal de confiance. Le navigateur ne le lit ni ne le vérifie. Ne collez ni configuration, ni chemin, ni identifiant.",
    "Uniquement le SHA-256 relevé lors de la revue (64 chiffres hexadécimaux minuscules)",
    "J’ai relu ce fichier et le contrôle dédié a réussi. Générer les arguments.",
    "Utilisez chaque argument une seule fois avec vos paramètres HTTPS. Ne recalculez pas au démarrage. Revérifiez toute modification. Seul le profil est verrouillé, pas les identifiants externes ni les suspensions temporaires. Après redémarrage, reconnectez-vous et vérifiez l’écoute.",
    "Nombre de comptes en lecture seule",
    "Utilisez un nom d’utilisateur et un fichier d’identifiants distincts par compte. Connectez chaque compte séparément au même partage happy.",
  ],
  eo: [
    "Nova dediĉita ŝablono (nur unua agordo)",
    "Dediĉitaj konektoj por ekzistanta profilo",
    "Ĉiu konto bezonas apartan TCP-konekton por sendependa malkonekto. Se la kliento devas kundividi unu konekton, konservu la nunan reĝimon. Rekomenco fermas ĉiujn malnovajn konektojn sen dividi ilin. Provizoraj paŭzoj finiĝas kaj la starta profilo regas la ensalutojn.",
    "Nova SMB-pordo",
    "Denaska mastruma HTTPS-pordo",
    "Enigu du malsamajn pordojn de 1024 ĝis 65535.",
    "Generi dediĉitajn agordojn",
    "Nur por la unua loka nurlega Linuksa komunaĵo. Ne anstataŭigu ekzistantan profilon. En la gastiganto anstataŭigu ĉiujn markilojn per absolutaj vojoj al la komuna dosierujo kaj la atestilaj dosieroj. Konservu la profilon kaj atestilojn ekster la komunaĵo kaj datumoj de Happy, posedataj de la serva uzanto kun reĝimo 0600. Neniu pasvorto ĉi tie.",
    "Aldonu nur ĉi tiun supran kampon al la privata v1/v2 profilo, kun komo laŭbezone. Ne duobligu ĝin. Konservu komunaĵojn, permesojn kaj paŭzigitajn kontojn. Por reveni forigu la kampon; ne uzu false.",
    "Ne aplikita. Reviziu la finan dosieron en la denaska gastiganto kaj kontrolu ĝin eksterrete per la instalaj agordoj. La kontrolo nek startas servon nek eldonas haketaĵon:",
    "Por fiksi la startan profilon, aparte kalkulu la haketaĵon de la sama dosiero en fidata terminalo. La retumilo ne legas aŭ kontrolas ĝin. Ne algluu agordojn, vojojn aŭ identigilojn.",
    "Nur la reviziita SHA-256 (64 minusklaj deksesumaj ciferoj)",
    "Mi reviziis tiun dosieron kaj ĝi trapasis la dediĉitan kontrolon. Generi argumentojn.",
    "Uzu ĉiun argumenton unufoje kun la HTTPS-agordoj. Ne rekalkulu ĉe starto. Reviziu denove post ŝanĝoj. Nur la profilo estas fiksita, ne eksteraj atestiloj aŭ provizoraj paŭzoj. Post rekomenco reensalutu kaj kontrolu la aŭskultadon.",
    "Nombro de nurlegaj kontoj",
    "Uzu apartajn uzantnomon kaj atestilan dosieron por ĉiu konto. Konektu ĉiun konton aparte al la sama komunaĵo happy.",
  ],
};
