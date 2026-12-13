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
export function dedicatedTemplate(port: string, management: string) {
  if (!nativePort(port) || !nativePort(management) || port === management)
    return "";
  return JSON.stringify(
    {
      version: 1,
      directory: "<SMB_SHARE_DIR>",
      credentialFile: "<SMB_CREDENTIAL_INPUT>",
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
    "仅供首次设置 Linux 本机只读共享，不要覆盖已有配置。请在本机将两个占位符换成共享目录和凭据文件的绝对路径。配置和凭据文件须归服务用户所有，权限 0600，置于共享目录和大喜数据目录之外。不要填入口令。",
    "仅在原 v1/v2 私有配置的顶层添加此字段，按需加逗号；已有该字段时不要重复添加。保留全部共享、权限和停用账号。恢复默认模式时删除此字段，不填 false。",
    "尚未应用。停服后在原生主机检查配置，使用原部署的环境变量值：",
    "检查通过后用原 HTTPS 部署参数和下列配置参数启动。重新登录后点「查看监听状态」，核实专属连接能力。检查本身不启动服务。",
  ],
  "zh-Hant": [
    "建立專屬連線範本（僅限初次設定）",
    "現有設定改用專屬連線",
    "每個帳號須分別建立 TCP 連線，才能只中斷該帳號。用戶端若只能共用連線，請保留原模式。重新啟動會中斷所有舊連線，不會拆分共用連線。暫停也會失效，登入權限依啟動設定而定。",
    "新 SMB 連接埠",
    "原生 HTTPS 管理連接埠",
    "請輸入兩個不同的連接埠（1024–65535）。",
    "產生專屬連線設定",
    "僅供初次設定 Linux 本機唯讀共用，勿覆蓋既有設定。在本機將兩個預留位置換成共用目錄及憑證檔的絕對路徑。設定與憑證檔須歸服務使用者所有，權限 0600，位於共用目錄和大喜資料目錄之外。勿輸入密碼。",
    "僅在原 v1/v2 私有設定頂層加入此欄位，按需加逗號，已有時勿重複。保留共用、權限及停用帳號。恢復預設請刪除此欄位，勿填 false。",
    "尚未套用。停服後在原生主機以原部署的環境變數值檢查設定：",
    "檢查通過後以原 HTTPS 參數及下列設定參數啟動。重新登入後查閱監聽狀態，核實專屬連線能力。檢查本身不會啟動服務。",
  ],
  "lzh-Hant": [
    "初設專線之範",
    "舊制改用專線",
    "一戶一 TCP 線，乃可獨斷其戶。若必共線，宜仍其舊。重啟則舊連俱斷，非析共線也。暫止亦除，依啟時之制。",
    "新 SMB 埠",
    "原 HTTPS 管理埠",
    "兩埠須異，限 1024–65535。",
    "製專線之式",
    "惟供 Linux 本機初設唯讀共享，勿覆舊制。於本機以共享目錄及憑據檔絕對徑代二標。設定、憑據二檔歸服務者，權 0600，置共享及大喜資料目錄之外。勿書密語。",
    "於舊 v1/v2 私檔最外層增此項，酌加逗點，勿重列。共享、權限、停戶悉仍其舊。還原則刪此項，勿填 false。",
    "尚未施行。停服後於本機用原環境變數核之：",
    "核畢，循舊 HTTPS 參數兼下項啟之。復入查監聽，驗專線之能。核之不啟服。",
  ],
  en: [
    "New dedicated template (first setup only)",
    "Use dedicated connections in an existing profile",
    "Each account needs its own TCP connection for independent disconnects. Keep the current mode if your client must share one connection. Restarting closes all old connections; it does not split them. Temporary pauses end and the startup profile controls sign-in.",
    "New SMB port",
    "Native HTTPS management port",
    "Enter two different ports from 1024 to 65535.",
    "Generate dedicated settings",
    "First-time, read-only Linux loopback share only. Never replace an existing profile. On the host, replace both placeholders with absolute paths to the share directory and credential file. Keep the profile and credential files outside the share and Happy data, owned by the service user with mode 0600. Do not enter a password.",
    "Add only this top-level field to the private v1/v2 profile, with a comma as needed. Never duplicate it. Keep all shares, permissions and suspended accounts. Remove the field to revert; do not set false.",
    "Not applied. Stop the service and check on the native host using your deployment’s environment values:",
    "After a successful check, start with your HTTPS settings and the profile argument below. Sign in again and read listener status to verify dedicated support. Checking does not start the service.",
  ],
  fr: [
    "Modèle dédié (première configuration)",
    "Connexions dédiées pour un profil existant",
    "Une connexion TCP par compte permet de déconnecter ce seul compte. Si le client exige une connexion commune, gardez le mode actuel. Le redémarrage ferme toutes les anciennes connexions sans les séparer. Les suspensions temporaires prennent fin et le profil de démarrage régit les accès.",
    "Nouveau port SMB",
    "Port HTTPS natif de gestion",
    "Deux ports distincts de 1024 à 65535.",
    "Générer les paramètres dédiés",
    "Premier partage Linux local en lecture seule. Ne remplacez pas de profil existant. Sur l’hôte, indiquez les chemins absolus du dossier partagé et du fichier d’identifiants à la place des deux marqueurs. Profil et identifiants doivent appartenir au compte du service, en mode 0600, hors du partage et des données Happy. Aucun mot de passe ici.",
    "Ajoutez uniquement ce champ à la racine du profil privé v1/v2, avec une virgule si nécessaire. Pas de doublon. Conservez les partages, droits et comptes suspendus. Supprimez le champ pour revenir au mode initial, sans écrire false.",
    "Non appliqué. Arrêtez le service puis vérifiez sur l’hôte natif avec vos variables de déploiement :",
    "Une fois la vérification réussie, démarrez avec les paramètres HTTPS et l’option ci-dessous. Reconnectez-vous et consultez l’état de l’écoute pour vérifier le mode dédié. La vérification ne démarre pas le service.",
  ],
  eo: [
    "Nova dediĉita ŝablono (nur unua agordo)",
    "Dediĉitaj konektoj por ekzistanta profilo",
    "Ĉiu konto bezonas apartan TCP-konekton por sendependa malkonekto. Se la kliento devas kundividi unu konekton, konservu la nunan reĝimon. Rekomenco fermas ĉiujn malnovajn konektojn sen dividi ilin. Provizoraj paŭzoj finiĝas kaj la starta profilo regas la ensalutojn.",
    "Nova SMB-pordo",
    "Denaska mastruma HTTPS-pordo",
    "Enigu du malsamajn pordojn de 1024 ĝis 65535.",
    "Generi dediĉitajn agordojn",
    "Nur por la unua loka nurlega Linuksa komunaĵo. Ne anstataŭigu ekzistantan profilon. En la gastiganto anstataŭigu ambaŭ markilojn per absolutaj vojoj al la komuna dosierujo kaj la atestila dosiero. Konservu la profilon kaj atestilojn ekster la komunaĵo kaj datumoj de Happy, posedataj de la serva uzanto kun reĝimo 0600. Neniu pasvorto ĉi tie.",
    "Aldonu nur ĉi tiun supran kampon al la privata v1/v2 profilo, kun komo laŭbezone. Ne duobligu ĝin. Konservu komunaĵojn, permesojn kaj paŭzigitajn kontojn. Por reveni forigu la kampon; ne uzu false.",
    "Ne aplikita. Haltigu la servon kaj kontrolu ĉe la denaska gastiganto per la mediaj variabloj de la instalado:",
    "Post sukcesa kontrolo, startigu per la HTTPS-agordoj kaj la suba argumento. Reensalutu kaj kontrolu la aŭskultan staton por konfirmi dediĉitan subtenon. La kontrolo ne startigas la servon.",
  ],
};
