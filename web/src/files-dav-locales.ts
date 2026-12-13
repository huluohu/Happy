import type { Locale } from "./preferences.ts";

type Copy = readonly [
  title: string,
  hint: string,
  empty: string,
  unavailable: string,
  unconfigured: string,
  directory: string,
  invalidName: string,
  accessDenied: string,
  openFolder: string,
  parentFolder: string,
  readActiveRoot: string,
];

export const davCopy: Record<Locale, Copy> = {
  "zh-Hans": [
    "WebDAV 来源",
    "浏览和下载已配置来源中的文件。写入需单独启用。",
    "此目录为空。",
    "来源不可用，稍后可刷新。",
    "尚未配置 WebDAV 来源。",
    "文件夹（仅显示）",
    "此文件名不能安全保存到本机。",
    "WebDAV 拒绝访问。请核对凭据和读取权限。",
    "打开文件夹",
    "返回上一级",
    "读取当前来源的根目录",
  ],
  "zh-Hant": [
    "WebDAV 來源",
    "瀏覽及下載已設定來源中的檔案。寫入須另行啟用。",
    "此目錄為空。",
    "來源無法使用，稍後可重新整理。",
    "尚未設定 WebDAV 來源。",
    "資料夾（僅顯示）",
    "無法安全地以此名稱儲存檔案。",
    "WebDAV 拒絕存取。請核對登入資料及讀取權限。",
    "開啟資料夾",
    "返回上一層",
    "讀取目前來源的根目錄",
  ],
  "lzh-Hant": [
    "WebDAV 之源",
    "可閱取已置之源；更易須另啟之。",
    "此目無檔。",
    "其源未通，俟後再閱。",
    "尚未置 WebDAV 之源。",
    "卷目（惟列）",
    "此名不可安存於本機。",
    "其源不許讀取。請核其憑驗與讀取之權。",
    "開其卷目",
    "返上一目",
    "讀今源之根目",
  ],
  en: [
    "WebDAV source",
    "Browse and download files from the configured source. Write operations must be enabled separately.",
    "This folder is empty.",
    "Source unavailable. Try refreshing later.",
    "No WebDAV source is configured.",
    "Folder (listed only)",
    "This name cannot be saved safely on this device.",
    "WebDAV denied access. Check the credentials and read permissions.",
    "Open folder",
    "Parent folder",
    "Load active source root",
  ],
  fr: [
    "Source WebDAV",
    "Parcourez et téléchargez les fichiers de la source configurée. Activez séparément les opérations d’écriture.",
    "Ce dossier est vide.",
    "Source indisponible. Réessayez plus tard.",
    "Aucune source WebDAV n’est configurée.",
    "Dossier (affichage seul)",
    "Ce nom ne permet pas un enregistrement sûr sur cet appareil.",
    "Accès WebDAV refusé. Vérifiez les identifiants et les droits de lecture.",
    "Ouvrir le dossier",
    "Dossier parent",
    "Lire la racine de la source active",
  ],
  eo: [
    "WebDAV-fonto",
    "Foliumu kaj elŝutu dosierojn el la agordita fonto. Skriboperacioj devas esti aparte ebligitaj.",
    "Ĉi tiu dosierujo estas malplena.",
    "La fonto ne disponeblas. Reŝargu poste.",
    "Neniu WebDAV-fonto estas agordita.",
    "Dosierujo (nur listigita)",
    "Tiu nomo ne povas esti sekure konservita sur ĉi tiu aparato.",
    "WebDAV rifuzis aliron. Kontrolu la ensalutilojn kaj legopermesojn.",
    "Malfermi dosierujon",
    "Gepatra dosierujo",
    "Legi la radikon de la aktiva fonto",
  ],
};

type QuotaCopy = {
  query: string;
  hint: string;
  used: string;
  available: string;
  uncomputed: string;
  unknown: string;
  unlimited: string;
  notReported: string;
};

export const davQuotaCopy: Record<Locale, QuotaCopy> = {
  "zh-Hans": {
    query: "查看目录配额",
    hint: "来自 WebDAV 对当前目录的报告，不是目录大小。",
    used: "已用",
    available: "可用",
    uncomputed: "尚未计算",
    unknown: "未知",
    unlimited: "不限额",
    notReported: "此来源未报告完整配额。",
  },
  "zh-Hant": {
    query: "查看資料夾配額",
    hint: "由 WebDAV 回報目前資料夾的配額，並非資料夾大小。",
    used: "已使用",
    available: "可用",
    uncomputed: "尚未計算",
    unknown: "未知",
    unlimited: "不設上限",
    notReported: "此來源未回報完整配額。",
  },
  "lzh-Hant": {
    query: "閱此目之限",
    hint: "此源所報此目之限，非此目之量。",
    used: "已用",
    available: "可用",
    uncomputed: "尚未計",
    unknown: "未詳",
    unlimited: "無限",
    notReported: "其源未全報其限。",
  },
  en: {
    query: "Check folder quota",
    hint: "Quota reported by WebDAV for this folder, not its size.",
    used: "Used",
    available: "Available",
    uncomputed: "Not yet calculated",
    unknown: "Unknown",
    unlimited: "Unlimited",
    notReported: "This source did not report the full quota.",
  },
  fr: {
    query: "Consulter le quota du dossier",
    hint: "Quota indiqué par WebDAV pour ce dossier, et non sa taille.",
    used: "Utilisé",
    available: "Disponible",
    uncomputed: "Pas encore calculé",
    unknown: "Inconnu",
    unlimited: "Illimité",
    notReported: "Cette source n’a pas indiqué le quota complet.",
  },
  eo: {
    query: "Kontroli la kvoton de la dosierujo",
    hint: "Kvoto raportita de WebDAV por ĉi tiu dosierujo, ne ĝia grandeco.",
    used: "Uzata",
    available: "Disponebla",
    uncomputed: "Ankoraŭ ne kalkulita",
    unknown: "Nekonata",
    unlimited: "Senlima",
    notReported: "Ĉi tiu fonto ne raportis la tutan kvoton.",
  },
};

export const davRefreshCreateSource: Record<Locale, string> = {
  "zh-Hans": "请先刷新目录，核对当前 WebDAV 来源，再上传或新建目录。",
  "zh-Hant": "請先重新整理目錄，核對目前的 WebDAV 來源，再上傳或新增目錄。",
  "lzh-Hant": "請先重閱其目，核今 WebDAV 之源，乃可上傳、立目。",
  en: "Refresh the folder to check the active WebDAV source before uploading or creating a folder.",
  fr: "Actualisez le dossier pour vérifier la source WebDAV active avant d’envoyer un fichier ou de créer un dossier.",
  eo: "Aktualigu la dosierujon por kontroli la aktivan WebDAV-fonton antaŭ ol alŝuti aŭ krei dosierujon.",
};

export const davVersionChangedCopy: Record<Locale, string> = {
  "zh-Hans": "文件版本已变化或无法确认。请刷新目录后重试。",
  "zh-Hant": "檔案版本已變更或無法確認。請重新整理目錄後再試。",
  "lzh-Hant": "其檔或有更易，未可驗也。請重閱其目而後取之。",
  en: "The file version changed or could not be confirmed. Refresh the folder and try again.",
  fr: "La version du fichier a changé ou n’a pas pu être confirmée. Actualisez le dossier, puis réessayez.",
  eo: "La dosierversio ŝanĝiĝis aŭ ne povis esti konfirmita. Refreŝigu la dosierujon kaj reprovu.",
};

export const davSnapshotCopy: Record<
  Locale,
  readonly [string, string, string]
> = {
  "zh-Hans": [
    "导出本层文件为 ZIP",
    "不包含子目录；最多 32 个文件、合计 32 MiB。",
    "此目录超出 ZIP 导出限额，或有无法安全导出的文件。",
  ],
  "zh-Hant": [
    "匯出此層檔案為 ZIP",
    "不含子資料夾；最多 32 個檔案、合計 32 MiB。",
    "此資料夾超出 ZIP 匯出上限，或含有無法安全匯出的檔案。",
  ],
  "lzh-Hant": [
    "輯此目諸檔為 ZIP",
    "不及其下諸目；檔不過三十二，總不過 32 MiB。",
    "檔逾其限，或有不可安輯者。",
  ],
  en: [
    "Export folder files as ZIP",
    "Excludes subfolders. Up to 32 files and 32 MiB total.",
    "This folder exceeds the ZIP limit or has files that cannot be exported safely.",
  ],
  fr: [
    "Exporter les fichiers du dossier en ZIP",
    "Sans sous-dossiers. Maximum : 32 fichiers et 32 Mio au total.",
    "Ce dossier dépasse les limites du ZIP ou contient des fichiers qui ne peuvent pas être exportés en toute sécurité.",
  ],
  eo: [
    "Elŝuti la dosierojn de ĉi tiu dosierujo kiel ZIP",
    "Sen subdosierujoj. Ĝis 32 dosieroj kaj entute 32 MiB.",
    "Ĉi tiu dosierujo superas la ZIP-limon aŭ enhavas dosierojn, kiujn oni ne povas sekure eksporti.",
  ],
};

export const davTreeSnapshotCopy: Record<Locale, readonly [string, string]> = {
  "zh-Hans": [
    "导出目录树为 ZIP",
    "包含子目录和空目录。最多 4 层、24 个子目录、32 个文件、合计 32 MiB。",
  ],
  "zh-Hant": [
    "匯出目錄樹為 ZIP",
    "包含子資料夾及空資料夾。最多 4 層、24 個子資料夾、32 個檔案，合計 32 MiB。",
  ],
  "lzh-Hant": [
    "輯此目及下諸目為 ZIP",
    "兼收空目。層不過四，子目不過二十四，檔不過三十二，總不過 32 MiB。",
  ],
  en: [
    "Export folder tree as ZIP",
    "Includes empty folders. Up to 4 levels, 24 subfolders, 32 files and 32 MiB total.",
  ],
  fr: [
    "Exporter l’arborescence en ZIP",
    "Dossiers vides inclus. Au plus 4 niveaux, 24 sous-dossiers, 32 fichiers et 32 Mio au total.",
  ],
  eo: [
    "Elŝuti la dosierujan arbon kiel ZIP",
    "Inkluzivas malplenajn dosierujojn. Ĝis 4 niveloj, 24 subdosierujoj, 32 dosieroj kaj entute 32 MiB.",
  ],
};
