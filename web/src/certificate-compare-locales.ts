import type { Locale } from "./preferences.ts";

type Copy = readonly [
  title: string,
  first: string,
  second: string,
  run: string,
  clear: string,
  boundary: string,
  unavailable: string,
  firstFingerprint: string,
  matched: string,
  differed: string,
];
export const certificateCompareCopy: Record<Locale, Copy> = {
  en: [
    "Compare saved certificates",
    "First saved certificate",
    "Second saved certificate",
    "Compare these two",
    "Clear comparison",
    "Read-only snapshot comparison. Hostname, trust, revocation and deployment are not checked.",
    "No complete comparison at the current configuration version.",
    "First certificate SHA-256",
    "Same saved bundle bytes",
    "Different saved bundle bytes",
  ],
  "zh-Hans": [
    "比较已保存证书",
    "第一条已保存证书",
    "第二条已保存证书",
    "比较这两条",
    "清除比较",
    "只读快照比较，不检查主机名、信任、吊销或部署状态。",
    "当前配置版本未能得到完整的比较结果。",
    "第一张证书的 SHA-256",
    "已保存证书包的字节相同",
    "已保存证书包的字节不同",
  ],
  "zh-Hant": [
    "比較已儲存憑證",
    "第一筆已儲存憑證",
    "第二筆已儲存憑證",
    "比較這兩筆",
    "清除比較",
    "唯讀快照比較，不檢查主機名稱、信任、撤銷或部署狀態。",
    "目前設定版本未能取得完整比較結果。",
    "第一張憑證的 SHA-256",
    "已儲存憑證組合的位元組相同",
    "已儲存憑證組合的位元組不同",
  ],
  "lzh-Hant": [
    "比校所存憑證",
    "首筆所存憑證",
    "次筆所存憑證",
    "比此二筆",
    "清其比校",
    "惟讀快照，不驗主機名、信任、撤銷及部署。",
    "此定本未得全比。",
    "首張憑證之 SHA-256",
    "所存憑證組之位元同",
    "所存憑證組之位元異",
  ],
  fr: [
    "Comparer des certificats enregistrés",
    "Premier certificat enregistré",
    "Second certificat enregistré",
    "Comparer ces deux certificats",
    "Effacer la comparaison",
    "Comparaison en lecture seule. Le nom d’hôte, la confiance, la révocation et le déploiement ne sont pas vérifiés.",
    "Aucune comparaison complète pour la version de configuration actuelle.",
    "SHA-256 du premier certificat",
    "Octets des lots enregistrés identiques",
    "Octets des lots enregistrés différents",
  ],
  eo: [
    "Kompari konservitajn atestilojn",
    "Unua konservita atestilo",
    "Dua konservita atestilo",
    "Kompari ĉi tiujn du",
    "Forigi la komparon",
    "Nurlega komparo. Gastignomo, fido, revoko kaj deplojo ne estas kontrolataj.",
    "Neniu kompleta komparo por la nuna agorda versio.",
    "SHA-256 de la unua atestilo",
    "Samaj bajtoj en la konservitaj pakaĵoj",
    "Malsamaj bajtoj en la konservitaj pakaĵoj",
  ],
};

type LeafCopy = {
  prompt: string;
  hint: string;
  match: string;
  different: string;
  invalid: string;
};
export const leafReceiptCopy: Record<Locale, LeafCopy> = {
  "zh-Hans": {
    prompt: "粘贴本机 tls-confirm 的完整成功回执",
    hint: "只在此页比较首张叶证书的 DER 指纹。回执仅记录当时的连接，不验证文字来源或当前部署。不要粘贴私钥。",
    match: "回执指纹与这张叶证书一致。",
    different: "回执指纹与这张叶证书不同。",
    invalid: "请只粘贴一行 live-leaf-confirmed 和完整小写 SHA-256。",
  },
  "zh-Hant": {
    prompt: "貼上本機 tls-confirm 的完整成功回執",
    hint: "只在此頁比對第一張葉憑證的 DER 指紋。回執僅記錄當時的連線，不驗證文字來源或目前部署。請勿貼上私鑰。",
    match: "回執指紋與這張葉憑證相同。",
    different: "回執指紋與這張葉憑證不同。",
    invalid: "請只貼上一行 live-leaf-confirmed 和完整小寫 SHA-256。",
  },
  "lzh-Hant": {
    prompt: "請貼本機 tls-confirm 成功之全牒",
    hint: "惟於此比首張葉證之 DER 指紋。牒記彼時之連，不驗其源，亦不證今之所用。勿貼私鑰。",
    match: "牒中指紋與此葉證同。",
    different: "牒中指紋與此葉證異。",
    invalid: "請貼一行 live-leaf-confirmed 及小寫 SHA-256 全文。",
  },
  en: {
    prompt: "Paste the complete success line from local tls-confirm",
    hint: "This page compares the first leaf’s DER fingerprint locally. The line refers to a past connection. Its source and the current deployment are not verified. Never paste a private key.",
    match: "The pasted fingerprint matches this leaf.",
    different: "The pasted fingerprint differs from this leaf.",
    invalid:
      "Paste one live-leaf-confirmed line with the full lowercase SHA-256.",
  },
  fr: {
    prompt: "Collez la ligne de succès complète de tls-confirm local",
    hint: "Comparaison locale de l’empreinte DER du premier certificat feuille. La ligne concerne une connexion passée. Ni sa source ni le déploiement actuel ne sont vérifiés. Ne collez jamais de clé privée.",
    match: "L’empreinte collée correspond à ce certificat feuille.",
    different: "L’empreinte collée diffère de celle de ce certificat feuille.",
    invalid:
      "Collez une ligne live-leaf-confirmed avec le SHA-256 complet en minuscules.",
  },
  eo: {
    prompt: "Algluu la tutan sukceslinion de la loka tls-confirm",
    hint: "Loka komparo de la DER-fingrospuro de la unua fina atestilo. La linio rilatas al antaŭa konekto. Nek ĝia fonto nek la nuna deplojo estas kontrolataj. Neniam algluu privatan ŝlosilon.",
    match: "La algluita fingrospuro kongruas kun tiu de ĉi tiu fina atestilo.",
    different:
      "La algluita fingrospuro malsamas al tiu de ĉi tiu fina atestilo.",
    invalid:
      "Algluu unu linion live-leaf-confirmed kun la plena minuskla SHA-256.",
  },
};
