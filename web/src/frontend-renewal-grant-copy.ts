import type { Locale } from "./preferences";

export const renewalGrantCopy = {
  "zh-Hans": [
    "连续续签授权天数",
    "留空或填 0 保留两轮。填写 1–730 天，站点与证书目录最多自动续签 12 轮；远程配对仍使用两轮。",
    "最多续签轮数",
    "授权到期",
    "授权已结束，不再新建订单。",
  ],
  "zh-Hant": [
    "連續續簽授權天數",
    "留空或填 0 保留兩輪。填寫 1–730 天，站點與憑證目錄最多自動續簽 12 輪；遠端配對仍使用兩輪。",
    "最多續簽輪數",
    "授權到期",
    "授權已結束，不再建立訂單。",
  ],
  "lzh-Hant": [
    "連續續簽准日",
    "留白或填零，仍許二輪。填一至七百三十日，站與憑證目錄至多十二輪；遠配仍二輪。",
    "續簽上限",
    "准期之終",
    "准期已終，不復下單。",
  ],
  en: [
    "Continuous renewal authorization (days)",
    "Leave blank or enter 0 for two renewals. Enter 1–730 days for up to 12 site and folder renewals. Remote pairing remains available with the two-renewal option.",
    "Maximum renewals",
    "Authorization expires",
    "Authorization ended. No new orders will be placed.",
  ],
  fr: [
    "Autorisation de renouvellement continu (jours)",
    "Laissez vide ou saisissez 0 pour deux renouvellements. Saisissez 1 à 730 jours pour autoriser jusqu’à 12 renouvellements des sites et dossiers. Le jumelage distant garde l’option à deux renouvellements.",
    "Renouvellements maximum",
    "Fin de l’autorisation",
    "Autorisation expirée. Aucune nouvelle commande.",
  ],
  eo: [
    "Permeso por daŭra renovigo (tagoj)",
    "Lasu malplena aŭ enigu 0 por du renovigoj. Enigu 1–730 tagojn por ĝis 12 renovigoj de retejoj kaj dosierujoj. Fora parigo restas ĉe la dufaza opcio.",
    "Maksimumaj renovigoj",
    "Permeso eksvalidiĝas",
    "La permeso finiĝis. Neniu nova mendo.",
  ],
} as const satisfies Record<Locale, readonly string[]>;
