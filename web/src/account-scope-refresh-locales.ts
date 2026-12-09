import type { Locale } from "./preferences";

export const accountScopeRefreshCopy = {
  "zh-Hans": {
    rebased:
      "此账号的访问权限已变化。未提交的设置已替换为当前权限，请重新选择要修改的内容。",
    unchanged: "账号权限没有变化，无需提交审批。",
  },
  "zh-Hant": {
    rebased:
      "此帳戶的存取權限已變更。未提交的設定已替換為目前權限，請重新選擇要修改的內容。",
    unchanged: "帳戶權限沒有變更，無須提交審核。",
  },
  "lzh-Hant": {
    rebased: "此戶之權已易。未呈之設已從今權，請復擇所改。",
    unchanged: "此戶之權未易，毋庸呈審。",
  },
  en: {
    rebased:
      "This account’s access changed. The unsaved settings were replaced with its current permissions. Select the changes you want again.",
    unchanged: "Account access is unchanged. No review is needed.",
  },
  fr: {
    rebased:
      "Les droits de ce compte ont changé. Les réglages non enregistrés ont été remplacés par les droits actuels. Sélectionnez de nouveau les modifications souhaitées.",
    unchanged:
      "Les droits du compte n’ont pas changé. Aucune validation n’est nécessaire.",
  },
  eo: {
    rebased:
      "La alirrajtoj de ĉi tiu konto ŝanĝiĝis. La nunaj rajtoj anstataŭigis la nekonservitajn agordojn. Elektu denove la deziratajn ŝanĝojn.",
    unchanged: "La alirrajtoj de la konto ne ŝanĝiĝis. Neniu revizio necesas.",
  },
} satisfies Record<Locale, { rebased: string; unchanged: string }>;
