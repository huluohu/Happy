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

export const creationScopeCopy = {
  "zh-Hans": {
    changed:
      "新账号选中的部分服务已从列表移除。清除失效选择后，请核对剩余服务。同名服务需要重新选择。",
    clear: "清除失效选择",
  },
  "zh-Hant": {
    changed:
      "新帳戶選取的部分服務已從清單移除。清除失效選項後，請核對剩餘服務。同名服務需重新選取。",
    clear: "清除失效選項",
  },
  "lzh-Hant": {
    changed: "新戶所擇之役有已除者。去舊擇，復核所餘。同名者須重擇。",
    clear: "去失效之擇",
  },
  en: {
    changed:
      "Some services selected for this new account were removed. Clear those selections and check the remaining services. Select any returning names again.",
    clear: "Clear removed selections",
  },
  fr: {
    changed:
      "Des services sélectionnés pour ce nouveau compte ont été retirés. Effacez ces sélections et vérifiez les services restants. Sélectionnez de nouveau tout nom réapparu.",
    clear: "Effacer les choix obsolètes",
  },
  eo: {
    changed:
      "Iuj servoj elektitaj por la nova konto estis forigitaj. Forviŝu tiujn elektojn kaj kontrolu la ceterajn servojn. Reelektu reaperintajn nomojn.",
    clear: "Forviŝi malvalidajn elektojn",
  },
} satisfies Record<Locale, { changed: string; clear: string }>;
