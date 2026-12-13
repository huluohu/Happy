import type { Locale } from "./preferences";

export const accountScopeRefreshCopy = {
  "zh-Hans": {
    removed:
      "以下服务已从列表移除。请清除失效选择，核对剩余范围。同名服务需要重新选择。此操作不修改已保存的权限。",
    rebased:
      "此账号的访问权限已变化。未提交的设置已替换为当前权限，请重新选择要修改的内容。",
    unchanged: "账号权限没有变化，无需提交审批。",
  },
  "zh-Hant": {
    removed:
      "下列服務已從清單移除。請清除失效選項並檢查剩餘範圍。同名服務須重新選取，已儲存的權限不會變更。",
    rebased:
      "此帳戶的存取權限已變更。未提交的設定已替換為目前權限，請重新選擇要修改的內容。",
    unchanged: "帳戶權限沒有變更，無須提交審核。",
  },
  "lzh-Hant": {
    removed: "所列之役已除。去舊擇，核所餘；同名者須重擇。所存之權未改。",
    rebased: "此戶之權已易。未呈之設已從今權，請復擇所改。",
    unchanged: "此戶之權未易，毋庸呈審。",
  },
  en: {
    removed:
      "These services left the catalogue. Clear the removed selections and review the rest. Select returning names again. Saved permissions will not change until you approve.",
    rebased:
      "This account’s access changed. The unsaved settings were replaced with its current permissions. Select the changes you want again.",
    unchanged: "Account access is unchanged. No review is needed.",
  },
  fr: {
    removed:
      "Ces services ont quitté la liste. Effacez les choix obsolètes et vérifiez les autres. Sélectionnez à nouveau les noms réapparus. Vos droits enregistrés restent inchangés avant confirmation.",
    rebased:
      "Les droits de ce compte ont changé. Les réglages non enregistrés ont été remplacés par les droits actuels. Sélectionnez de nouveau les modifications souhaitées.",
    unchanged:
      "Les droits du compte n’ont pas changé. Aucune validation n’est nécessaire.",
  },
  eo: {
    removed:
      "Tiuj servoj malaperis el la listo. Forviŝu la malvalidajn elektojn kaj kontrolu la ceterajn. Reelektu reaperintajn nomojn. Konservitaj rajtoj restas senŝanĝaj ĝis aprobo.",
    rebased:
      "La alirrajtoj de ĉi tiu konto ŝanĝiĝis. La nunaj rajtoj anstataŭigis la nekonservitajn agordojn. Elektu denove la deziratajn ŝanĝojn.",
    unchanged: "La alirrajtoj de la konto ne ŝanĝiĝis. Neniu revizio necesas.",
  },
} satisfies Record<
  Locale,
  { rebased: string; unchanged: string; removed: string }
>;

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
