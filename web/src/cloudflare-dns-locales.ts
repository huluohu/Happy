import type { Locale } from "./preferences";
export const cloudflareDNSReadOnly: Record<
  Locale,
  { title: string; boundary: string; enabled: string; disabled: string }
> = {
  en: {
    title: "Cloudflare DNS · configuration snapshot",
    enabled: "Saved configuration enabled",
    disabled: "Saved configuration disabled",
    boundary:
      "This is the saved configuration, not a live DNS result. Changes require a separate provider review.",
  },
  "zh-Hans": {
    title: "Cloudflare DNS · 配置快照",
    enabled: "已保存的配置已启用",
    disabled: "已保存的配置已停用",
    boundary: "这是已保存的配置，不是实时 DNS 结果。修改 DNS 必须另行审阅。",
  },
  "zh-Hant": {
    title: "Cloudflare DNS · 設定快照",
    enabled: "已儲存的設定已啟用",
    disabled: "已儲存的設定已停用",
    boundary: "這是已儲存的設定，不是即時 DNS 查詢結果。修改 DNS 須另行審閱。",
  },
  "lzh-Hant": {
    title: "Cloudflare DNS · 設定快照",
    enabled: "所存設定已啟",
    disabled: "所存設定已停",
    boundary: "此為已存之設定，非即時之 DNS 果。改 DNS 者，須另審之。",
  },
  fr: {
    title: "Cloudflare DNS · instantané de configuration",
    enabled: "Configuration enregistrée activée",
    disabled: "Configuration enregistrée désactivée",
    boundary:
      "Configuration enregistrée, pas un résultat DNS en temps réel. Toute modification exige une validation distincte.",
  },
  eo: {
    title: "Cloudflare DNS · agorda momentfoto",
    enabled: "Konservita agordo aktiva",
    disabled: "Konservita agordo neaktiva",
    boundary:
      "Jen la konservita agordo, ne aktuala DNS-rezulto. Ŝanĝoj bezonas apartan revizion.",
  },
};

export const checkFinderCopy: Record<
  Locale,
  { find: string; next: string; found: string; partial: string; none: string }
> = {
  "zh-Hans": {
    find: "查找已排队或执行中的检查",
    next: "继续查看其他服务",
    found: "发现检查，请到对应服务查看状态：",
    partial: "部分状态未能核实。",
    none: "本轮未发现当前账号的进行中检查。",
  },
  "zh-Hant": {
    find: "尋找已排程或執行中的檢查",
    next: "繼續查看其他服務",
    found: "找到檢查，請至對應服務查看狀態：",
    partial: "部分狀態未能核實。",
    none: "本輪未找到目前帳號的進行中檢查。",
  },
  "lzh-Hant": {
    find: "尋待驗、正驗之事",
    next: "續察餘項",
    found: "得其驗，請就此項察之：",
    partial: "有未能察者。",
    none: "此番未見本戶待驗、正驗之事。",
  },
  en: {
    find: "Find queued or running checks",
    next: "Check next services",
    found: "Check found. Review the status for:",
    partial: "Some statuses could not be verified.",
    none: "No active check found for this account in this pass.",
  },
  fr: {
    find: "Chercher les contrôles en attente ou en cours",
    next: "Vérifier les services suivants",
    found: "Contrôle trouvé. Consultez l’état de :",
    partial: "Certains états restent inconnus.",
    none: "Aucun contrôle actif trouvé pour ce compte lors de cette recherche.",
  },
  eo: {
    find: "Serĉi atendajn aŭ kurantajn kontrolojn",
    next: "Kontroli sekvajn servojn",
    found: "Kontrolo trovita. Rigardu la staton de:",
    partial: "Kelkaj statoj restas nekonfirmitaj.",
    none: "Ĉi-foje neniu aktiva kontrolo troviĝis por ĉi tiu konto.",
  },
};
