import type { Locale } from "./preferences";
export const cloudflareDNSReadOnly: Record<
  Locale,
  { title: string; boundary: string }
> = {
  en: {
    title: "Cloudflare DNS · configuration snapshot",
    boundary:
      "This is the saved configuration, not a live DNS result. Changes require a separate provider review.",
  },
  "zh-Hans": {
    title: "Cloudflare DNS · 配置快照",
    boundary: "这是已保存的配置，不是实时 DNS 结果。修改 DNS 必须另行审阅。",
  },
  "zh-Hant": {
    title: "Cloudflare DNS · 設定快照",
    boundary: "這是已儲存的設定，不是即時 DNS 查詢結果。修改 DNS 須另行審閱。",
  },
  "lzh-Hant": {
    title: "Cloudflare DNS · 設定快照",
    boundary: "此為已存之設定，非即時之 DNS 果。改 DNS 者，須另審之。",
  },
  fr: {
    title: "Cloudflare DNS · instantané de configuration",
    boundary:
      "Configuration enregistrée, pas un résultat DNS en temps réel. Toute modification exige une validation distincte.",
  },
  eo: {
    title: "Cloudflare DNS · agorda momentfoto",
    boundary:
      "Jen la konservita agordo, ne aktuala DNS-rezulto. Ŝanĝoj bezonas apartan revizion.",
  },
};
