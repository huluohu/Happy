import type { Locale } from "./preferences";
export const cloudflareDNSReadOnly: Record<
  Locale,
  { title: string; boundary: string }
> = {
  en: {
    title: "Cloudflare DNS · configuration snapshot",
    boundary:
      "This is passive configuration, not a synchronized DNS result. The provider is locked here; provider review and execution are not connected yet. Fixture edit, sync and toggle controls cannot operate on it.",
  },
  "zh-Hans": {
    title: "Cloudflare DNS · 配置快照",
    boundary:
      "此处仅为被动配置，不是已同步的 DNS 结果。当前 provider 处于锁定状态，专用审阅与执行尚未接通；不能使用模拟配置的编辑、同步或启停按钮。",
  },
  "zh-Hant": {
    title: "Cloudflare DNS · 設定快照",
    boundary:
      "此處僅為被動設定，不是已同步的 DNS 結果。目前 provider 處於鎖定狀態，專用審閱與執行尚未接通；不能使用模擬設定的編輯、同步或啟停按鈕。",
  },
  "lzh-Hant": {
    title: "Cloudflare DNS · 設定快照",
    boundary:
      "此唯被動設定，非已同步之 DNS 結果。provider 尚鎖，專用審閱與施行未通；不可用模擬設定之編輯、同步、啟停。",
  },
  fr: {
    title: "Cloudflare DNS · instantané de configuration",
    boundary:
      "Configuration passive, pas un résultat DNS synchronisé. Le fournisseur reste verrouillé ici ; sa vérification et son exécution ne sont pas encore reliées. Les commandes de simulation ne peuvent ni modifier, ni synchroniser, ni activer cette configuration.",
  },
  eo: {
    title: "Cloudflare DNS · agorda momentfoto",
    boundary:
      "Ĉi tio estas pasiva agordo, ne sinkronigita DNS-rezulto. La provizanto restas ŝlosita ĉi tie; ĝiaj revizio kaj plenumo ankoraŭ ne estas konektitaj. Simulaj redakto, sinkronigo kaj ŝaltado ne povas funkcii sur ĝi.",
  },
};
