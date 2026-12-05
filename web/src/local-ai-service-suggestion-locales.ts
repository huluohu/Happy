import type { Locale } from "./preferences";
export const localAISuggestionText: Record<Locale, readonly [string, string]> =
  {
    "zh-Hans": ["允许这次回答提出停用建议（不会执行）", "核对停用建议"],
    "zh-Hant": ["容許此次答覆提出停用建議（不會執行）", "核對停用建議"],
    "lzh-Hant": ["許此答議停用，毋即行之", "核停用之議"],
    en: [
      "Allow this answer to suggest disabling the selected service (no action)",
      "Review disable suggestion",
    ],
    fr: [
      "Autoriser cette réponse à suggérer l’arrêt du service choisi (sans action)",
      "Vérifier la suggestion d’arrêt",
    ],
    eo: [
      "Permesu al ĉi tiu respondo sugesti haltigi la elektitan servon (neniu ago)",
      "Kontroli la haltigan sugeston",
    ],
  };
