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

export const localAIIdleText: Record<Locale, readonly [string, string]> = {
  "zh-Hans": [
    "允许本次回答建议调整 TCP 空闲超时（不会执行）",
    "核对 TCP 空闲超时",
  ],
  "zh-Hant": [
    "容許此次答覆建議調整 TCP 閒置逾時（不會執行）",
    "核對 TCP 閒置逾時",
  ],
  "lzh-Hant": ["許此答議改 TCP 閒置之限，毋即行之", "核 TCP 閒置之限"],
  en: [
    "Allow this answer to suggest a TCP idle timeout (no action)",
    "Review TCP idle timeout",
  ],
  fr: [
    "Autoriser une suggestion de délai d’inactivité TCP (sans action)",
    "Vérifier le délai d’inactivité TCP",
  ],
  eo: [
    "Permesu proponon pri TCP-senaktiva tempolimo (neniu ago)",
    "Kontroli TCP-senaktivan tempolimon",
  ],
};
