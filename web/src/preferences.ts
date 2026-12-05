export const themes = ["molin", "jize", "cangqiu", "yaolu"] as const;
export const locales = [
  "zh-Hans",
  "zh-Hant",
  "lzh-Hant",
  "en",
  "fr",
  "eo",
] as const;
export type Locale = (typeof locales)[number];
export type Theme = (typeof themes)[number];
export interface Preferences {
  theme: Theme;
  locale: Locale;
  orb: boolean;
  candidate: "qilin" | "baize";
  name: string;
  edge: "left" | "right";
  y: number;
}
export function safeName(name: string): string {
  return Array.from(name.replace(/[\p{Cc}\p{Cf}]/gu, ""))
    .slice(0, 32)
    .join("");
}
export function readPreferenceStorage(): string | null {
  try {
    return localStorage.getItem("happy.preferences");
  } catch {
    return null;
  }
}
export function readPreferences(raw: string | null): Preferences {
  let v: Partial<Preferences> = {};
  try {
    v = JSON.parse(raw ?? "{}") ?? {};
  } catch {
    /* Invalid preferences fall back safely. */
  }
  return {
    theme: themes.includes(v.theme as Theme) ? v.theme! : "jize",
    locale: locales.includes(v.locale as Locale) ? v.locale! : "zh-Hans",
    orb: typeof v.orb === "boolean" ? v.orb : true,
    candidate: v.candidate === "baize" ? "baize" : "qilin",
    name: safeName(typeof v.name === "string" ? v.name : ""),
    edge: v.edge === "left" ? "left" : "right",
    y: typeof v.y === "number" && Number.isFinite(v.y) ? v.y : 480,
  };
}
export function formatLocale(locale: Locale): string {
  return locale === "lzh-Hant"
    ? "zh-TW"
    : locale === "zh-Hans"
      ? "zh-CN"
      : locale === "zh-Hant"
        ? "zh-TW"
        : locale;
}
export function moveOrb(
  x: number,
  y: number,
  width: number,
  height: number,
): { edge: "left" | "right"; y: number } {
  return {
    edge: x < width / 2 ? "left" : "right",
    y: Math.max(24, Math.min(y, height - 80)),
  };
}
