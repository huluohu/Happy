import { isLanguage, type Language } from "./i18n";

export const themes = ["system", "light", "dark"] as const;
export const brands = ["jize", "molin", "cangqiu", "yaolu"] as const;
export type Theme = (typeof themes)[number];
export type Brand = (typeof brands)[number];
export interface Appearance {
  theme: Theme;
  brand: Brand;
}

/** What a browser remembers for itself, ahead of the instance's defaults. */
export interface Preferences {
  appearance?: Partial<Appearance>;
  language?: Language;
}

const storageKey = "happy.preferences.v1";

function oneOf<T extends string>(
  list: readonly T[],
  value: unknown,
): value is T {
  return (list as readonly unknown[]).includes(value);
}

export function defaultAppearance(): Appearance {
  return { theme: "system", brand: "jize" };
}

/** Reads what this browser chose, ignoring anything it does not recognise. */
export function readPreferences(
  storage: Pick<Storage, "getItem">,
): Preferences {
  let raw: unknown;
  try {
    raw = JSON.parse(storage.getItem(storageKey) ?? "null");
  } catch {
    return {};
  }
  if (typeof raw !== "object" || raw === null) return {};
  const source = raw as Record<string, unknown>;
  const preferences: Preferences = {};
  if (isLanguage(source.language)) preferences.language = source.language;
  if (typeof source.appearance === "object" && source.appearance !== null) {
    const appearance = source.appearance as Record<string, unknown>;
    const chosen: Partial<Appearance> = {};
    if (oneOf(themes, appearance.theme)) chosen.theme = appearance.theme;
    if (oneOf(brands, appearance.brand)) chosen.brand = appearance.brand;
    if (chosen.theme || chosen.brand) preferences.appearance = chosen;
  }
  return preferences;
}

export function savePreferences(
  storage: Pick<Storage, "setItem">,
  preferences: Preferences,
): void {
  try {
    storage.setItem(storageKey, JSON.stringify(preferences));
  } catch {
    // A browser that refuses to keep it starts fresh next time.
  }
}

/** The look to use: the browser's own choice where it made one, else the instance's. */
export function effectiveAppearance(
  instance: Appearance,
  local: Preferences,
): Appearance {
  return {
    theme: local.appearance?.theme ?? instance.theme,
    brand: local.appearance?.brand ?? instance.brand,
  };
}

export function effectiveLanguage(
  instance: Language,
  local: Preferences,
): Language {
  return local.language ?? instance;
}
