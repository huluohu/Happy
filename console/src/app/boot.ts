import { baseLanguage, setLanguage, type Language } from "./i18n";
import {
  defaultAppearance,
  effectiveAppearance,
  effectiveLanguage,
  readPreferences,
  savePreferences,
} from "./preferences";
import type { useSession } from "./session";
import { applyLook } from "./theme";

const storage = () => window.localStorage;

/** The browser's own choices, applied before anything is read from the instance. */
export function applyLocalPreferences(): void {
  const local = readPreferences(storage());
  applyLook(
    document.documentElement,
    effectiveAppearance(defaultAppearance(), local),
  );
  void setLanguage(effectiveLanguage(baseLanguage, local));
}

let applied: Promise<void> | null = null;

/** Adds the instance's defaults for whatever the browser has not chosen itself. */
export function applyInstancePreferences(
  session: ReturnType<typeof useSession>,
): Promise<void> {
  if (!applied) {
    const local = readPreferences(storage());
    const { settings } = session;
    applied = (async () => {
      if (!settings) return;
      applyLook(
        document.documentElement,
        effectiveAppearance(settings.appearance, local),
      );
      await setLanguage(effectiveLanguage(settings.language, local));
    })();
  }
  return applied;
}

/** Switches the language and keeps the choice for this browser. */
export async function chooseLanguage(language: Language): Promise<void> {
  savePreferences(storage(), { ...readPreferences(storage()), language });
  await setLanguage(language);
}

/**
 * Applies the instance's defaults again, right now. The settings page calls
 * it after a save, so the look and the language follow without a reload.
 */
export async function reapplyInstancePreferences(
  session: ReturnType<typeof useSession>,
): Promise<void> {
  const local = readPreferences(storage());
  const settings = session.settings;
  if (!settings) return;
  applyLook(
    document.documentElement,
    effectiveAppearance(settings.appearance, local),
  );
  await setLanguage(effectiveLanguage(settings.language, local));
}
