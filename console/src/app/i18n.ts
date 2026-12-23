import { createI18n } from "vue-i18n";

export const languages = [
  "zh-Hans",
  "zh-Hant",
  "lzh-Hant",
  "en",
  "fr",
  "eo",
] as const;
export type Language = (typeof languages)[number];
/** Simplified Chinese is the base: every message is written there first. */
export const baseLanguage: Language = "zh-Hans";

/** Each language is named in itself, in every interface language. */
export const languageNames: Record<Language, string> = {
  "zh-Hans": "简体中文",
  "zh-Hant": "繁體中文",
  "lzh-Hant": "繁體文言",
  en: "English",
  fr: "Français",
  eo: "Esperanto",
};

export function isLanguage(value: unknown): value is Language {
  return (languages as readonly unknown[]).includes(value);
}

type MessageTree = { [key: string]: string | MessageTree };
/** Messages of one language, by file name: common, auth, shell, … */
export type Messages = Record<string, MessageTree>;

const base = import.meta.glob<MessageTree>("../locales/zh-Hans/*.json", {
  eager: true,
  import: "default",
});
const others = import.meta.glob<{ default: MessageTree }>([
  "../locales/zh-Hant/*.json",
  "../locales/lzh-Hant/*.json",
  "../locales/en/*.json",
  "../locales/fr/*.json",
  "../locales/eo/*.json",
]);

function namespace(path: string): string {
  return path.slice(path.lastIndexOf("/") + 1).replace(/\.json$/, "");
}

const baseMessages: Messages = {};
for (const [path, tree] of Object.entries(base))
  baseMessages[namespace(path)] = tree;

export const i18n = createI18n({
  legacy: false,
  locale: baseLanguage,
  fallbackLocale: baseLanguage,
  // The base language is part of the bundle; the others load when first used.
  messages: { [baseLanguage]: baseMessages },
});

// createI18n types its messages by the one language it starts with; the
// instance takes all six as they load.
const catalog = i18n.global as unknown as {
  availableLocales: string[];
  setLocaleMessage(language: Language, messages: Messages): void;
  locale: { value: Language };
};

const loading = new Map<Language, Promise<void>>();

async function ensureMessages(language: Language): Promise<void> {
  if (language === baseLanguage || catalog.availableLocales.includes(language))
    return;
  let pending = loading.get(language);
  if (!pending) {
    pending = Promise.all(
      Object.entries(others)
        .filter(([path]) => path.includes(`/locales/${language}/`))
        .map(([path, load]) =>
          load().then((tree) => [namespace(path), tree.default] as const),
        ),
    ).then((entries) =>
      catalog.setLocaleMessage(language, Object.fromEntries(entries)),
    );
    loading.set(language, pending);
  }
  await pending;
}

/** Switches the interface language once its messages are in hand. */
export async function setLanguage(language: Language): Promise<void> {
  await ensureMessages(language);
  catalog.locale.value = language;
  // So that assistive technology reads the page in the right language.
  document.documentElement.lang = language;
}
