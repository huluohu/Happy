import { describe, expect, it } from "vitest";
import { i18n, languages, setLanguage, baseLanguage } from "../../src/app/i18n";

const files = import.meta.glob<Record<string, Record<string, unknown>>>(
  "../../src/locales/*/*.json",
  { eager: true, import: "default" },
);

function byLocale(): Record<string, Record<string, Record<string, unknown>>> {
  const out: Record<string, Record<string, Record<string, unknown>>> = {};
  for (const [path, messages] of Object.entries(files)) {
    const [locale, file] = path.replace("../../src/locales/", "").split("/");
    (out[locale] ??= {})[file.replace(/\.json$/, "")] = messages;
  }
  return out;
}

// A message is a plain string, a compiled function or, as the build plugin
// emits it, a message syntax tree: an object with a numeric `type` and a `body`.
type Tree = Record<string, unknown>;
function isMessage(value: unknown): boolean {
  if (typeof value === "string" || typeof value === "function") return true;
  return (
    !!value &&
    typeof value === "object" &&
    typeof (value as Tree).type === "number" &&
    "body" in value
  );
}
function isNamespace(value: unknown): value is Tree {
  return !!value && typeof value === "object" && !isMessage(value);
}

// Every path at which a message sits.
function paths(tree: unknown, prefix = ""): string[] {
  return isNamespace(tree)
    ? Object.entries(tree).flatMap(([key, value]) =>
        paths(value, `${prefix}${key}.`),
      )
    : [prefix];
}

// The messages that are still plain text; compiled ones cannot be empty.
function texts(tree: unknown): string[] {
  if (typeof tree === "string") return [tree];
  return isNamespace(tree) ? Object.values(tree).flatMap(texts) : [];
}

describe("messages", () => {
  const all = byLocale();
  const base = all["zh-Hans"];

  it("every language carries exactly the base language's messages", () => {
    expect(Object.keys(all).sort()).toEqual([...languages].sort());
    for (const language of languages) {
      expect(Object.keys(all[language]).sort(), language).toEqual(
        Object.keys(base).sort(),
      );
      for (const [file, tree] of Object.entries(base)) {
        expect(
          paths(all[language][file]).sort(),
          `${language}/${file}`,
        ).toEqual(paths(tree).sort());
      }
    }
  });

  it("no message is left empty", () => {
    for (const [file, tree] of Object.entries(base)) {
      for (const text of texts(tree))
        expect(text.trim().length > 0, file).toBe(true);
    }
  });

  it("every language renders its messages, with what they interpolate", async () => {
    for (const language of languages) {
      await setLanguage(language);
      const text = i18n.global.t("auth.setup.error.password_invalid", {
        min: 12,
      });
      expect(text, language).toContain("12");
      expect(text, language).not.toMatch(/[{}]/);
      expect(i18n.global.t("shell.nav.overview"), language).not.toBe(
        "shell.nav.overview",
      );
    }
    await setLanguage(baseLanguage);
  });
});
