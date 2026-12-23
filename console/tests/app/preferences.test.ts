import { describe, expect, it } from "vitest";
import {
  defaultAppearance,
  effectiveAppearance,
  effectiveLanguage,
  readPreferences,
  savePreferences,
} from "../../src/app/preferences";
import { applyLook, lookOf } from "../../src/app/theme";

// Only the two calls the code makes; a Storage has more than that.
type Memory = Pick<Storage, "getItem" | "setItem">;

function storage(initial = ""): Memory {
  const map = new Map<string, string>([["happy.preferences.v1", initial]]);
  return {
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => void map.set(key, value),
  };
}

describe("preferences kept by the browser", () => {
  it("reads only what it recognises", () => {
    expect(readPreferences(storage(""))).toEqual({});
    expect(readPreferences(storage("not json"))).toEqual({});
    expect(readPreferences(storage("[1,2]"))).toEqual({});
    expect(
      readPreferences(
        storage(
          '{"language":"de","appearance":{"theme":"neon","brand":"yaolu"},"other":1}',
        ),
      ),
    ).toEqual({ appearance: { brand: "yaolu" } });
    expect(
      readPreferences(
        storage('{"language":"eo","appearance":{"theme":"dark"}}'),
      ),
    ).toEqual({
      language: "eo",
      appearance: { theme: "dark" },
    });
  });

  it("round-trips, and survives a browser that refuses to keep it", () => {
    const store = storage();
    savePreferences(store, { language: "fr", appearance: { brand: "molin" } });
    expect(readPreferences(store)).toEqual({
      language: "fr",
      appearance: { brand: "molin" },
    });
    const refusing: Pick<Storage, "setItem"> = {
      setItem: () => {
        throw new Error("QuotaExceededError");
      },
    };
    expect(() => savePreferences(refusing, { language: "fr" })).not.toThrow();
  });

  it("lets the browser's choice win over the instance, field by field", () => {
    const instance = { theme: "dark", brand: "cangqiu" } as const;
    expect(effectiveAppearance(instance, {})).toEqual(instance);
    expect(
      effectiveAppearance(instance, { appearance: { brand: "yaolu" } }),
    ).toEqual({ theme: "dark", brand: "yaolu" });
    expect(effectiveLanguage("en", {})).toBe("en");
    expect(effectiveLanguage("en", { language: "eo" })).toBe("eo");
    expect(defaultAppearance()).toEqual({ theme: "system", brand: "jize" });
  });
});

describe("the look", () => {
  it("maps the appearance onto a palette and a half", () => {
    expect(lookOf({ theme: "system", brand: "jize" })).toEqual({
      palette: "jize",
    });
    expect(lookOf({ theme: "light", brand: "jize" })).toEqual({
      palette: "jize",
      mode: "light",
    });
    expect(lookOf({ theme: "light", brand: "molin" })).toEqual({
      palette: "jize",
      mode: "dark",
    });
    expect(lookOf({ theme: "system", brand: "cangqiu" })).toEqual({
      palette: "cangqiu",
      mode: "dark",
    });
    expect(lookOf({ theme: "dark", brand: "yaolu" })).toEqual({
      palette: "yaolu",
      mode: "light",
    });
  });

  it("is set on the document element, and a system setting clears the pinned half", () => {
    const root = document.createElement("html");
    applyLook(root, { theme: "dark", brand: "jize" });
    expect(root.dataset).toEqual({ palette: "jize", mode: "dark" });
    applyLook(root, { theme: "system", brand: "yaolu" });
    expect(root.dataset).toEqual({ palette: "yaolu", mode: "light" });
    applyLook(root, { theme: "system", brand: "jize" });
    expect(root.dataset).toEqual({ palette: "jize" });
  });
});
