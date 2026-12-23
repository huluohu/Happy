import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createPinia, setActivePinia } from "pinia";
import { mount } from "@vue/test-utils";
import {
  baseLanguage,
  i18n,
  languages,
  languageNames,
  setLanguage,
} from "../../../src/app/i18n";
import LanguageSwitch from "../../../src/components/ui/LanguageSwitch.vue";

describe("the language switch", () => {
  beforeEach(() => setActivePinia(createPinia()));
  afterEach(() => {
    localStorage.clear();
    void setLanguage(baseLanguage);
  });

  it("is named, and offers each language in its own words", () => {
    const switcher = mount(LanguageSwitch, { global: { plugins: [i18n] } });
    expect(switcher.get("select").attributes("aria-label")).toBe("语言");
    expect(switcher.findAll("option").map((option) => option.text())).toEqual(
      languages.map((l) => languageNames[l]),
    );
  });

  it("switches the interface and keeps the choice for this browser", async () => {
    const switcher = mount(LanguageSwitch, { global: { plugins: [i18n] } });
    await switcher.get("select").setValue("en");
    // The language's messages load the first time it is used.
    await vi.waitFor(() => expect(i18n.global.locale.value).toBe("en"));
    expect(
      JSON.parse(localStorage.getItem("happy.preferences.v1") ?? "{}"),
    ).toEqual({ language: "en" });
    // Assistive technology reads the page in the language chosen.
    expect(document.documentElement.lang).toBe("en");
  });
});
