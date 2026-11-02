import test from "node:test";
import assert from "node:assert/strict";
import {
  readPreferences,
  safeName,
  formatLocale,
  moveOrb,
} from "../src/preferences.ts";
import { messages, localeKeys } from "../src/locales.ts";
import { assets } from "../src/assets.ts";
import { existsSync } from "node:fs";
test("bad storage values cannot select unknown themes, locale or control-text names", () => {
  const p = readPreferences(
    '{"theme":"old","locale":"xx","name":"x\\u202Ey","orb":true}',
  );
  assert.equal(p.theme, "jize");
  assert.equal(p.locale, "zh-Hans");
  assert.equal(p.name, "xy");
  assert.equal(readPreferences("invalid").orb, true);
  assert.equal(safeName("a".repeat(49)).length, 32);
});
test("all six locale dictionaries contain the same complete message keys", () => {
  assert.equal(localeKeys.length, 6);
  for (const locale of localeKeys) {
    assert.deepEqual(
      Object.keys(messages[locale]).sort(),
      Object.keys(messages.en).sort(),
    );
    assert.ok(Object.values(messages[locale]).every((v) => v.length > 0));
  }
  assert.equal(formatLocale("lzh-Hant"), "zh-TW");
});
test("keyboard and drag movement clamp and snap to safe viewport edges", () => {
  assert.deepEqual(moveOrb(-100, 9999, 320, 640), { edge: "left", y: 560 });
  assert.deepEqual(moveOrb(280, 80, 320, 640), { edge: "right", y: 80 });
});
test("every candidate, motif and all nine state resources exist", () => {
  for (const path of Object.values(assets).flatMap((v) => Object.values(v))) {
    assert.ok(existsSync(new URL("../public" + path, import.meta.url)), path);
  }
  assert.equal(Object.keys(assets.orbs).length, 9);
});
