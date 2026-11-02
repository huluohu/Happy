import { readFileSync } from "node:fs";
import test from "node:test";
import assert from "node:assert/strict";
import data from "../src/themes.json" with { type: "json" };
import names from "../src/theme-names.json" with { type: "json" };
function lum(hex: string) {
  const c = hex
    .slice(1)
    .match(/../g)!
    .map((v) => parseInt(v, 16) / 255)
    .map((v) => (v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return c[0] * 0.2126 + c[1] * 0.7152 + c[2] * 0.0722;
}
function ratio(a: string, b: string) {
  const x = lum(a),
    y = lum(b);
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}
test("all four source themes retain complete semantic roles and accessible baseline contrast", () => {
  assert.deepEqual(Object.keys(data.themes), [
    "molin",
    "jize",
    "cangqiu",
    "yaolu",
  ]);
  for (const [name, t] of Object.entries(data.themes)) {
    assert.deepEqual(
      Object.keys(t).sort(),
      Object.keys(data.themes.jize).sort(),
    );
    for (const role of [
      "text",
      "muted",
      "success",
      "warning",
      "danger",
      "info",
    ] as const)
      assert.ok(ratio(t[role], t.surface) >= 4.5, `${name} ${role}`);
    assert.ok(ratio(t.onAccent, t.accent) >= 4.5, name + " button");
    assert.ok(ratio(t.control, t.surface) >= 3, name + " control");
    assert.ok(ratio(t.focus, t.bg) >= 3, name + " focus");
  }
  for (const values of Object.values(names.locales))
    assert.deepEqual(Object.keys(values), Object.keys(data.themes));
});

test("application CSS resolves every variable through canonical theme or local declarations", () => {
  const css = ["style.css", "console.css"]
    .map((name) =>
      readFileSync(new URL("../src/" + name, import.meta.url), "utf8"),
    )
    .join("\n");
  const themes = JSON.parse(
    readFileSync(new URL("../src/themes.json", import.meta.url), "utf8"),
  );
  const local = new Set(
    [...css.matchAll(/--([a-zA-Z0-9-]+)\s*:/g)].map((match) => match[1]),
  );
  for (const match of css.matchAll(/var\(--([a-zA-Z0-9-]+)/g)) {
    assert.ok(
      local.has(match[1]) ||
        Object.values(themes.themes).every(
          (theme) => match[1] in (theme as object),
        ),
      `Undefined token: ${match[1]}`,
    );
  }
});

test("console surfaces keep readable semantic text and quieter accessible field borders", () => {
  for (const [name, theme] of Object.entries(data.themes)) {
    const t = theme as unknown as Record<string, string>;
    for (const role of ["surfaceSubtle", "hairline", "fieldBorder"])
      assert.ok(t[role], `${name}: missing console role ${role}`);
    for (const role of [
      "text",
      "muted",
      "success",
      "warning",
      "danger",
      "info",
    ])
      assert.ok(
        ratio(t[role], t.surfaceSubtle) >= 4.5,
        `${name}: ${role} on subtle surface`,
      );
    assert.ok(ratio(t.fieldBorder, t.surface) >= 3, `${name}: field boundary`);
    assert.ok(
      ratio(t.hairline, t.surfaceSubtle) > 1.12,
      `${name}: decorative divider remains visible`,
    );
  }
});
