import { readFile, writeFile } from "node:fs/promises";

const roles = [
  "bg",
  "surface",
  "text",
  "muted",
  "accent",
  "accentHover",
  "onAccent",
  "fieldBorder",
  "focus",
  "danger",
  "line",
  "disabledBg",
  "disabledText",
];
const themes = ["molin", "jize", "cangqiu", "yaolu"];
const locales = ["zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"];
export function generate(tokens, names, selectedRoles = roles) {
  for (const role of selectedRoles)
    if (!roles.includes(role)) throw new Error("Unknown theme role");
  const px = (value) => {
    if (!Number.isFinite(value) || value < 0 || value > 1024)
      throw new Error("Invalid geometry");
    return value + "px";
  };
  const themeBlock = (selector, theme) =>
    `${selector} {\n  color-scheme: ${theme === "molin" || theme === "cangqiu" ? "dark" : "light"};\n${selectedRoles
      .map((role) => {
        const color = tokens.themes[theme][role];
        if (typeof color !== "string" || !/^#[0-9a-f]{6}$/i.test(color))
          throw new Error("Invalid theme color");
        return `  --${role}: ${color};`;
      })
      .join("\n")}\n}\n`;
  const s = tokens.shared;
  let css =
    "/* Generated from web/src/themes.json. Do not edit. */\n:root {\n" +
    s.space.map((v) => `  --space-${v}: ${px(v)};`).join("\n") +
    "\n";
  for (const [name, value] of Object.entries({
    controlRadius: s.radius.control,
    panelRadius: s.radius.panel,
    borderWidth: s.borderWidth,
    focusWidth: s.focusWidth,
    focusOffset: s.focusOffset,
    touchTarget: Math.max(44, s.touchTarget),
    bodySize: s.fontSize.body,
    titleSize: s.fontSize.page,
  }))
    css += `  --${name}: ${px(value)};\n`;
  if (
    !Number.isFinite(s.lineHeight.body) ||
    s.lineHeight.body < 1 ||
    s.lineHeight.body > 3
  )
    throw new Error("Invalid line height");
  css += `  --bodyLineHeight: ${s.lineHeight.body};\n}\n`;
  css += themeBlock(":root", "jize");
  css +=
    "@media (prefers-color-scheme: dark) {\n" +
    themeBlock(':root[data-theme="system"]', "molin") +
    "}\n";
  for (const theme of themes)
    css += themeBlock(`[data-theme="${theme}"]`, theme);
  const outputNames = {};
  for (const locale of locales) {
    outputNames[locale] = {};
    for (const theme of themes) {
      const name = names.locales?.[locale]?.[theme];
      if (typeof name !== "string" || !name.trim() || name.length > 120)
        throw new Error("Invalid canonical theme name");
      outputNames[locale][theme] = name;
    }
  }
  return { css, names: JSON.stringify(outputNames, null, 2) + "\n" };
}
async function main() {
  const flag = process.argv[2];
  if (process.argv.length !== 3 || !["--write", "--check"].includes(flag))
    throw new Error("Use --write or --check");
  const root = new URL("../", import.meta.url);
  const tokens = JSON.parse(
    await readFile(new URL("web/src/themes.json", root), "utf8"),
  );
  const names = JSON.parse(
    await readFile(new URL("web/src/theme-names.json", root), "utf8"),
  );
  const result = generate(tokens, names);
  for (const [name, content] of [
    ["theme.generated.css", result.css],
    ["theme-names.generated.json", result.names],
  ]) {
    const target = new URL("internal/core/business_auth_ui/" + name, root);
    if (flag === "--write") await writeFile(target, content);
    else if ((await readFile(target, "utf8")) !== content)
      throw new Error("Stale visitor auth artifact: " + name);
  }
}
if (import.meta.main)
  main().catch((e) => {
    console.error(e.message);
    process.exitCode = 1;
  });
