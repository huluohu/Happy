import test from "node:test";
import assert from "node:assert/strict";
import { readFile, mkdtemp, mkdir, writeFile, cp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";

const source = new URL("../web/src/themes.json", import.meta.url);
test("generator derives every theme and name from the canonical source", async () => {
  const { generate } = await import("./generate-business-auth-theme.mjs");
  const tokens = JSON.parse(await readFile(source, "utf8"));
  const names = JSON.parse(
    await readFile(
      new URL("../web/src/theme-names.json", import.meta.url),
      "utf8",
    ),
  );
  const result = generate(tokens, names);
  for (const theme of ["molin", "jize", "cangqiu", "yaolu"]) {
    const block = result.css.match(
      new RegExp(`\\[data-theme="${theme}"\\] \\{([^}]+)\\}`),
    )[1];
    for (const role of [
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
    ])
      assert.ok(
        block.includes(`--${role}: ${tokens.themes[theme][role]};`),
        `${theme}/${role}`,
      );
  }
  assert.deepEqual(JSON.parse(result.names), names.locales);
  assert.ok(result.css.includes("@media (prefers-color-scheme: dark)"));
  for (const [selector, theme] of [
    [":root", "jize"],
    [':root[data-theme="system"]', "molin"],
  ])
    assert.ok(
      result.css.includes(
        `${selector} {\n  color-scheme: ${theme === "molin" ? "dark" : "light"};`,
      ),
    );
  assert.throws(() =>
    generate(
      {
        ...tokens,
        themes: {
          ...tokens.themes,
          molin: {
            ...tokens.themes.molin,
            focus: "red; background:url(https://evil.test)",
          },
        },
      },
      names,
    ),
  );
  assert.throws(() => generate(tokens, names, ["missingRole"]));
});
test("--check rejects stale artifacts without changing them", async () => {
  const root = await mkdtemp(path.join(tmpdir(), "happy-auth-theme-"));
  try {
    await mkdir(path.join(root, "scripts"));
    await mkdir(path.join(root, "web/src"), { recursive: true });
    await mkdir(path.join(root, "internal/core/business_auth_ui"), {
      recursive: true,
    });
    for (const name of ["themes.json", "theme-names.json"])
      await cp(
        new URL("../web/src/" + name, import.meta.url),
        path.join(root, "web/src", name),
      );
    await cp(
      new URL("./generate-business-auth-theme.mjs", import.meta.url),
      path.join(root, "scripts/generate-business-auth-theme.mjs"),
    );
    const run = (flag) =>
      spawnSync(
        process.execPath,
        [path.join(root, "scripts/generate-business-auth-theme.mjs"), flag],
        { encoding: "utf8" },
      );
    assert.equal(run("--write").status, 0);
    assert.equal(run("--check").status, 0);
    for (const name of ["theme.generated.css", "theme-names.generated.json"]) {
      assert.equal(run("--write").status, 0);
      const file = path.join(root, "internal/core/business_auth_ui", name);
      await writeFile(file, "stale");
      assert.notEqual(run("--check").status, 0);
      assert.equal(await readFile(file, "utf8"), "stale");
    }
    assert.notEqual(run("").status, 0);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
