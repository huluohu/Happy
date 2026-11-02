import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { runInNewContext } from "node:vm";
import test from "node:test";
import { compileScript, parse } from "@vue/compiler-sfc";
import { createSSRApp } from "vue";
import { renderToString } from "@vue/server-renderer";
import ts from "typescript";
import { messages } from "../src/locales.ts";
import { locales } from "../src/preferences.ts";

const require = createRequire(import.meta.url);
const { descriptor } = parse(
  readFileSync(
    new URL("../src/LocalIdentityGuide.vue", import.meta.url),
    "utf8",
  ),
);
const compiled = compileScript(descriptor, {
  id: "local-guide-test",
  inlineTemplate: true,
});
const code = ts.transpileModule(compiled.content, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022,
  },
}).outputText;
const exports: Record<string, unknown> = {};
runInNewContext(code, {
  exports,
  require: (name: string) => {
    if (name === "./locales") return { messages };
    if (name === "vue") return require("vue");
    throw new Error("unexpected component dependency");
  },
});

test("actual guide render never offers unqualified recover/resume in any locale or auth mode", async () => {
  for (const locale of locales) {
    for (const mode of ["bootstrap-token", "local-account", "recovery"]) {
      const html = await renderToString(
        createSSRApp(exports.default as Parameters<typeof createSSRApp>[0], {
          mode,
          locale,
        }),
      );
      assert.doesNotMatch(html, /-identity-action\s+(?:recover|resume)/);
      if (mode === "bootstrap-token")
        assert.match(html, /-identity-action\s+initialize/);
      else assert.doesNotMatch(html, /-identity-action/);
      assert.ok(html.includes(messages[locale].localGuideInterrupted));
    }
  }
});
