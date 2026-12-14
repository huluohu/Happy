import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { runInNewContext } from "node:vm";
import test from "node:test";
import { compileScript, parse } from "@vue/compiler-sfc";
import { createRenderer, createSSRApp, h, nextTick } from "vue";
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

test("first owner gets the interactive command only, never a web credential prompt", async () => {
  for (const locale of locales) {
    for (const mode of ["bootstrap-token", "local-account", "recovery"]) {
      const html = await renderToString(
        createSSRApp(exports.default as Parameters<typeof createSSRApp>[0], {
          mode,
          locale,
        }),
      );
      assert.doesNotMatch(
        html,
        /INPUTJSON|-identity-input|<input|<textarea|<form/,
      );
      if (mode === "bootstrap-token") {
        const policy = "happy password-policy-check --file POLICYJSON";
        const init =
          "happy -data DATADIR -identity-action initialize-interactive -password-policy POLICYJSON";
        assert.ok(
          html.includes(policy) && html.indexOf(policy) < html.indexOf(init),
        );
        assert.match(html, /<button type="button"/);
      } else assert.doesNotMatch(html, /password-policy-check|<button/);
    }
  }
});

test("file alternative is explicit, mutually exclusive and forgotten on mode changes", async () => {
  type Element = {
    tag: string;
    text: string;
    children: Element[];
    parent?: Element;
    click?: () => void;
  };
  const make = (tag: string, text = ""): Element => ({
    tag,
    text,
    children: [],
  });
  const root = make("root");
  const renderer = createRenderer<Element, Element>({
    createElement: (tag) => make(tag),
    createText: (text) => make("#text", text),
    createComment: () => make("#comment"),
    setText: (node, text) => {
      node.text = text;
    },
    setElementText: (node, text) => {
      node.text = text;
      node.children = [];
    },
    patchProp(node, key, _, value) {
      if (key === "onClick") node.click = value;
    },
    insert(node, parent, anchor) {
      node.parent = parent;
      parent.children.splice(
        anchor ? parent.children.indexOf(anchor) : parent.children.length,
        0,
        node,
      );
    },
    remove(node) {
      const siblings = node.parent!.children;
      siblings.splice(siblings.indexOf(node), 1);
    },
    parentNode: (node) => node.parent ?? null,
    nextSibling(node) {
      const siblings = node.parent?.children;
      return siblings?.[siblings.indexOf(node) + 1] ?? null;
    },
  });
  const render = (mode: string) =>
    renderer.render(
      h(exports.default as Parameters<typeof createSSRApp>[0], {
        mode,
        locale: "en",
      }),
      root,
    );
  const all = (n: Element): Element[] => [n, ...n.children.flatMap(all)];
  const text = () =>
    all(root)
      .map((n) => n.text)
      .join(" ");
  const toggle = async () => {
    all(root).find((n) => n.tag === "button")!.click!();
    await nextTick();
  };
  render("bootstrap-token");
  await toggle();
  assert.match(
    text(),
    /initialize -identity-input INPUTJSON -password-policy POLICYJSON/,
  );
  assert.doesNotMatch(text(), /initialize-interactive/);
  await toggle();
  assert.match(text(), /initialize-interactive/);
  assert.doesNotMatch(text(), /INPUTJSON/);
  await toggle();
  render("local-account");
  assert.doesNotMatch(
    text(),
    /-identity-action|INPUTJSON|password-policy-check/,
  );
  assert.match(text(), /-recovery-inspect/);
  render("bootstrap-token");
  assert.match(text(), /initialize-interactive/);
  assert.doesNotMatch(text(), /INPUTJSON/);
});
