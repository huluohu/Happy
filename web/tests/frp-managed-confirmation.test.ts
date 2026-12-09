import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { compileScript, parse } from "@vue/compiler-sfc";
import ts from "typescript";
import { createRenderer, h, nextTick, type Component } from "vue";
import { messages } from "../src/locales.ts";

const require = createRequire(import.meta.url);
const { descriptor } = parse(
  readFileSync(new URL("../src/FRPVisitorPanel.vue", import.meta.url), "utf8"),
);
const script = compileScript(descriptor, { id: "frp", inlineTemplate: true });
const code = ts.transpileModule(script.content, {
  compilerOptions: {
    module: ts.ModuleKind.CommonJS,
    target: ts.ScriptTarget.ES2022,
  },
}).outputText;
const owner = "a".repeat(64);
const session = "b".repeat(64);
const rev1 = "1".repeat(32);
const rev2 = "2".repeat(32);
type Role = "relay" | "connector" | "visitor" | "connector-secondary";
type Node = {
  props: Record<string, unknown>;
  children: Node[];
  parent?: Node;
};
const node = (): Node => ({ props: {}, children: [] });

function mount(role: Role, fetcher: typeof fetch) {
  const exports: Record<string, unknown> = {};
  runInNewContext(code, {
    exports,
    require(name: string) {
      if (name === "vue") return require(name);
      if (name === "./api")
        return { managementHeaders: () => ({ "X-Happy-Session": session }) };
      if (name === "./locales") return { messages };
      throw Error(name);
    },
    AbortController,
    AbortSignal,
    fetch: fetcher,
    setTimeout,
    clearTimeout,
  });
  const renderer = createRenderer<Node, Node>({
    createElement: node,
    createText: node,
    createComment: node,
    setText() {},
    setElementText() {},
    parentNode: (n) => n.parent ?? null,
    nextSibling: (n) =>
      n.parent?.children[n.parent.children.indexOf(n) + 1] ?? null,
    patchProp(n, key, _current, next) {
      n.props[key] = next;
    },
    insert(n, p, a) {
      if (n.parent)
        n.parent.children = n.parent.children.filter((x) => x !== n);
      n.parent = p;
      const i = a ? p.children.indexOf(a) : -1;
      if (i < 0) p.children.push(n);
      else p.children.splice(i, 0, n);
    },
    remove(n) {
      if (n.parent)
        n.parent.children = n.parent.children.filter((x) => x !== n);
    },
  });
  const root = node();
  const app = renderer.createApp({
    render: () =>
      h(exports.default as Component, { role, session, owner, locale: "en" }),
  });
  app.mount(root);
  const prefix = role === "visitor" ? "frp-managed" : "frp-" + role;
  const find = (n: Node, id: string): Node | undefined =>
    n.props.id === id
      ? n
      : n.children.map((child) => find(child, id)).find(Boolean);
  const get = (suffix: string) => find(root, prefix + "-" + suffix);
  return {
    app,
    get,
    async click(suffix: string) {
      const target = get(suffix);
      assert.ok(target, suffix);
      assert.notEqual(target.props.disabled, true);
      await (target.props.onClick as () => void | Promise<void>)();
      await flush();
    },
  };
}
const flush = async () => {
  await new Promise<void>((resolve) => setImmediate(resolve));
  await nextTick();
};

test("exact connector B confirmation is discarded if fresh role revision changes, then retry is newly reviewed", async () => {
  const calls: { method: string; body?: string }[] = [];
  let current = rev1;
  const m = mount("connector-secondary", async (path, init) => {
    assert.equal(path, "/api/frp-peer/connector-secondary");
    const method = init!.method!;
    calls.push({ method, body: init!.body?.toString() });
    return Response.json({
      state: method === "POST" ? "starting" : "failed",
      revision: current,
    });
  });
  try {
    await flush();
    await m.click("start");
    current = rev2;
    await m.click("confirm");
    assert.deepEqual(
      calls.map(({ method }) => method),
      ["GET", "GET"],
    );
    assert.equal(m.get("state")?.props["data-state"], "failed");
    assert.ok(!m.get("confirm"));
    await m.click("start");
    await m.click("confirm");
    assert.deepEqual(
      calls.map(({ method }) => method),
      ["GET", "GET", "GET", "POST"],
    );
    assert.deepEqual(JSON.parse(calls.at(-1)!.body!), {
      action: "start",
      revision: rev2,
      confirm: true,
    });
  } finally {
    m.app.unmount();
  }
});

test("unavailable same-role read blocks confirmation without attempting a POST", async () => {
  const calls: string[] = [];
  const m = mount("visitor", async (path, init) => {
    assert.equal(path, "/api/frp-peer/visitor");
    calls.push(init!.method!);
    if (calls.length === 1)
      return Response.json({ state: "failed", revision: rev1 });
    return new Response(null, { status: 503 });
  });
  try {
    await flush();
    await m.click("start");
    await m.click("confirm");
    assert.deepEqual(calls, ["GET", "GET"]);
    assert.ok(!m.get("confirm"));
    assert.ok(!m.get("start"));
  } finally {
    m.app.unmount();
  }
});

test("lost relay response is reconciled against the exact role without replay", async () => {
  const calls: string[] = [];
  const m = mount("relay", async (path, init) => {
    assert.equal(path, "/api/frp-peer/relay");
    calls.push(init!.method!);
    if (init!.method === "POST") throw Error("reply lost");
    return calls.length > 2
      ? Response.json({ state: "starting", revision: rev2 })
      : Response.json({ state: "failed", revision: rev1 });
  });
  try {
    await flush();
    await m.click("start");
    await m.click("confirm");
    assert.deepEqual(calls, ["GET", "GET", "POST", "GET"]);
    assert.equal(m.get("state")?.props["data-state"], "starting");
    assert.ok(!m.get("confirm"));
  } finally {
    m.app.unmount();
  }
});
