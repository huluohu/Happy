import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { runInNewContext } from "node:vm";
import { compileScript, parse } from "@vue/compiler-sfc";
import { createRenderer, createSSRApp, reactive, nextTick, h } from "vue";
import { renderToString } from "@vue/server-renderer";
import ts from "typescript";
import { BlobArtifact } from "../src/download-artifact.ts";
import * as model from "../src/icon-library-model.ts";
import { iconMessages } from "../src/icon-library-locales.ts";
import { messages } from "../src/locales.ts";
import { locales, formatLocale, type Locale } from "../src/preferences.ts";
Object.defineProperty(globalThis, "Document", {
  value: class {},
  configurable: true,
});
Object.defineProperty(globalThis, "ShadowRoot", {
  value: class {},
  configurable: true,
});
const require = createRequire(import.meta.url);
let focused = "";
let conversions = 0;
function component(file: string) {
  const { descriptor } = parse(
    readFileSync(new URL("../src/" + file, import.meta.url), "utf8"),
  );
  const compiled = compileScript(descriptor, {
    id: file,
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
    Intl,
    Date,
    AbortController,
    btoa: (value: string) => {
      conversions++;
      return globalThis.btoa(value);
    },
    document: {
      getElementById: (id: string) => ({
        focus() {
          focused = id;
        },
      }),
    },
    require: (name: string) => {
      if (name === "vue") return require("vue");
      if (name === "./download-artifact") return { BlobArtifact };
      if (name === "./icon-library-model") return model;
      if (name === "./icon-library-locales") return { iconMessages };
      if (name === "./locales") return { messages };
      if (name === "./preferences") return { formatLocale };
      if (name === "./ApprovalReview.vue")
        return { default: component("ApprovalReview.vue") };
      throw Error(name);
    },
  });
  return exports.default as Parameters<typeof createSSRApp>[0];
}
const view = component("IconLibraryView.vue");
const item = {
  id: "i-" + "a".repeat(32),
  name: "Home",
  tags: [],
  hash: "c".repeat(64),
  mediaType: "image/svg+xml",
  revision: 1,
  deleted: false,
  builtin: false,
};
const plan = {
  id: "p-" + "b".repeat(32),
  operation: "update",
  version: 1,
  before: item,
  after: { ...item, revision: 2 },
  expires: "2099-01-01T00:00:00Z",
  digest: "d".repeat(64),
};
type N = {
  type: string;
  props: Record<string, unknown>;
  children: N[];
  parent?: N;
  text?: string;
  value?: unknown;
  _value?: unknown;
  options?: N[];
  getRootNode: () => { activeElement: null };
  addEventListener: () => void;
  removeEventListener: () => void;
};
const make = (type: string): N => {
  const n: N = {
    type,
    props: {},
    children: [],
    getRootNode() {
      return { activeElement: null };
    },
    addEventListener() {},
    removeEventListener() {},
  };
  Object.defineProperty(n, "options", {
    get: () => n.children.filter((x) => x.type === "option"),
  });
  return n;
};
function mount(
  override?: model.IconTransport,
  downloadPng?: (
    item: model.IconItem,
    session: string,
    signal: AbortSignal,
  ) => Promise<Blob>,
) {
  const states: { state: model.IconState }[] = [],
    dirty: boolean[] = [],
    calls: string[] = [];
  let lost = false;
  const props = reactive({
    locale: "en" as Locale,
    active: true,
    blocked: false,
    ownerKey: "owner",
    identityKey: "identity",
    canManage: true,
    downloadPng,
    recovery: null as model.IconRecovery | null,
    transport: async <T>(path: string, body?: unknown) => {
      calls.push(path);
      if (override) return override<T>(path, body);
      if (path === "icons")
        return { items: [item], version: 1, blocked: false } as T;
      if (path === "icons/preview") return plan as T;
      if (lost) throw Error("lost");
      return {} as T;
    },
    onState: (v: { state: model.IconState }) => states.push(v),
    onDirty: (v: boolean) => dirty.push(v),
  });
  const renderer = createRenderer<N, N>({
    createElement: make,
    createText: (t) => ({ ...make("text"), text: t }),
    createComment: () => make("comment"),
    setText(n, t) {
      n.text = t;
    },
    setElementText(n, t) {
      n.text = t;
      n.children = [];
    },
    parentNode: (n) => n.parent ?? null,
    nextSibling: (n) =>
      n.parent?.children[n.parent.children.indexOf(n) + 1] ?? null,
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
    patchProp(n, k, _old, v) {
      n.props[k] = v;
      if (k === "value") n.value = n._value = v;
    },
  });
  const root = make("root"),
    app = renderer.createApp({ render: () => h(view, props) });
  app.mount(root);
  const nodes = (): N[] => {
    const walk = (n: N): N[] => [n, ...n.children.flatMap(walk)];
    return walk(root);
  };
  return {
    app,
    props,
    nodes,
    states,
    dirty,
    calls,
    set lost(v: boolean) {
      lost = v;
    },
  };
}
async function flush() {
  await nextTick();
  await new Promise((r) => setTimeout(r, 0));
  await nextTick();
}
async function click(n: N | undefined) {
  assert.ok(n);
  await (n.props.onClick as () => Promise<void>)();
  await flush();
}
const button = (nodes: N[], label: string) =>
  nodes.find((n) => n.type === "button" && n.text?.trim() === label);
test("all six locales render real controls and never expose recovery secrets", async () => {
  for (const locale of locales) {
    const html = await renderToString(
      createSSRApp(view, {
        locale,
        active: false,
        canManage: false,
        blocked: true,
        ownerKey: "owner",
        identityKey: "identity",
        recovery: {
          planId: plan.id,
          key: "secret-never-render",
          itemId: item.id,
          version: 2,
        },
        transport: async () => {
          throw Error("inactive");
        },
      }),
    );
    assert.ok(html.includes(iconMessages[locale].title));
    assert.ok(html.includes('id="icon-check"'));
    assert.ok(!html.includes("secret-never-render"));
  }
});
test("typing a composed accented query keeps the matching original icon label visible", async () => {
  const original = "Cafe\u0301";
  const m = mount(
    async <T>() =>
      ({
        items: [{ ...item, name: original }],
        version: 1,
        blocked: false,
      }) as T,
  );
  try {
    await flush();
    const input = m.nodes().find((n) => n.props.id === "icon-search");
    assert.ok(input);
    (input.props["onUpdate:modelValue"] as (value: string) => void)("CAFÉ");
    await flush();
    assert.deepEqual(
      m
        .nodes()
        .filter((n) => n.type === "strong")
        .map((n) => n.text),
      [original],
    );
    assert.deepEqual(m.calls, ["icons"], "search remains local");
  } finally {
    m.app.unmount();
  }
});
test("real view preview, cancel restores focus, blocked local discard and unknown receipt", async () => {
  const m = mount();
  await flush();
  await click(button(m.nodes(), "Edit"));
  const submit = () =>
    (
      m.nodes().find((n) => n.type === "form")!.props.onSubmit as (
        e: unknown,
      ) => Promise<void>
    )({ preventDefault() {} });
  await submit();
  await flush();
  assert.equal(focused, "icon-review");
  await click(button(m.nodes(), messages.en.cancel));
  assert.equal(focused, "icon-preview");
  await submit();
  await flush();
  m.lost = true;
  await click(button(m.nodes(), messages.en.execute));
  const saved = m.states.at(-1)!.state.recovery;
  assert.ok(saved);
  m.props.canManage = false;
  m.props.blocked = true;
  await flush();
  const count = m.calls.length;
  await click(m.nodes().find((n) => n.props.id === "icon-discard"));
  await click(m.nodes().find((n) => n.props.id === "icon-discard-confirm"));
  assert.equal(m.calls.length, count);
  assert.equal(m.dirty.at(-1), false);
  assert.deepEqual(m.states.at(-1)!.state.recovery, saved);
  assert.equal(focused, "icon-refresh");
  m.app.unmount();
});
test("identity transition drops local draft and previous owner's evidence", async () => {
  const m = mount();
  await flush();
  await click(button(m.nodes(), "Edit"));
  m.props.ownerKey = "different";
  m.props.identityKey = "other-session";
  await flush();
  assert.equal(m.dirty.at(-1), false);
  assert.equal(m.states.at(-1)!.state.recovery, null);
  m.app.unmount();
});
test("App binds icons to canonical workspace and keeps discard reachable before logout", () => {
  const source = readFileSync(
    new URL("../src/App.vue", import.meta.url),
    "utf8",
  );
  assert.match(source, /iconRecovery: iconRecovery.value/);
  assert.match(source, /iconRecovery.value = context.iconRecovery/);
  assert.match(source, /id !== "icons" && m.unknown/);
  assert.match(source, /getElementById\("icon-discard"\)/);
  assert.match(source, /beforeunload", protectIconDraft/);
});

test("editing a name preserves existing comma-containing tags losslessly", async () => {
  let body: unknown;
  const m = mount(async <T>(path: string, value?: unknown) => {
    if (path === "icons")
      return {
        items: [{ ...item, tags: ["a,b", "c"] }],
        version: 1,
        blocked: false,
      } as T;
    body = value;
    return {
      ...plan,
      before: { ...item, tags: ["a,b", "c"] },
      after: { ...plan.after, tags: ["a,b", "c"] },
    } as T;
  });
  await flush();
  await click(button(m.nodes(), "Edit"));
  await (
    m.nodes().find((n) => n.type === "form")!.props.onSubmit as (
      e: unknown,
    ) => Promise<void>
  )({ preventDefault() {} });
  await flush();
  assert.deepEqual((body as { tags: string[] }).tags, ["a,b", "c"]);
  m.app.unmount();
});
test("pending preview and file reads cannot repopulate draft after identity change", async () => {
  let finish!: (value: unknown) => void;
  const m = mount(async <T>(path: string) => {
    if (path === "icons")
      return { items: [item], version: 1, blocked: false } as T;
    return (await new Promise((r) => {
      finish = r;
    })) as T;
  });
  await flush();
  await click(button(m.nodes(), "Edit"));
  const pending = (
    m.nodes().find((n) => n.type === "form")!.props.onSubmit as (
      e: unknown,
    ) => Promise<void>
  )({ preventDefault() {} });
  await flush();
  m.props.ownerKey = "other";
  m.props.identityKey = "new";
  await flush();
  finish(plan);
  await pending;
  await flush();
  assert.equal(m.states.at(-1)!.state.awaiting, false);
  assert.equal(m.dirty.at(-1), false);
  assert.ok(!m.nodes().some((n) => n.props.id === "icon-review"));
  const conversionsBefore = conversions;
  let read!: (value: ArrayBuffer) => void;
  const upload = (
    m.nodes().find((n) => n.props.id === "icon-file")!.props.onChange as (
      e: unknown,
    ) => Promise<void>
  )({
    target: {
      files: [
        {
          size: 10,
          arrayBuffer: () =>
            new Promise<ArrayBuffer>((r) => {
              read = r;
            }),
        },
      ],
    },
  });
  await flush();
  assert.equal(m.dirty.at(-1), true);
  m.props.ownerKey = "third";
  m.props.identityKey = "third-session";
  await flush();
  read(new ArrayBuffer(10));
  await upload;
  await flush();
  assert.equal(m.dirty.at(-1), false);
  assert.equal(m.states.at(-1)!.state.awaiting, false);
  assert.equal(conversions, conversionsBefore);
  m.app.unmount();
});

test("same-identity file read succeeds and sends exact base64 bytes to preview", async () => {
  let body: unknown;
  const m = mount(async <T>(path: string, value?: unknown) => {
    if (path === "icons")
      return { items: [item], version: 1, blocked: false } as T;
    body = value;
    return plan as T;
  });
  await flush();
  await click(button(m.nodes(), "Edit"));
  const conversionsBefore = conversions;
  let read!: (value: ArrayBuffer) => void;
  const upload = (
    m.nodes().find((n) => n.props.id === "icon-file")!.props.onChange as (
      event: unknown,
    ) => Promise<void>
  )({
    target: {
      files: [
        {
          size: 4,
          arrayBuffer: () =>
            new Promise<ArrayBuffer>((resolve) => {
              read = resolve;
            }),
        },
      ],
    },
  });
  await flush();
  read(new Uint8Array([0, 127, 128, 255]).buffer);
  await upload;
  await flush();
  assert.ok(!m.nodes().some((n) => n.props.id === "icon-invalid"));
  await (
    m.nodes().find((n) => n.type === "form")!.props.onSubmit as (
      event: unknown,
    ) => Promise<void>
  )({ preventDefault() {} });
  await flush();
  assert.equal((body as { data?: string }).data, "AH+A/w==");
  assert.equal(conversions, conversionsBefore + 1);
  m.app.unmount();
});

test("mounted own PNG download needs an explicit preparation and withdraws on loss of context", async (t) => {
  const png = { ...item, mediaType: "image/png" as const, name: "Own PNG" };
  const svg = { ...item, id: "i-" + "f".repeat(32) };
  const trash = { ...png, id: "i-" + "b".repeat(32), deleted: true };
  const create = URL.createObjectURL,
    revoke = URL.revokeObjectURL;
  const urls: string[] = [],
    revoked: string[] = [];
  URL.createObjectURL = () => {
    const url = "blob:owned-" + urls.length;
    urls.push(url);
    return url;
  };
  URL.revokeObjectURL = (url) => {
    revoked.push(url);
  };
  t.after(() => {
    URL.createObjectURL = create;
    URL.revokeObjectURL = revoke;
  });
  let hold = false,
    release!: (blob: Blob) => void;
  const requests: { id: string; session: string; signal: AbortSignal }[] = [];
  const bytes = new Blob(["validated fixture bytes"], { type: "image/png" });
  const h = mount(
    async <T>() =>
      ({ items: [png, svg, trash], version: 1, blocked: false }) as T,
    (row, session, signal) => {
      requests.push({ id: row.id, session, signal });
      return hold
        ? new Promise<Blob>((resolve) => {
            release = resolve;
          })
        : Promise.resolve(bytes);
    },
  );
  t.after(() => h.app.unmount());
  await flush();
  const get = (id: string) => h.nodes().find((n) => n.props.id === id);
  assert.equal(requests.length, 0);
  assert.equal(get("icon-prepare-png-" + svg.id), undefined);
  assert.equal(get("icon-prepare-png-" + trash.id), undefined);
  await click(get("icon-prepare-png-" + png.id));
  assert.equal(requests.length, 1);
  assert.equal(requests[0]?.session, "identity");
  assert.equal(requests[0]?.id, png.id);
  assert.equal(get("icon-download-png")?.props.href, "blob:owned-0");
  assert.equal(get("icon-download-png")?.props.download, "happy-icon.png");
  hold = true;
  const pending = click(get("icon-prepare-png-" + png.id));
  await flush();
  assert.deepEqual(revoked, ["blob:owned-0"]);
  h.props.active = false;
  await flush();
  assert.equal(requests[1]?.signal.aborted, true);
  release(bytes);
  await pending;
  assert.equal(get("icon-download-png"), undefined);
  assert.equal(urls.length, 1);
});

test("returning to icons suppresses stale cards until the active catalog is verified", async () => {
  let reads = 0;
  let fail!: (reason: Error) => void;
  const m = mount(async <T>(path: string) => {
    assert.equal(path, "icons");
    reads++;
    if (reads === 2)
      return new Promise<T>((_resolve, reject) => {
        fail = reject;
      });
    const current = reads === 1 ? item : { ...item, name: "Current home" };
    return { items: [current], version: 1, blocked: false } as T;
  });
  const cards = () =>
    m
      .nodes()
      .filter((n) => n.type === "strong")
      .map((n) => n.text);
  const editName = () => m.nodes().find((n) => n.type === "fieldset");
  try {
    await flush();
    assert.deepEqual(cards(), ["Home"]);
    m.props.active = false;
    await flush();
    m.props.active = true;
    await flush();
    assert.equal(reads, 2);
    assert.deepEqual(cards(), []);
    assert.equal(editName()?.props.disabled, true);
    fail(Error("connection lost"));
    await flush();
    assert.deepEqual(cards(), []);
    assert.equal(editName()?.props.disabled, true);
    await click(m.nodes().find((n) => n.props.id === "icon-refresh"));
    assert.deepEqual(cards(), ["Current home"]);
    assert.equal(editName()?.props.disabled, false);
  } finally {
    m.app.unmount();
  }
});
