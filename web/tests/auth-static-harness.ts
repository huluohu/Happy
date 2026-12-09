/* eslint-disable @typescript-eslint/no-explicit-any -- The Vue compiler VM and host-renderer event boundary are intentionally untyped test adapters. */
import { readFileSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { Script } from "node:vm";
import { compileScript, parse } from "@vue/compiler-sfc";
import { createRenderer, reactive, nextTick, h, ref, markRaw } from "vue";
import ts from "typescript";
import assert from "node:assert/strict";
const require = createRequire(import.meta.url);
Object.defineProperty(globalThis, "Document", {
  value: class {},
  configurable: true,
});
Object.defineProperty(globalThis, "ShadowRoot", {
  value: class {},
  configurable: true,
});
export type N = {
  type: string;
  props: Record<string, any>;
  children: N[];
  parent?: N;
  text?: string;
  value?: any;
  _value?: any;
  options?: N[];
  selected?: boolean;
  selectedIndex?: number;
  style: Record<string, unknown>;
  focus: () => void;
  getRootNode: () => any;
  addEventListener: () => void;
  removeEventListener: () => void;
  contains: (node: N) => boolean;
  querySelector: () => null;
};
// Cache only unbound compiled code. The caller still creates a new context
// and exports object for each fixture, including distinct injected globals.
const cachedComponentLimit = 12;
const cachedComponentTextLimit = 4_000_000;
const compiledComponents: {
  file: string;
  source: string;
  script: Script;
  weight: number;
}[] = [];
let cachedComponentText = 0;

export function compileStaticComponent(
  file: string,
  source: string,
  expose?: readonly string[],
): Script {
  if (file === "App.vue" && expose?.length) {
    // Inject before parsing: Vue caches descriptors by source string.
    // Observe complete real setup owners without replacing their behavior.
    for (const name of expose) assert.match(name, /^[A-Za-z_$][\w$]*$/);
    source = source.replace(
      "</script>",
      `\ndefineExpose({ testState: { ${expose.join(", ")} } });\n</script>`,
    );
  }
  const hit = compiledComponents.findIndex(
    (entry) => entry.file === file && entry.source === source,
  );
  if (hit !== -1) {
    const [cached] = compiledComponents.splice(hit, 1);
    compiledComponents.push(cached);
    return cached.script;
  }
  const { descriptor } = parse(source);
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
  const script = new Script(code);
  const weight = file.length + source.length + code.length;
  if (weight <= cachedComponentTextLimit) {
    while (
      compiledComponents.length >= cachedComponentLimit ||
      cachedComponentText + weight > cachedComponentTextLimit
    ) {
      cachedComponentText -= compiledComponents.shift()!.weight;
    }
    compiledComponents.push({ file, source, script, weight });
    cachedComponentText += weight;
  }
  return script;
}

export function harness(
  request: (path: string, body?: any, signal?: AbortSignal) => Promise<any>,
  transaction?: (
    action: () => Promise<any>,
    current?: () => boolean,
  ) => Promise<any>,
  options: {
    components?: string[];
    origin?: string;
    api?: Record<string, any>;
    imports?: Record<string, any>;
    globals?: Record<string, any>;
    expose?: string[];
    onFocus?: (id: string) => void;
    randomUUID?: () => string;
    routes?: string[];
    accountActions?: string[];
    navigate?: (url: string) => void;
  } = {},
) {
  let root: N;
  let focused = "";
  const storage: string[] = [];
  const nodes = (): N[] => {
    const walk = (n: N): N[] => [n, ...n.children.flatMap(walk)];
    return root ? walk(root) : [];
  };
  const documentListeners = new Map<string, Set<(event?: any) => void>>();
  const doc: any = {
    visibilityState: "visible",
    body: {},
    activeElement: null,
    documentElement: { style: { setProperty() {} } },
    querySelector: () => null,
    addEventListener(name: string, listener: (event?: any) => void) {
      if (!documentListeners.has(name)) documentListeners.set(name, new Set());
      documentListeners.get(name)!.add(listener);
    },
    removeEventListener(name: string, listener: (event?: any) => void) {
      documentListeners.get(name)?.delete(listener);
    },
    getElementById: (id: string) =>
      nodes().find((n) => n.props.id === id) ?? null,
  };
  const make = (type: string): N => {
    const n: N = {
      type,
      props: {},
      children: [],
      style: {},
      getRootNode: () => doc,
      addEventListener() {},
      removeEventListener() {},
      focus() {
        focused = n.props.id ?? n.text ?? "";
        doc.activeElement = n;
        for (const listener of documentListeners.get("focusin") ?? [])
          listener({ target: n });
        options.onFocus?.(focused);
      },
      querySelector: () => null,
      contains(node) {
        return n === node || n.children.some((child) => child.contains(node));
      },
    };
    Object.defineProperties(n, {
      disabled: { get: () => !!n.props.disabled },
      isConnected: { get: () => nodes().includes(n) },
    });
    Object.defineProperty(n, "options", {
      get: () => n.children.filter((c) => c.type === "option"),
    });
    if (type === "select") {
      // Vue's single-select directive writes selectedIndex, not value. Keep
      // both properties tied to option selectedness as they are in the DOM.
      Object.defineProperties(n, {
        selectedIndex: {
          get: () => n.options!.findIndex((option) => option.selected),
          set: (index: number) => {
            n.options!.forEach((option, i) => (option.selected = i === index));
          },
        },
        value: {
          get: () => n.options!.find((option) => option.selected)?.value ?? "",
          set: (value: unknown) => {
            n.selectedIndex = n.options!.findIndex(
              (option) => String(option.value) === String(value),
            );
          },
        },
      });
    }
    // Native DOM elements are not reactive objects. Preserve the same identity
    // through template refs and document lookup, including live-focus guards.
    return markRaw(n);
  };
  const cache = new Map<string, any>();
  const component = (file: string): any => {
    if (cache.has(file)) return cache.get(file);
    const path = new URL("../src/" + file, import.meta.url);
    assert.ok(existsSync(path), file + " must exist");
    const script = compileStaticComponent(
      file,
      readFileSync(path, "utf8"),
      options.expose,
    );
    const exports: Record<string, any> = {};
    script.runInNewContext({
      exports,
      Intl,
      Date,
      performance,
      TextEncoder,
      Blob,
      AbortController,
      URL,
      setTimeout,
      clearTimeout,
      crypto: { randomUUID: options.randomUUID ?? (() => "root-test-key") },
      navigator: { locks: {} },
      localStorage: {
        getItem: () => null,
        setItem: (_: string, value: string) => storage.push(value),
      },
      window: {
        isSecureContext: true,
        location: {
          hostname: new URL(options.origin ?? "http://management.test")
            .hostname,
          origin: options.origin ?? "http://management.test",
          href: (options.origin ?? "http://management.test") + "/",
          assign: (url: string) => options.navigate?.(url),
        },
        addEventListener() {},
        removeEventListener() {},
        innerWidth: 390,
        innerHeight: 844,
      },
      ...options.globals,
      document: options.globals?.document ?? doc,
      require: (name: string) => {
        if (name === "vue") return require("vue");
        if (options.imports && Object.hasOwn(options.imports, name))
          return options.imports[name];
        if (name === "./api")
          return {
            api: request,
            APIError: class APIError extends Error {
              code: string;
              constructor(code: string) {
                super(code);
                this.code = code;
              }
            },
            authenticationTransaction:
              transaction ??
              ((f: () => unknown, current?: () => boolean) =>
                current && !current() ? Promise.resolve(undefined) : f()),
            setExpectedSession() {},
            ...options.api,
          };
        if (name === "./use-orb-avoidance")
          return {
            useOrbAvoidance: () => ({
              placement: ref(null),
              remeasure() {},
              keyboardMove() {},
            }),
          };
        if (name.endsWith(".vue")) {
          if (
            [
              "./ServiceBulkStop.vue",
              "./HTTPTransferEditor.vue",
              "./BusinessAuthEditor.vue",
              "./StaticSitePolicyEditor.vue",
              "./ConfigurationReview.vue",
              "./ApprovalReview.vue",
              "./BackendPoolForm.vue",
              "./BackendPoolReview.vue",
            ]
              .concat(options.components ?? [])
              .includes(name)
          )
            return { default: component(name.slice(2)) };
          if (name === "./NavigationShell.vue")
            return {
              default: {
                emits: ["navigate"],
                setup(_: unknown, ctx: any) {
                  return () =>
                    h("nav", [
                      h(
                        "button",
                        {
                          id: "nav-settings",
                          onClick: () => ctx.emit("navigate", "settings"),
                        },
                        "Settings",
                      ),
                      h(
                        "button",
                        {
                          id: "nav-overview",
                          onClick: () => ctx.emit("navigate", "overview"),
                        },
                        "Overview",
                      ),
                      ...Array.from(
                        new Set([
                          "web",
                          "forwarding",
                          ...(options.routes ?? []),
                        ]),
                      ).map((route) =>
                        h(
                          "button",
                          {
                            id: "nav-" + route,
                            onClick: () => ctx.emit("navigate", route),
                          },
                          route,
                        ),
                      ),
                      ctx.slots.default?.(),
                    ]);
                },
              },
            };
          if (name === "./AccountMenu.vue")
            return {
              default: {
                emits: [
                  "signout",
                  "unauthorized",
                  ...(options.accountActions ?? []),
                ],
                setup(_: unknown, ctx: any) {
                  return () =>
                    h("div", [
                      ...(options.accountActions ?? []).map((action) =>
                        h(
                          "button",
                          {
                            id: "account-" + action,
                            onClick: () => ctx.emit(action),
                          },
                          action,
                        ),
                      ),
                      h(
                        "button",
                        {
                          id: "account-signout",
                          onClick: () => ctx.emit("signout"),
                        },
                        "Sign out",
                      ),
                      h(
                        "button",
                        {
                          id: "account-expiry",
                          onClick: () => ctx.emit("unauthorized"),
                        },
                        "Expire",
                      ),
                    ]);
                },
              },
            };
          if (name === "./FileBrowserView.vue")
            return {
              default: {
                setup(_: unknown, ctx: any) {
                  ctx.expose({ requestDiscard: () => false });
                  return () => h("span");
                },
              },
            };
          // Tests not opting into the real AI component retain a leaf stub,
          // including its public imperative contract. AI integration tests
          // explicitly include LocalAIConversation above and bypass this stub.
          if (name === "./LocalAIConversation.vue")
            return {
              default: {
                setup(_: unknown, ctx: any) {
                  ctx.expose({ invalidateDraft() {}, prepare() {} });
                  return () => h("span");
                },
              },
            };
          return { default: { render: () => h("span") } };
        }
        if (name.endsWith(".json"))
          return {
            default: require(
              fileURLToPath(new URL("../src/" + name, import.meta.url)),
            ),
          };
        const suffix =
          name.endsWith(".json") || name.endsWith(".ts") ? "" : ".ts";
        return require(
          fileURLToPath(new URL("../src/" + name + suffix, import.meta.url)),
        );
      },
    });
    cache.set(file, exports.default);
    return exports.default;
  };
  const renderer = createRenderer<N, N>({
    createElement: make,
    createText: (text) => {
      const n = make("text");
      n.text = text;
      return n;
    },
    createComment: () => make("comment"),
    setText(n, text) {
      n.text = text;
    },
    setElementText(n, text) {
      n.text = text;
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
      if (n.contains(doc.activeElement)) doc.activeElement = doc.body;
      if (n.parent)
        n.parent.children = n.parent.children.filter((x) => x !== n);
    },
    patchProp(n, k, _old, v) {
      n.props[k] = v;
      if (k === "value") n.value = n._value = v;
    },
  });
  const id = (value: string) => {
    const n = nodes().find((n) => n.props.id === value);
    assert.ok(n, value + " exists");
    return n;
  };
  return {
    component,
    nodes,
    id,
    storage,
    setVisibility(value: "visible" | "hidden") {
      doc.visibilityState = value;
      for (const listener of documentListeners.get("visibilitychange") ?? [])
        listener();
    },
    get focused() {
      return focused;
    },
    mount(file: string, data: Record<string, any> = {}) {
      root = make("root");
      const props = reactive(data);
      const exposed = ref<any>();
      const view = component(file);
      const app = renderer.createApp({
        render: () => h(view, { ...props, ref: exposed }),
      });
      app.mount(root);
      return { app, props, exposed };
    },
  };
}
export async function flush() {
  await nextTick();
  await new Promise((r) => setTimeout(r, 0));
  await nextTick();
}
export async function set(n: N, value: unknown) {
  assert.ok(n.props["onUpdate:modelValue"], "real v-model binding");
  n.props["onUpdate:modelValue"](value);
  await flush();
}
export async function click(n: N) {
  assert.ok(n);
  await n.props.onClick({ target: n, preventDefault() {} });
  await flush();
}
