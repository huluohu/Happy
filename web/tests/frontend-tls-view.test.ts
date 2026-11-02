import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { runInNewContext } from "node:vm";
import test from "node:test";
import { compileScript, parse } from "@vue/compiler-sfc";
import { createSSRApp, createRenderer, reactive, nextTick, h } from "vue";
let requestHandler: (...args: unknown[]) => Promise<unknown> = async () => {
  throw new Error("unexpected request");
};
import { renderToString } from "@vue/server-renderer";
import ts from "typescript";
import * as model from "../src/frontend-tls-model.ts";
import * as ddns from "../src/ddns-model.ts";
import * as certificate from "../src/certificate-model.ts";
import * as redirect from "../src/service-redirect-model.ts";
import * as navigation from "../src/navigation-model.ts";
import * as gate from "../src/request-gate.ts";
import * as preferences from "../src/preferences.ts";
import { messages } from "../src/locales.ts";
const require = createRequire(import.meta.url);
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
    window: { isSecureContext: true },
    crypto: { randomUUID: () => "owned-test-key" },
    setTimeout,
    clearTimeout,
    document: {
      body: {},
      activeElement: null,
      addEventListener() {},
      removeEventListener() {},
      getElementById() {
        return null;
      },
    },
    require: (name: string) => {
      if (name === "vue") return require("vue");
      if (name === "./api")
        return {
          api: (...args: unknown[]) => requestHandler(...args),
          APIError: Error,
          authenticationTransaction: (action: () => Promise<unknown>) =>
            action(),
        };
      if (name === "./frontend-tls-model") return model;
      if (name === "./ddns-model") return ddns;
      if (name === "./certificate-model") return certificate;
      if (name === "./service-redirect-model") return redirect;
      if (name === "./ConfigurationReview.vue")
        return { default: component("ConfigurationReview.vue") };
      if (name === "./request-gate") return gate;
      if (name === "./navigation-model") return navigation;
      if (name === "./preferences") return preferences;
      if (name === "./locales") return { messages };
      if (name === "./ApprovalReview.vue")
        return { default: component("ApprovalReview.vue") };
      throw new Error("unexpected dependency " + name);
    },
  });
  return exports.default as Parameters<typeof createSSRApp>[0];
}
const view = component("FrontendTLSView.vue");
const plan: model.FrontendTLSPlan = {
  id: "approval",
  actor: "owner",
  version: 7,
  before: null,
  after: { name: "web", listen: "127.0.0.1:18080", target: "", enabled: false },
  expires: "2099-01-01T00:00:00Z",
  digest: "a".repeat(64),
  cancelled: false,
  operation: "http.frontend_tls",
  tls: {
    previousCertificate: "",
    previousFingerprint: "",
    previousMode: "http",
    listen: "127.0.0.1:18080",
    certificate: "public",
    fingerprint: "b".repeat(64),
    hosts: ["business.test"],
    services: ["web"],
    enabled: true,
    lock: false,
    materialLifetime: "process-only",
  },
};
test("TLS actual view exposes native bounded private-file handoff and six localized boundaries without rendering recovery key", async () => {
  for (const locale of preferences.locales) {
    const html = await renderToString(
      createSSRApp(view, {
        locale,
        active: true,
        blocked: false,
        recovery: { plan, key: "never-render-me", jobId: "" },
        state: {
          version: 7,
          identityVersion: 1,
          canManageAccounts: true,
          writeBlocked: false,
          services: [{ ...plan.after, kind: "http" }],
          jobs: [],
        },
      }),
    );
    assert.match(html, /id="frontend-tls-sni"/);
    assert.match(html, /id="frontend-tls-mixed"/);
    assert.ok(html.includes(messages[locale].frontendTLSMixedHelp));
    assert.ok(html.includes(messages[locale].frontendTLSScope));
    assert.ok(html.includes(messages[locale].frontendTLSImpact));
    const before = html.slice(
      html.indexOf(messages[locale].frontendTLSBefore),
      html.indexOf(messages[locale].frontendTLSAfter),
    );
    assert.ok(
      !before.includes(messages[locale].frontendTLSHTTPNone),
      "ordinary HTTP before-state must not claim HTTP was forbidden",
    );
    assert.match(html, /type="file"/);
    assert.match(html, /id="frontend-tls-check"/);
    assert.doesNotMatch(html, /never-render-me/);
    assert.doesNotMatch(html, new RegExp(">" + messages[locale].execute + "<"));
  }
});

test("TLS original-result reads cannot publish after config, navigation or blocking transitions", async () => {
  type N = {
    type: string;
    props: Record<string, unknown>;
    children: N[];
    parent?: N;
    text?: string;
    options?: N[];
    value?: unknown;
    _value?: unknown;
    selectedIndex?: number;
    checked?: boolean;
    addEventListener?: () => void;
    removeEventListener?: () => void;
  };
  const make = (type: string): N => {
    const node: N = {
      type,
      props: {},
      children: [],
      addEventListener() {},
      removeEventListener() {},
    };
    Object.defineProperty(node, "options", {
      get: () => node.children.filter((n) => n.type === "option"),
    });
    return node;
  };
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
    insert(n, p, anchor) {
      if (n.parent)
        n.parent.children = n.parent.children.filter((c) => c !== n);
      n.parent = p;
      const index = anchor ? p.children.indexOf(anchor) : -1;
      if (index < 0) p.children.push(n);
      else p.children.splice(index, 0, n);
    },
    remove(n) {
      if (n.parent)
        n.parent.children = n.parent.children.filter((c) => c !== n);
    },
    patchProp(n, k, _old, v) {
      n.props[k] = v;
      if (k === "value") n.value = n._value = v;
    },
  });

  for (const transition of [
    "config",
    "navigation",
    "blocked",
    "same-version",
  ]) {
    let resolveReceipt!: (value: unknown) => void;
    requestHandler = async (route) =>
      route === "http/tls/receipt"
        ? new Promise((r) => {
            resolveReceipt = r;
          })
        : {
            canManage: true,
            version: 7,
            mode: "short-term-sealed-memory",
            privateKeyMaxBytes: 4096,
            items: [],
          };
    const receipts: string[] = [];
    const props = reactive({
      locale: "en",
      active: true,
      blocked: false,
      recovery: { plan, key: "original-key", jobId: "accepted" },
      state: {
        version: 7,
        identityVersion: 1,
        canManageAccounts: true,
        writeBlocked: false,
        services: [],
        jobs: [],
      },
      onReceipt: (id: string) => receipts.push(id),
    });
    const root = make("root"),
      app = renderer.createApp({ render: () => h(view, props) });
    app.mount(root);
    await nextTick();
    await new Promise((r) => setTimeout(r, 0));
    const find = (n: N, id: string): N | undefined =>
      n.props.id === id ? n : n.children.map((c) => find(c, id)).find(Boolean);
    const action = find(root, "frontend-tls-check")?.props
      .onClick as () => Promise<void>;
    assert.ok(action);
    const read = action();
    await nextTick();
    if (transition === "config") props.state.version++;
    if (transition === "same-version") props.state = { ...props.state };
    if (transition === "navigation") {
      props.active = false;
      await nextTick();
      props.active = true;
    }
    if (transition === "blocked") {
      props.blocked = true;
      await nextTick();
      props.blocked = false;
    }
    await nextTick();
    resolveReceipt({
      id: "accepted",
      planId: plan.id,
      operation: plan.operation,
      digest: plan.digest,
      service: "web",
      version: 8,
      status: "succeeded",
    });
    await read;
    await nextTick();
    assert.equal(
      !!find(root, "frontend-tls-check"),
      transition !== "same-version",
      transition,
    );
    assert.equal(
      receipts.includes(""),
      transition === "same-version",
      transition,
    );
    app.unmount();
  }
  let reads = 0;
  requestHandler = async () => {
    reads++;
    if (reads === 1) throw new Error("temporary_read_failure");
    return {
      canManage: true,
      version: 7,
      mode: "short-term-sealed-memory",
      privateKeyMaxBytes: 4096,
      items: [],
    };
  };
  const retryRoot = make("root"),
    retryApp = renderer.createApp(view, {
      locale: "en",
      active: true,
      blocked: false,
      recovery: null,
      state: {
        version: 7,
        identityVersion: 1,
        canManageAccounts: true,
        writeBlocked: false,
        services: [],
        jobs: [],
      },
    });
  retryApp.mount(retryRoot);
  await nextTick();
  await new Promise((r) => setTimeout(r, 0));
  const findRetry = (n: N): N | undefined =>
    n.props.id === "frontend-tls-refresh"
      ? n
      : n.children.map(findRetry).find(Boolean);
  const retry = findRetry(retryRoot)?.props.onClick as () => Promise<void>;
  assert.ok(retry, "failed first read needs a visible retry");
  await retry();
  assert.equal(reads, 2);
  retryApp.unmount();
  let unblockedReads = 0;
  requestHandler = async () => {
    unblockedReads++;
    return {
      canManage: true,
      version: 7,
      mode: "short-term-sealed-memory",
      privateKeyMaxBytes: 4096,
      items: [],
    };
  };
  const unblockProps = reactive({
    locale: "en",
    active: true,
    blocked: true,
    recovery: null,
    state: {
      version: 7,
      identityVersion: 1,
      canManageAccounts: true,
      writeBlocked: false,
      services: [],
      jobs: [],
    },
  });
  const unblockRoot = make("root"),
    unblockApp = renderer.createApp({ render: () => h(view, unblockProps) });
  unblockApp.mount(unblockRoot);
  await nextTick();
  await new Promise((r) => setTimeout(r, 0));
  unblockProps.blocked = false;
  await nextTick();
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(
    unblockedReads,
    2,
    "completion of another mutation must refresh the actual listener status",
  );
  unblockApp.unmount();
  for (const failRead of [false, true]) {
    const failedPlan = structuredClone(plan);
    failedPlan.tls.httpHosts = ["business.test"];
    failedPlan.tls.redirectHosts = [];
    let reads = 0;
    requestHandler = async (route) =>
      route === "http/tls/receipt"
        ? {
            id: "failed-job",
            planId: failedPlan.id,
            operation: failedPlan.operation,
            digest: failedPlan.digest,
            service: "web",
            version: 8,
            status: "failed",
            code: "frontend_tls_unavailable",
          }
        : (() => {
            reads++;
            if (failRead && reads === 2)
              throw new Error("temporary_current_read");
            return {
              canManage: true,
              version: 7,
              mode: "short-term-sealed-memory",
              privateKeyMaxBytes: 4096,
              items: [
                {
                  listen: plan.tls.listen,
                  certificate: "public",
                  fingerprint: "b".repeat(64),
                  revision: 7,
                  hosts: ["business.test"],
                  httpHosts: [],
                  redirectHosts: ["business.test"],
                  materialAvailable: true,
                  enabled: true,
                  status: "active",
                },
              ],
            };
          })();
    const failedRoot = make("root"),
      failedApp = renderer.createApp(view, {
        locale: "en",
        active: true,
        blocked: false,
        recovery: { plan: failedPlan, key: "failed-key", jobId: "failed-job" },
        state: {
          version: 7,
          identityVersion: 1,
          canManageAccounts: true,
          writeBlocked: false,
          services: [{ ...plan.after, kind: "http" }],
          jobs: [],
        },
      });
    failedApp.mount(failedRoot);
    await nextTick();
    await new Promise((r) => setTimeout(r, 0));
    const find = (n: N, id: string): N | undefined =>
      n.props.id === id ? n : n.children.map((c) => find(c, id)).find(Boolean);
    await (
      find(failedRoot, "frontend-tls-check")!.props
        .onClick as () => Promise<void>
    )();
    await nextTick();
    await new Promise((r) => setTimeout(r, 0));
    if (failRead) {
      assert.ok(
        find(failedRoot, "frontend-tls-current-required"),
        "failed read must keep explicit reload-needed state",
      );
      await (
        find(failedRoot, "frontend-tls-refresh")!.props
          .onClick as () => Promise<void>
      )();
      await nextTick();
    }
    assert.equal(
      find(failedRoot, "frontend-tls-mixed")?.checked,
      false,
      "rejected candidate must not replace actual HTTP permission",
    );
    assert.equal(
      find(failedRoot, "frontend-tls-redirect")?.checked,
      true,
      "fresh actual redirect permission must populate draft",
    );
    failedApp.unmount();
  }
  // A recovered receipt belongs to its original listener, never the first list item.
  for (const removed of [false, true]) {
    const recovered = structuredClone(plan);
    recovered.tls.listen = "127.0.0.1:18081";
    recovered.tls.httpHosts = ["second.test"];
    recovered.tls.hosts = ["second.test", "third.test"];
    recovered.after.listen = recovered.tls.listen;
    recovered.tls.certificates = [
      {
        certificate: "public-b",
        fingerprint: "c".repeat(64),
        hosts: ["second.test"],
      },
      {
        certificate: "public-c",
        fingerprint: "d".repeat(64),
        hosts: ["third.test"],
      },
    ];
    const state = reactive({
      version: 7,
      identityVersion: 1,
      canManageAccounts: true,
      writeBlocked: false,
      services: [
        { ...plan.after, kind: "http", httpHost: "business.test" },
        {
          ...recovered.after,
          name: "second",
          kind: "http",
          httpHost: "second.test",
        },
      ],
      jobs: [],
    });
    requestHandler = async (route) =>
      route === "http/tls/receipt"
        ? {
            id: "accepted",
            planId: recovered.id,
            operation: recovered.operation,
            digest: recovered.digest,
            service: "web",
            version: 8,
            status: "succeeded",
          }
        : {
            canManage: true,
            version: state.version,
            mode: "short-term-sealed-memory",
            privateKeyMaxBytes: 4096,
            items: [],
          };
    const recoveredRoot = make("root");
    const recoveredApp = renderer.createApp(view, {
      locale: "en",
      active: true,
      blocked: false,
      recovery: { plan: recovered, key: "original-key", jobId: "accepted" },
      state,
    });
    recoveredApp.mount(recoveredRoot);
    await nextTick();
    await new Promise((r) => setTimeout(r, 0));
    const find = (n: N, id: string): N | undefined =>
      n.props.id === id ? n : n.children.map((c) => find(c, id)).find(Boolean);
    if (!removed)
      assert.equal(
        find(recoveredRoot, "frontend-tls-listen")?.selectedIndex,
        1,
        "recover original listener, not first listener",
      );
    else {
      state.services.splice(1);
      state.version++;
      await nextTick();
      await new Promise((r) => setTimeout(r, 0));
    }
    const check = find(recoveredRoot, "frontend-tls-check")?.props
      .onClick as () => Promise<void>;
    assert.ok(check);
    await check();
    await nextTick();
    if (removed)
      assert.equal(
        !!find(recoveredRoot, "frontend-tls-sni-hosts-1"),
        false,
        "removed listener receipt must not overwrite current listener draft",
      );
    else assert.ok(find(recoveredRoot, "frontend-tls-sni-hosts-1"));
    assert.equal(
      !!find(recoveredRoot, "frontend-tls-http-hosts"),
      !removed,
      "plaintext recovery never populates another listener",
    );
    recoveredApp.unmount();
  }
});

test("server review separates retained legacy domain from canonical and unverified", async () => {
  const view = component("ConfigurationReview.vue");
  for (const mode of ["canonical", "legacy-retained", undefined]) {
    const html = await renderToString(
      createSSRApp(view, {
        plan: {
          ...plan,
          after: { ...plan.after, kind: "http", httpHost: "xn--a.test:18080" },
          httpDomainMode: mode,
        },
        locale: "en",
        busy: false,
        uncertain: false,
      }),
    );
    if (mode === "canonical") assert.match(html, /Server canonical domain/);
    else {
      assert.doesNotMatch(html, /Server canonical domain/);
      assert.match(
        html,
        mode === "legacy-retained"
          ? /Retained legacy domain/
          : /Domain validation unverified/,
      );
    }
  }
});

test("exact HTTP review discloses wildcard listener request and WS/WSS revocation in all locales", async () => {
  const review = component("ConfigurationReview.vue");
  for (const locale of preferences.locales) {
    const html = await renderToString(
      createSSRApp(review, {
        plan: {
          ...plan,
          operation: "upsert",
          tls: undefined,
          after: {
            name: "exact-reservation",
            kind: "http",
            listen: "127.0.0.1:18080",
            target: "127.0.0.1:18081",
            httpHost: "foo.example.test:18080",
            httpPathPrefix: "/private",
            enabled: false,
          },
        },
        locale,
        busy: false,
        uncertain: false,
      }),
    );
    assert(
      html.includes("WS/WSS"),
      locale + " lacks scoped disconnect warning before approval",
    );
  }
});

test("backend DNS actual review exposes original target, server pins and six localized approval boundaries", async () => {
  const review = component("ConfigurationReview.vue");
  for (const locale of preferences.locales) {
    const html = await renderToString(
      createSSRApp(review, {
        plan: {
          ...plan,
          operation: "upsert",
          tls: undefined,
          after: {
            name: "dns-web",
            kind: "http",
            listen: "127.0.0.1:18080",
            target: "upstream.test:19090",
            enabled: true,
            backendDNS: {
              resolver: "127.0.0.1:19097",
              addresses: ["127.0.0.1"],
            },
          },
          backendDNS: {
            addresses: ["127.0.0.1"],
            ttlSeconds: 30,
            checkedAt: "2026-11-02T00:00:00Z",
            expiresAt: "2026-11-02T00:00:30Z",
          },
        },
        locale,
        busy: false,
        uncertain: false,
      }),
    );
    assert(html.includes('id="review-backend-dns-impact"'));
    assert(html.includes("upstream.test:19090"));
    assert(html.includes('id="review-backend-dns-pins"'));
    assert(html.includes("127.0.0.1"));
  }
});
