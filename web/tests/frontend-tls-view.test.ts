import { cloudflareConfigText } from "../src/cloudflare-config-locales.ts";
import { grpcMessages } from "../src/grpc-locales.ts";
import * as tcpResourceModel from "../src/tcp-resource-model.ts";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import * as textModel from "../src/http-text-model.ts";
import * as networkModel from "../src/service-network-model.ts";
import * as httpModel from "../src/service-http-model.ts";
import * as staticSitePolicy from "../src/static-site-policy.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { runInNewContext } from "node:vm";
import test from "node:test";
import { compileScript, parse } from "@vue/compiler-sfc";
import { createSSRApp, createRenderer, reactive, nextTick, h } from "vue";
import { renderToString } from "@vue/server-renderer";
import ts from "typescript";
import * as poolModel from "../src/backend-pool-model.ts";
import * as model from "../src/frontend-tls-model.ts";
import { renewalGrantCopy } from "../src/frontend-renewal-grant-copy.ts";
import { frontendPairMappingCopy } from "../src/frontend-pair-mapping-locales.ts";
import { receiverCopy } from "../src/managed-tls-receiver-copy.ts";
import * as ddns from "../src/ddns-model.ts";
import * as certificate from "../src/certificate-model.ts";
import * as redirect from "../src/service-redirect-model.ts";
import * as navigation from "../src/navigation-model.ts";
import * as gate from "../src/request-gate.ts";
import * as preferences from "../src/preferences.ts";
import { messages } from "../src/locales.ts";

let requestHandler: (...args: unknown[]) => Promise<unknown> = async () => {
  throw new Error("unexpected request");
};
// Keep the real nested views mounted without mixing their status reads with
// this suite's listener and receipt requests.
async function componentRequest(route: string, body?: unknown) {
  if (body === undefined) {
    switch (route) {
      case "http/tls/device-gate":
        return { revision: 0, devices: [], sites: [] };
      case "http/tls/frontend-receiver":
      case "http/tls/managed-receiver":
      case "http/tls/managed-sender":
        return { phase: "idle", revision: 0 };
      case "http/tls/compose-pair-setup":
        return { phase: "unavailable" };
    }
  }
  return requestHandler(route, body);
}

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
      if (name === "./cloudflare-config-locales")
        return { cloudflareConfigText };
      if (name === "./grpc-locales") return { grpcMessages };
      if (name === "./tcp-resource-model.ts") return tcpResourceModel;
      if (name === "./http-text-model") return textModel;
      if (name === "./service-network-model") return networkModel;
      if (name === "./service-http-model") return httpModel;
      if (name === "./static-site-policy") return staticSitePolicy;
      if (name === "./backend-pool-model") return poolModel;
      if (name === "vue") return require("vue");
      if (name === "./api")
        return {
          api: componentRequest,
          APIError: Error,
          authenticationTransaction: (action: () => Promise<unknown>) =>
            action(),
        };
      if (name === "./frontend-tls-model") return model;
      if (name === "./frontend-renewal-grant-copy") return { renewalGrantCopy };
      if (name === "./ddns-model") return ddns;
      if (name === "./certificate-model") return certificate;
      if (name === "./service-redirect-model") return redirect;
      if (name === "./request-gate") return gate;
      if (name === "./navigation-model") return navigation;
      if (name === "./preferences") return preferences;
      if (name === "./locales") return { messages };
      if (name === "./frontend-pair-mapping-locales")
        return { frontendPairMappingCopy };
      if (name === "./managed-tls-receiver-copy") return { receiverCopy };
      if (/^\.\/[A-Za-z][A-Za-z0-9]*\.vue$/.test(name))
        return { default: component(name.slice(2)) };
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
  // A later policy has already superseded the successful activation.
  for (const mode of ["receipt", "lookup", "offline", "ahead"]) {
    const known = mode === "receipt";
    const ahead = mode === "ahead";
    const offline = mode === "offline";
    let refreshes = 0;
    const recovered = structuredClone(plan);
    recovered.tls.httpHosts = ["business.test"];
    const current = {
      listen: plan.tls.listen,
      certificate: "public",
      fingerprint: "c".repeat(64),
      revision: 9,
      hosts: ["business.test"],
      httpHosts: [],
      redirectHosts: ["business.test"],
      materialAvailable: true,
      enabled: true,
      status: "active",
    };
    const job = {
      id: "accepted",
      planId: recovered.id,
      operation: recovered.operation,
      digest: recovered.digest,
      service: "web",
      version: 8,
      status: "succeeded",
    };
    const paths: string[] = [];
    requestHandler = async (route, body) => {
      paths.push(route);
      if (route === "state") return { version: 9, jobs: [job] };
      if (route === "http/tls/receipt") {
        assert.equal((body as { jobId: string }).jobId, job.id);
        return job;
      }
      assert.equal(route, "http/tls");
      if (offline && paths.length === 1) throw Error("inventory offline");
      return {
        canManage: true,
        version: ahead ? 7 : 9,
        mode: "short-term-sealed-memory",
        privateKeyMaxBytes: 4096,
        items: [current],
      };
    };
    const receipts: string[] = [];
    const root = make("root"),
      app = renderer.createApp(view, {
        locale: "en",
        active: true,
        blocked: false,
        recovery: {
          plan: recovered,
          key: "original-key",
          jobId: known ? job.id : "",
        },
        state: {
          version: ahead ? 7 : 9,
          identityVersion: 2,
          sessionStamp: "original-session",
          ownerStamp: "original-owner",
          canManageAccounts: true,
          writeBlocked: false,
          services: [
            { ...plan.after, kind: "http", httpHost: "business.test" },
          ],
          jobs: [job],
        },
        onReceipt: (id: string) => receipts.push(id),
        onRefresh: () => {
          refreshes++;
        },
      });
    const find = (n: N, id: string): N | undefined =>
      n.props.id === id ? n : n.children.map((c) => find(c, id)).find(Boolean);
    app.mount(root);
    await nextTick();
    await new Promise((r) => setTimeout(r, 0));
    await (
      find(root, "frontend-tls-check")!.props.onClick as () => Promise<void>
    )();
    await nextTick();
    await new Promise((r) => setTimeout(r, 0));
    assert.deepEqual(paths, [
      "http/tls",
      ...(known ? [] : ["state"]),
      "http/tls/receipt",
    ]);
    assert.ok(receipts.includes(""), "original activation is settled");
    assert.equal(
      find(root, "frontend-tls-mixed")?.checked,
      false,
      "historic activation must not replace a newer redirect on this listener",
    );
    assert.equal(refreshes, 1);
    if (offline || ahead) {
      assert.ok(find(root, "frontend-tls-current-required"));
      assert.equal(find(root, "frontend-tls-redirect")?.checked, false);
      await (
        find(root, "frontend-tls-refresh")!.props.onClick as () => Promise<void>
      )();
      await nextTick();
      assert.equal(!!find(root, "frontend-tls-current-required"), ahead);
    }
    assert.equal(find(root, "frontend-tls-redirect")?.checked, !ahead);
    app.unmount();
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

test("pool canonical approval renders every member and policy in six locales and four themes", async () => {
  const Review = component("BackendPoolReview.vue");
  const Form = component("BackendPoolForm.vue");
  const spec = {
    name: "pool",
    listen: "127.0.0.1:18080",
    target: "primary.test:19090",
    enabled: false,
    kind: "http",
    upstreamScheme: "https",
    backendDNS: { resolver: "127.0.0.1:19053", addresses: ["127.0.0.1"] },
    backendPool: {
      mode: "priority",
      healthPath: "/ready",
      intervalSeconds: 2,
      timeoutMillis: 100,
      targets: [
        {
          target: "secondary.test:19091",
          backendDNS: {
            resolver: "127.0.0.1:19053",
            family: "ipv4",
            addresses: ["127.0.0.2"],
          },
        },
      ],
    },
  };
  for (const locale of Object.keys(messages)) {
    for (const theme of ["molin", "jize", "cangqiu", "yaolu"]) {
      const html = await renderToString(
        createSSRApp({
          render: () =>
            h("div", { "data-theme": theme }, [h(Review, { spec, locale })]),
        }),
      );
      const formHTML = await renderToString(
        createSSRApp(Form, { draft: spec, locale, disabled: false }),
      );
      for (const id of [
        "pool-enabled",
        "pool-mode",
        "pool-path",
        "pool-interval",
        "pool-timeout",
        "pool-target-0",
        "pool-resolver-0",
      ])
        assert.ok(formHTML.includes(`id="${id}"`), id);
      assert.ok(formHTML.includes('min="2" max="60"'));
      assert.ok(formHTML.includes('min="100" max="1000"'));
      for (const value of [
        "primary.test:19090",
        "secondary.test:19091",
        "127.0.0.1",
        "127.0.0.2",
        "HEAD /ready",
        messages[locale as keyof typeof messages].poolPriority,
        "100 ms",
      ])
        assert.ok(html.includes(value), value);
      assert.ok(
        html.includes(messages[locale as keyof typeof messages].poolHealthHelp),
      );
    }
  }
});

test("pool review states exact transport TLS identity and dual preference; explicit IPv4 stays selected", async () => {
  const Review = component("BackendPoolReview.vue");
  const Form = component("BackendPoolForm.vue");
  const base = {
    name: "pool",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: false,
    kind: "http",
    upstreamScheme: "https",
    backendPool: {
      mode: "priority",
      healthPath: "/ready",
      intervalSeconds: 2,
      timeoutMillis: 100,
      targets: [
        {
          target: "secondary.test:19091",
          backendDNS: {
            resolver: "127.0.0.1:19053",
            addresses: ["127.0.0.1"],
            family: "dual",
            preferIPv6: true,
          },
        },
      ],
    },
  };
  const html = await renderToString(
    createSSRApp(Review, { spec: base, locale: "en" }),
  );
  assert.equal(
    /data-pool-tls="1">([^<]*)<\/span>/.exec(html)?.[1],
    "secondary.test",
  );
  assert.equal(
    /data-pool-preference="1">([^<]*)<\/span>/.exec(html)?.[1],
    "Prefer IPv6",
  );
  assert.equal(
    /data-pool-mode>([^<]*)<\/span>/.exec(html)?.[1],
    messages.en.poolPriority,
  );
  for (const [target, override, want] of [
    ["[::1]:19091", "", "::1"],
    ["[fd00::1]:19091", "backend.test", "backend.test"],
    ["127.0.0.1:19091", "", "127.0.0.1"],
  ]) {
    const spec = {
      ...base,
      backendPool: {
        ...base.backendPool,
        targets: [{ target, tlsServerName: override }],
      },
    };
    const rendered = await renderToString(
      createSSRApp(Review, { spec, locale: "en" }),
    );
    assert.equal(/data-pool-tls="1">([^<]*)<\/span>/.exec(rendered)?.[1], want);
  }
  const httpHTML = await renderToString(
    createSSRApp(Review, {
      spec: { ...base, upstreamScheme: "http" },
      locale: "en",
    }),
  );
  assert.equal(/data-pool-tls=/.test(httpHTML), false);
  assert.equal(httpHTML.includes("TLS "), false);
  for (const family of [undefined, "ipv4"]) {
    const spec = {
      ...base,
      backendPool: {
        ...base.backendPool,
        targets: [
          {
            ...base.backendPool.targets[0],
            backendDNS: { ...base.backendPool.targets[0]!.backendDNS, family },
          },
        ],
      },
    };
    const form = await renderToString(
      createSSRApp(Form, { draft: spec, locale: "en", disabled: false }),
    );
    assert.equal(
      /<option value="ipv4" selected>([^<]*)<\/option>/.exec(form)?.[1],
      messages.en.backendDNSIPv4,
    );
  }
});

test("pool review preference and selection labels are exact in every locale and invalid fields exist in real form", async () => {
  const Review = component("BackendPoolReview.vue");
  const Form = component("BackendPoolForm.vue");
  const base = {
    name: "pool",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: false,
    kind: "http",
    upstreamScheme: "https",
    backendPool: {
      mode: "round-robin",
      healthPath: "/ready",
      intervalSeconds: 2,
      timeoutMillis: 100,
      targets: [
        {
          target: "secondary.test:19091",
          backendDNS: {
            resolver: "127.0.0.1:19053",
            addresses: ["127.0.0.1"],
            family: "dual",
            preferIPv6: false,
          },
        },
      ],
    },
  };
  for (const locale of preferences.locales) {
    for (const preferIPv6 of [false, true]) {
      const spec = {
        ...base,
        backendPool: {
          ...base.backendPool,
          targets: [
            {
              ...base.backendPool.targets[0],
              backendDNS: {
                ...base.backendPool.targets[0]!.backendDNS,
                preferIPv6,
              },
            },
          ],
        },
      };
      const html = await renderToString(createSSRApp(Review, { spec, locale }));
      assert.equal(
        /data-pool-mode>([^<]*)<\/span>/.exec(html)?.[1],
        messages[locale].poolRoundRobin,
      );
      assert.equal(
        /data-pool-preference="1">([^<]*)<\/span>/.exec(html)?.[1],
        messages[locale][preferIPv6 ? "poolPrefer6" : "poolPrefer4"],
      );
      assert.equal(
        /data-pool-tls="1">([^<]*)<\/span>/.exec(html)?.[1],
        "secondary.test",
      );
    }
  }
  for (const [member, field] of [
    [{ target: "not-an-endpoint" }, "pool-target-0"],
    [
      {
        target: "secondary.test:19091",
        backendDNS: { resolver: "not-a-resolver", addresses: [] },
      },
      "pool-resolver-0",
    ],
    [{ target: "127.0.0.1:19091", tlsServerName: "bad/name" }, "pool-tls-0"],
  ] as const) {
    const spec = {
      ...base,
      backendPool: { ...base.backendPool, targets: [member] },
    };
    assert.equal(poolModel.backendPoolError(spec), field);
    const html = await renderToString(
      createSSRApp(Form, { draft: spec, locale: "en", disabled: false }),
    );
    assert.ok(html.includes(`id="${field}"`));
  }
});

test("actual App pool preview maps invalid path and interval to localized actionable feedback and focus", async () => {
  for (const locale of preferences.locales) {
    for (const [value, field] of [
      ["/bad?query", "pool-path"],
      [1, "pool-interval"],
    ] as const) {
      const calls: string[] = [];
      const source = {
        name: "pool",
        listen: "127.0.0.1:18080",
        target: "127.0.0.1:19090",
        enabled: false,
        kind: "http",
        backendPool: {
          mode: "priority",
          healthPath: "/health",
          intervalSeconds: 2,
          timeoutMillis: 100,
          targets: [{ target: "127.0.0.1:19091" }],
        },
      };
      const host = harness(async (path) => {
        calls.push(path);
        if (path === "auth/mode") return { kind: "local-account" };
        if (path === "state")
          return {
            sessionStamp: "a".repeat(64),
            ownerStamp: "b".repeat(64),
            version: 3,
            appliedVersion: 3,
            identityVersion: 2,
            canWrite: true,
            canConfigurePrivateNetwork: true,
            canConfigureBackendDNS: true,
            canManageAccounts: true,
            writeBlocked: false,
            services: [structuredClone(source)],
            snapshots: [],
            jobs: [],
            audit: [],
            runtime: {},
          };
        throw new Error(`unexpected request: ${path}`);
      });
      const mounted = host.mount("App.vue");
      try {
        await flush();
        await click(host.id("nav-web"));
        await click(host.id("service-edit-pool"));
        await set(host.id("top-locale"), locale);
        await set(host.id(field), value);
        const before = [...calls];
        const form = host
          .nodes()
          .find((n) => n.type === "form" && n.props.onSubmit);
        assert.ok(form, "actual service editor form");
        await form.props.onSubmit({ preventDefault() {} });
        await flush();
        assert.deepEqual(
          calls,
          before,
          "invalid pool must not issue any request",
        );
        assert.equal(host.focused, field);
        const alert = host.id("error");
        assert.equal(alert.props.role, "alert");
        assert.equal(
          alert.children.find((n) => n.type === "code")?.text,
          "backend_pool_invalid",
        );
        const feedback = alert.children.find((n) => n.type === "strong")?.text;
        assert.equal(feedback, messages[locale].backend_pool_invalid);
        assert.notEqual(feedback, messages[locale].error);
        assert.ok(
          feedback.includes("2") &&
            feedback.includes("60") &&
            feedback.includes("1000"),
        );
        assert.equal(
          host.id(field).value,
          value,
          "invalid draft remains editable",
        );
      } finally {
        mounted.app.unmount();
      }
    }
  }
});
