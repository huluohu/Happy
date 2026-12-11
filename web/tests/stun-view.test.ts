import { cloudflareConfigText } from "../src/cloudflare-config-locales.ts";
import * as staticSitePolicy from "../src/static-site-policy.ts";
import { grpcMessages } from "../src/grpc-locales.ts";
import * as tcpResourceModel from "../src/tcp-resource-model.ts";
import * as textModel from "../src/http-text-model.ts";
import * as httpModel from "../src/service-http-model.ts";
import { harness, click, flush } from "./auth-static-harness.ts";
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
import * as poolModel from "../src/backend-pool-model.ts";
import * as model from "../src/stun-model.ts";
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
      if (name === "./static-site-policy") return staticSitePolicy;
      if (name === "./grpc-locales") return { grpcMessages };
      if (name === "./tcp-resource-model.ts") return tcpResourceModel;
      if (name === "./HTTPTextReview.vue")
        return { default: component("HTTPTextReview.vue") };
      if (name === "./http-text-model") return textModel;
      if (name === "./service-http-model") return httpModel;
      if (name === "./BackendPoolReview.vue")
        return { default: component("BackendPoolReview.vue") };
      if (name === "./backend-pool-model") return poolModel;
      if (name === "vue") return require("vue");
      if (name === "./api")
        return {
          api: (...args: unknown[]) => requestHandler(...args),
          APIError: Error,
          authenticationTransaction: (action: () => Promise<unknown>) =>
            action(),
        };
      if (name === "./stun-model") return model;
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
const view = component("StunView.vue");
const config = {
  kind: "stun",
  name: "owned-loopback",
  enabled: true,
  stun: { server: "127.0.0.1:16675", timeoutMs: 1500, attempts: 1 },
};
const job = {
  id: "job-local",
  planId: "plan-local",
  operation: "stun.binding",
  status: "succeeded",
  at: "2026-11-01T00:00:00Z",
  stun: {
    scope: "loopback-only",
    server: "127.0.0.1:16675",
    mapped: "127.0.0.1:23456",
    observedAt: "2026-11-01T00:00:00Z",
    elapsedMs: 2,
    attempts: 1,
    fingerprint: "valid",
  },
};
async function render(
  locale: preferences.Locale,
  owner: boolean,
  recovery: model.StunRecovery | null = null,
  status = "succeeded",
  jobs = [{ ...job, status }],
) {
  return renderToString(
    createSSRApp(view, {
      locale,
      state: {
        version: 2,
        identityVersion: 1,
        canWrite: owner,
        writeBlocked: false,
        services: [config],
        jobs,
      },
      active: true,
      blocked: false,
      recovery,
    }),
  );
}
test("actual STUN editor uses passive defaults, native controls and six locale boundaries; scoped viewers have reads only", async () => {
  for (const locale of preferences.locales) {
    const html = await render(locale, true);
    assert.ok(html.includes(messages[locale].stunBoundary));
    assert.ok(html.includes(messages[locale].stunConfigImpact));
    assert.ok(html.includes(messages[locale].stunLimits));
    for (const id of [
      "name",
      "server",
      "transport",
      "timeoutMs",
      "attempts",
      "enabled",
      "preview",
    ])
      assert.match(html, new RegExp('id="stun-' + id + '"'));
    assert.match(html, /value="127\.0\.0\.1:16675"/);
    assert.match(html, /<option value="tcp">TCP<\/option>/);
    assert.doesNotMatch(html, /<input[^>]+type="checkbox"[^>]+checked/);
    assert.ok(html.includes("127.0.0.1:23456"));
    assert.ok(html.includes(messages[locale].stunMapped));
    assert.ok(html.includes(messages[locale].stunFingerprint));
    const viewer = await render(locale, false);
    assert.doesNotMatch(viewer, /id="stun-(?:name|preview|server|enabled)"/);
    assert.doesNotMatch(viewer, /data-stun-probe=/);
    assert.ok(viewer.includes("owned-loopback"));
    const failed = await render(locale, false, null, "failed");
    assert.ok(!failed.includes("127.0.0.1:23456"));
  }
});
test("same-owner restored original approval permits receipt checks only, even when expired", async () => {
  const recovery = {
    plan: {
      id: "plan-local",
      operation: "stun.binding",
      version: 2,
      before: null,
      after: config,
      expires: "2020-01-01T00:00:00Z",
    },
    key: "secret-original-key",
    jobId: "job-local",
  } as model.StunRecovery;
  for (const locale of preferences.locales) {
    const html = await render(locale, true, recovery, "unknown");
    assert.match(html, /id="stun-receipt"/);
    assert.match(html, /id="stun-review"/);
    assert.ok(html.includes(messages[locale].stunRecovery));
    assert.doesNotMatch(html, /secret-original-key/);
    assert.doesNotMatch(html, new RegExp(">" + messages[locale].execute + "<"));
    assert.doesNotMatch(html, /data-stun-cancel=/);
  }
});
test("actual result callback cannot reverify after config changes, leave-return, or a blocking transition", async () => {
  type N = {
    type: string;
    props: Record<string, unknown>;
    children: N[];
    parent?: N;
    text?: string;
    options?: N[];
    value?: unknown;
    addEventListener?: () => void;
    removeEventListener?: () => void;
  };
  const make = (type: string): N => ({
    type,
    props: {},
    children: [],
    get options() {
      return this.children.filter((child) => child.type === "option");
    },
    addEventListener() {},
    removeEventListener() {},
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
      if (k === "value") n.value = v;
    },
  });
  for (const transition of ["config", "navigation", "blocked"]) {
    let resolve!: (value: unknown) => void;
    requestHandler = () =>
      new Promise((r) => {
        resolve = r;
      });
    const original = {
      ...job,
      status: "unknown",
      code: "interrupted",
      service: "owned-loopback",
    };
    const props = reactive({
      locale: "en",
      state: {
        version: 2,
        identityVersion: 1,
        canWrite: true,
        writeBlocked: false,
        services: [config],
        jobs: [original],
      },
      active: true,
      blocked: false,
      recovery: {
        plan: {
          id: "plan-local",
          operation: "stun.binding",
          version: 2,
          before: null,
          after: config,
          expires: "2030-01-01T00:00:00Z",
        },
        key: "original",
        jobId: "job-local",
      },
    });
    const root = make("root"),
      app = renderer.createApp({ render: () => h(view, props) });
    app.mount(root);
    const find = (n: N, id: string): N | undefined =>
      n.props.id === id ? n : n.children.map((c) => find(c, id)).find(Boolean);
    const action = find(root, "stun-receipt")?.props
      .onClick as () => Promise<void>;
    assert.ok(action);
    const reading = action();
    await nextTick();
    if (transition === "config") props.state.version++;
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
    resolve(original);
    await reading;
    await nextTick();
    assert.equal(
      find(root, "stun-acknowledge-job-local"),
      undefined,
      transition,
    );
    app.unmount();
  }
});

test("STUN receipt cannot settle a different binding service with the same job and plan IDs", async (t) => {
  const original = { ...job, service: config.name, status: "unknown", code: "interrupted" };
  const calls: unknown[][] = [];
  let returnedService = "different-owned-service";
  const receipt = { ...job, status: "succeeded" };
  const requestReceipt = async (...args: unknown[]) => {
    calls.push(args);
    return { ...receipt, service: returnedService };
  };
  const recoveries: unknown[] = [];
  const host = harness(async (...args) => requestReceipt(...args), undefined, {
    components: ["./ConfigurationReview.vue"],
  });
  const mounted = host.mount("StunView.vue", {
    locale: "en",
    state: { version: 2, identityVersion: 1, canWrite: true, writeBlocked: false,
      services: [config], jobs: [original] },
    active: true, blocked: false,
    recovery: { plan: { id: "plan-local", operation: "stun.binding", version: 2,
      before: null, after: config, expires: "2030-01-01T00:00:00Z" },
      key: "original", jobId: "job-local" },
    onRecovery: (value: unknown) => recoveries.push(value),
  });
  t.after(() => mounted.app.unmount());
  const button = () => host.nodes().find((row) => row.props.id === "stun-receipt");
  await flush();
  await click(host.id("stun-receipt"));
  assert.ok(button(), "mismatched service must leave the original receipt available");
  assert.ok(!recoveries.includes(null), "mismatched receipt must not clear unresolved approval");
  returnedService = config.name;
  await click(host.id("stun-receipt"));
  assert.equal(button(), undefined);
  assert.ok(recoveries.includes(null));
  assert.deepEqual(JSON.parse(JSON.stringify(calls)), [
    ["stun/probe-result", { jobId: original.id }],
    ["stun/probe-result", { jobId: original.id }],
  ]);
});

test("STUN history labels the exact service recorded on each observation", async () => {
  const rows = [
    { ...job, id: "history-a", service: "owned-loopback" },
    { ...job, id: "history-b", service: "previous-owned-service" },
    { ...job, id: "history-legacy" },
  ];
  for (const locale of preferences.locales) {
    const html = (await render(locale, false, null, "succeeded", rows))
      .replace(/<!--[\s\S]*?-->/g, "")
      .replace(/ +/g, " ");
    assert.match(html, /<code>owned-loopback<\/code> · history-a/);
    assert.match(html, /<code>previous-owned-service<\/code> · history-b/);
    assert.match(html, /<p class="technical-wrap"> history-legacy/);
  }
});
