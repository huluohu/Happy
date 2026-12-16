import { api as liveAPI, APIError, setExpectedSession } from "../src/api.ts";
import { cloudflareConfigText } from "../src/cloudflare-config-locales.ts";
import * as staticSitePolicy from "../src/static-site-policy.ts";
import { grpcMessages } from "../src/grpc-locales.ts";
import * as tcpResourceModel from "../src/tcp-resource-model.ts";
import * as textModel from "../src/http-text-model.ts";
import * as networkModel from "../src/service-network-model.ts";
import * as httpModel from "../src/service-http-model.ts";
import { harness, click, flush, set } from "./auth-static-harness.ts";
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
import * as historyModel from "../src/job-history-model.ts";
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
      if (name === "./service-network-model") return networkModel;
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
      if (name === "./job-history-model") return historyModel;
      if (name === "./ObservationHistoryControls.vue")
        return { default: component("ObservationHistoryControls.vue") };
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
test("a stopped STUN profile reopens passively and its saved status does not deny an earlier loopback Binding", async (t) => {
  const paths: string[] = [];
  const host = harness(async (path) => {
    paths.push(path);
    throw Error(
      "saved configuration and historical receipts must not start a probe",
    );
  });
  const fixture = {
    ...job,
    id: "c".repeat(48),
    planId: "d".repeat(48),
    digest: "e".repeat(64),
    version: 4,
    service: config.name,
  };
  const interrupted = {
    ...fixture,
    id: "a".repeat(48),
    planId: "b".repeat(48),
    digest: "f".repeat(64),
    status: "unknown",
    code: "interrupted",
    stun: undefined,
  };
  const reopened = {
    version: 5,
    identityVersion: 1,
    canWrite: true,
    writeBlocked: false,
    sessionStamp: "1".repeat(64),
    ownerStamp: "2".repeat(64),
    services: [{ ...config, enabled: false }],
    jobs: [fixture, interrupted],
  };
  const mounted = host.mount("StunView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    state: reopened,
  });
  t.after(() => mounted.app.unmount());
  await flush();
  const text = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  assert.ok(text().includes("Configuration disabled"));
  assert.ok(text().includes("127.0.0.1:23456"));
  assert.equal(host.id("stun-probe-" + config.name).props.disabled, true);
  assert.ok(!host.nodes().some((n) => n.props["data-stun-cancel"]));
  mounted.props.state = {
    ...reopened,
    version: 6,
    services: [config],
  };
  await flush();
  assert.ok(text().includes("127.0.0.1:23456"));
  assert.doesNotMatch(text(), /Configured · server not contacted/);
  assert.match(text(), /Configuration saved · manual checks only/);
  assert.equal(host.id("stun-probe-" + config.name).props.disabled, false);
  assert.deepEqual(paths, []);
});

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
  const original = {
    ...job,
    service: config.name,
    status: "unknown",
    code: "interrupted",
    digest: "d".repeat(64),
    version: 2,
  };
  const calls: unknown[][] = [];
  let returnedService = "different-owned-service";
  const receipt = {
    ...job,
    status: "succeeded",
    digest: original.digest,
    version: 2,
  };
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
        digest: original.digest,
        before: null,
        after: config,
        expires: "2030-01-01T00:00:00Z",
      },
      key: "original",
      jobId: "job-local",
    },
    onRecovery: (value: unknown) => recoveries.push(value),
  });
  t.after(() => mounted.app.unmount());
  const button = () =>
    host.nodes().find((row) => row.props.id === "stun-receipt");
  await flush();
  await click(host.id("stun-receipt"));
  assert.ok(
    button(),
    "mismatched service must leave the original receipt available",
  );
  assert.ok(
    !recoveries.includes(null),
    "mismatched receipt must not clear unresolved approval",
  );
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

test("explicit STUN receipt immediately supersedes an older running history row", async (t) => {
  for (const restored of [false, true]) {
    await t.test(
      restored ? "same-owner restored job" : "ordinary history",
      async (t) => {
        const original = {
          ...job,
          service: config.name,
          status: "running",
          stun: undefined,
          digest: "d".repeat(64),
          version: 2,
        };
        const terminal = {
          ...job,
          service: config.name,
          status: "succeeded",
          digest: original.digest,
          version: 2,
        };
        const lookups: string[] = [];
        let answer = { ...terminal, service: "another-owned-check" };
        const h = harness(
          async (path, body) => {
            lookups.push(path);
            assert.equal(
              path,
              "stun/probe-result",
              "no diagnostic or cancellation request",
            );
            assert.deepEqual(JSON.parse(JSON.stringify(body)), {
              jobId: original.id,
            });
            return answer;
          },
          undefined,
          {
            components: ["./ConfigurationReview.vue"],
          },
        );
        let refreshes = 0;
        const mounted = h.mount("StunView.vue", {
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
          recovery: restored
            ? {
                plan: {
                  id: original.planId,
                  operation: "stun.binding",
                  digest: original.digest,
                  version: 2,
                  before: null,
                  after: config,
                  expires: "2020-01-01T00:00:00Z",
                },
                key: "owned-original",
                jobId: original.id,
              }
            : null,
          onRefresh: () => {
            refreshes++;
          }, // deliberately do not replace stale state
        });
        t.after(() => mounted.app.unmount());
        const find = (key: string, value?: string) =>
          h
            .nodes()
            .find(
              (n) =>
                n.props[key] !== undefined &&
                (value === undefined || n.props[key] === value),
            );
        const receipt = () =>
          restored
            ? h.id("stun-receipt")
            : h
                .nodes()
                .find(
                  (n) =>
                    n.type === "button" && n.text === messages.en.accessReceipt,
                )!;
        const includes = (text: string) =>
          h.nodes().some((n) => n.text?.includes(text));
        await flush();
        assert.deepEqual(lookups, [], "startup did not launch a diagnostic");
        const staleCancel = find("data-stun-cancel", original.id);
        assert.ok(staleCancel);
        assert.equal(find("data-stun-probe")?.props.disabled, true);
        await click(receipt());
        assert.equal(
          includes(terminal.stun.mapped),
          false,
          "an unrelated receipt cannot replace history",
        );
        assert.equal(Boolean(find("data-stun-cancel", original.id)), true);
        answer = terminal;
        await click(receipt());
        assert.equal(
          includes(terminal.stun.mapped),
          true,
          "fresh result must not wait for a state refresh",
        );
        assert.equal(
          Boolean(find("data-stun-cancel", original.id)),
          false,
          "terminal work cannot be stopped",
        );
        assert.equal(
          find("data-stun-probe")?.props.disabled,
          false,
          "cached running row must not hold the operator",
        );
        await staleCancel.props.onClick();
        assert.deepEqual(lookups, ["stun/probe-result", "stun/probe-result"]);
        assert.ok(refreshes >= 1);
      },
    );
  }
});

test("a verified cancelled STUN job cannot regain running controls on same-session UI changes", async (t) => {
  const original = {
    ...job,
    service: config.name,
    status: "running",
    stun: undefined,
  };
  const terminal = { ...original, status: "failed", code: "stun_cancelled" };
  const calls: string[] = [];
  const h = harness(
    async (path) => {
      calls.push(path);
      assert.equal(
        path,
        "stun/probe-result",
        "an old cancel listener cannot send a new request",
      );
      return terminal;
    },
    undefined,
    { components: ["./ConfigurationReview.vue"] },
  );
  const m = h.mount("StunView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    state: {
      version: 2,
      identityVersion: 1,
      canWrite: true,
      writeBlocked: false,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      services: [config],
      jobs: [original],
    },
  });
  t.after(() => m.app.unmount());
  const by = (key: string) => h.nodes().find((n) => n.props[key] !== undefined);
  const shows = (message: string) =>
    h.nodes().some((n) => n.text?.includes(message));
  const terminalVisible = (transition: string) => {
    assert.equal(shows(messages.en.stunCancelled), true, transition);
    assert.equal(shows(messages.en.stunRunning), false, transition);
    assert.equal(Boolean(by("data-stun-cancel")), false, transition);
  };
  await flush();
  const staleCancel = by("data-stun-cancel");
  assert.ok(staleCancel);
  const receipt = () =>
    h
      .nodes()
      .find(
        (n) => n.type === "button" && n.text === messages.en.accessReceipt,
      )!;
  await click(receipt());
  terminalVisible("original receipt");

  m.props.active = false;
  await flush();
  m.props.active = true;
  await flush();
  terminalVisible("leave and return to the same tab");
  m.props.blocked = true;
  await flush();
  m.props.blocked = false;
  await flush();
  terminalVisible("temporary permission hold");
  m.props.state = { ...m.props.state, writeBlocked: true, canWrite: false };
  await flush();
  m.props.state = {
    ...m.props.state,
    writeBlocked: false,
    canWrite: true,
    version: 3,
  };
  await flush();
  terminalVisible("write capability and configuration version changed");
  await staleCancel.props.onClick();
  assert.deepEqual(calls, ["stun/probe-result"]);

  m.props.state = { ...m.props.state, sessionStamp: "c".repeat(64) };
  await flush();
  assert.equal(
    shows(messages.en.stunCancelled),
    false,
    "the old local receipt must not follow a replacement session",
  );
  assert.deepEqual(calls, ["stun/probe-result"]);
});

test("a second exact STUN receipt cannot forget an earlier settled job", async (t) => {
  const a = {
    ...job,
    service: config.name,
    status: "running",
    stun: undefined,
  };
  const b = {
    ...a,
    id: "job-second",
    planId: "plan-second",
    service: "owned-second",
  };
  const all = [a, b];
  const calls: string[] = [];
  const h = harness(
    async (path, body) => {
      assert.equal(path, "stun/probe-result");
      calls.push(body.jobId);
      const original = all.find((j) => j.id === body.jobId);
      assert.ok(original);
      return { ...original, status: "failed", code: "stun_cancelled" };
    },
    undefined,
    { components: ["./ConfigurationReview.vue"] },
  );
  const m = h.mount("StunView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    state: {
      version: 2,
      identityVersion: 1,
      canWrite: true,
      writeBlocked: false,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      services: [config, { ...config, name: b.service }],
      jobs: all,
    },
  });
  t.after(() => m.app.unmount());
  const buttons = () =>
    h
      .nodes()
      .filter(
        (n) => n.type === "button" && n.text === messages.en.accessReceipt,
      );
  const stopIDs = () =>
    h
      .nodes()
      .filter((n) => n.props["data-stun-cancel"])
      .map((n) => n.props["data-stun-cancel"]);
  await flush();
  await click(buttons()[1]!); // history displays B before A
  assert.deepEqual(stopIDs(), [b.id]);
  m.props.state = { ...m.props.state, jobs: [b] }; // partial cache update, not an authoritative purge
  await flush();
  await click(buttons()[0]!);
  m.props.state = { ...m.props.state, jobs: all };
  await flush();
  assert.deepEqual(
    stopIDs(),
    [],
    "A must not regress when B settles or A temporarily disappears",
  );
  assert.deepEqual(calls, [a.id, b.id]);
});

test("STUN stop continuations stay within the session that requested them", async (t) => {
  for (const change of [
    "before dispatch",
    "during cancel",
    "during receipt",
    "before receipt dispatch",
    "removed row",
    "leave while queued",
    "read-only while queued",
    "leave during cancel",
    "read-only during cancel",
    "unchanged",
  ] as const) {
    await t.test(change, async (t) => {
      const original = {
        ...job,
        service: config.name,
        status: "running",
        stun: undefined,
      };
      const terminal = {
        ...original,
        status: "failed",
        code: "stun_cancelled",
      };
      const paths: string[] = [];
      let transactions = 0;
      let allow: () => void = () => {};
      const parked = new Promise<void>((resolve) => {
        allow = resolve;
      });
      const h = harness(
        async (path, body) => {
          paths.push(path);
          assert.deepEqual(JSON.parse(JSON.stringify(body)), {
            jobId: original.id,
          });
          if (path === "stun/probe-cancel") {
            if (change.endsWith("during cancel")) await parked;
            return {};
          }
          assert.equal(path, "stun/probe-result");
          if (change === "during receipt") await parked;
          return terminal;
        },
        async (action, current) => {
          const transaction = ++transactions;
          if (
            ((change === "before dispatch" ||
              change.endsWith("while queued")) &&
              transaction === 1) ||
            (change === "before receipt dispatch" && transaction === 2)
          )
            await parked;
          if (current && !current())
            throw new Error("authentication_superseded");
          return action();
        },
        { components: ["./ConfigurationReview.vue"] },
      );
      const m = h.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [config],
          jobs: [original],
        },
      });
      t.after(() => m.app.unmount());
      await flush();
      const stop = h
        .nodes()
        .find((n) => n.props["data-stun-cancel"] === original.id)!;
      assert.ok(stop);
      if (change === "removed row") {
        m.props.state = { ...m.props.state, jobs: [] };
        await flush();
      }
      const done = click(stop);
      if (
        change === "before dispatch" ||
        change === "during cancel" ||
        change === "before receipt dispatch" ||
        change === "during receipt"
      ) {
        await flush();
        m.props.state = {
          ...m.props.state,
          sessionStamp: "c".repeat(64),
          ownerStamp: "d".repeat(64),
        };
        await flush();
      }
      const returned =
        change.startsWith("leave ") || change.startsWith("read-only ");
      if (returned) {
        await flush();
        if (change.startsWith("leave ")) m.props.active = false;
        else m.props.state.canWrite = false;
        await flush();
        m.props.active = true;
        m.props.state.canWrite = true;
        await flush();
      }
      allow();
      await done;
      assert.deepEqual(
        paths,
        change === "unchanged" || change === "during receipt"
          ? ["stun/probe-cancel", "stun/probe-result"]
          : change.endsWith("during cancel") ||
              change === "before receipt dispatch"
            ? ["stun/probe-cancel"]
            : [],
      );
      if (change !== "unchanged") {
        assert.equal(
          h
            .nodes()
            .some(
              (n) =>
                n.props.role === "status" &&
                n.text?.includes(messages.en.stunCancelHelp),
            ),
          false,
        );
      }
      if (returned) {
        const prior = paths.length;
        if (change.endsWith("while queued")) {
          const again = h
            .nodes()
            .find((n) => n.props["data-stun-cancel"] === original.id);
          assert.ok(again && !again.props.disabled);
          await click(again);
          assert.deepEqual(paths.slice(prior), [
            "stun/probe-cancel",
            "stun/probe-result",
          ]);
        } else {
          const receipt = h
            .nodes()
            .find(
              (n) =>
                n.type === "button" && n.text === messages.en.accessReceipt,
            );
          assert.ok(receipt && !receipt.props.disabled);
          await click(receipt);
          assert.deepEqual(paths.slice(prior), ["stun/probe-result"]);
        }
        assert.ok(
          !h.nodes().some((n) => n.props["data-stun-cancel"] === original.id),
        );
      }
    });
  }
});

test("an owner-queued saved STUN preview does not follow a replaced session or rule", async (t) => {
  for (const change of [
    "session",
    "rule",
    "in-place edit",
    "hold",
    "unchanged",
  ] as const) {
    await t.test(change, async (t) => {
      const wait = Promise.withResolvers<void>();
      const paths: string[] = [];
      const host = harness(
        async (path) => {
          paths.push(path);
          throw Error("fixture response withheld");
        },
        async (action, current) => {
          await wait.promise;
          if (current && !current()) throw Error("authentication_superseded");
          return action();
        },
        { components: ["./ConfigurationReview.vue"] },
      );
      const mounted = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [structuredClone(config)],
          jobs: [],
        },
      });
      t.after(() => mounted.app.unmount());
      const pending = click(host.id("stun-probe-" + config.name));
      await flush();
      assert.deepEqual(paths, []);
      if (change === "session") {
        mounted.props.state = {
          ...mounted.props.state,
          sessionStamp: "c".repeat(64),
        };
      } else if (change === "rule") {
        mounted.props.state = {
          ...mounted.props.state,
          services: [{ ...config, enabled: false }],
        };
      } else if (change === "in-place edit") {
        mounted.props.state.services[0].stun.timeoutMs = 2000;
      } else if (change === "hold") {
        mounted.props.blocked = true;
      }
      await flush();
      wait.resolve();
      await pending;
      assert.deepEqual(
        paths,
        change === "unchanged" ? ["stun/probe-preview"] : [],
      );
    });
  }
});

test("STUN setup distinguishes new, copied and explicitly selected routes", async (t) => {
  for (const mode of [
    "new collision",
    "copy collision",
    "changed edit",
    "queued change",
    "wrong before",
    "new",
    "edit",
    "new queued collision",
    "new wrong before",
  ] as const) {
    await t.test(mode, async (t) => {
      const wait = Promise.withResolvers<void>();
      const paths: string[] = [];
      const creating = mode.startsWith("new") || mode === "copy collision";
      const host = harness(
        async (path, body) => {
          paths.push(path);
          return {
            id: "setup",
            version: 2,
            identityVersion: 1,
            actor: "owner",
            expires: "2099-01-01T00:00:00Z",
            cancelled: false,
            digest: "d".repeat(64),
            after: body,
            before:
              mode === "new wrong before"
                ? config
                : creating || mode === "wrong before"
                  ? null
                  : config,
          };
        },
        async (action, current) => {
          await wait.promise;
          if (current && !current()) throw Error("authentication_superseded");
          return action();
        },
        { components: ["./ConfigurationReview.vue"] },
      );
      const mounted = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [structuredClone(config)],
          jobs: [],
        },
      });
      t.after(() => mounted.app.unmount());
      if (!mode.startsWith("new")) {
        const label = creating ? messages.en.stunCopy : messages.en.stunEdit;
        await click(
          host
            .nodes()
            .find((n) => n.type === "button" && n.text?.trim() === label)!,
        );
      }
      if (creating)
        await set(
          host.id("stun-name"),
          mode.startsWith("new") && mode !== "new collision"
            ? "new-route"
            : config.name,
        );
      await set(host.id("stun-server"), "[::1]:16675");
      const change = () => {
        mounted.props.state.services[0].stun.server = "127.0.0.1:16676";
      };
      if (mode === "changed edit") change();
      const submit = host
        .nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
      if (mode === "queued change") change();
      if (mode === "new queued collision")
        mounted.props.state.services.push({ ...config, name: "new-route" });
      wait.resolve();
      await submit;
      await flush();
      const valid = mode === "new" || mode === "edit";
      assert.deepEqual(
        paths,
        valid || mode.endsWith("wrong before") ? ["preview"] : [],
      );
      assert.equal(
        host.nodes().some((n) => n.props.id === "stun-review"),
        valid,
      );
      if (!valid) assert.ok(host.id("stun-error").text);
    });
  }
});

test("STUN submissions require a definite rejection or non-dispatch before fresh review", async (t) => {
  class Rejection extends Error {
    constructor(publicCode: string) {
      super(publicCode);
      this.code = publicCode;
    }
    code: string;
  }
  for (const action of ["probe", "config"] as const) {
    for (const failure of [
      "approval_expired",
      "local-expiry",
      "approval_consumed",
      "connection_unknown",
      "outcome_unknown",
      "queued-identity",
      "queued-observed",
      "different-identity",
      "different-owner",
      "different-session",
      "observed-job",
    ] as const) {
      await t.test(action + ":" + failure, async (t) => {
        const probe = action === "probe";
        const calls: string[] = [];
        const receipts: string[] = [];
        const response = Promise.withResolvers<void>();
        const queued = failure.startsWith("queued-");
        const lock = Promise.withResolvers<void>();
        let previews = 0;
        const host = harness(
          async (path, body) => {
            calls.push(path);
            if (path === (probe ? "stun/probe-preview" : "preview"))
              return {
                version: 2,
                identityVersion: previews && queued ? 2 : 1,
                id: "review-" + ++previews,
                actor: "owner",
                digest: "d".repeat(64),
                before: config,
                after: probe ? config : body,
                expires:
                  failure === "local-expiry"
                    ? "2020-01-01T00:00:00Z"
                    : "2099-01-01T00:00:00Z",
                ...(probe ? { operation: "stun.binding" } : {}),
                cancelled: false,
              };
            if (path === (probe ? "stun/probe-execute" : "execute")) {
              assert.equal(body.planId, "review-1");
              await response.promise;
              throw new Rejection(
                failure === "different-identity"
                  ? "connection_unknown"
                  : failure.startsWith("different-") ||
                      failure === "observed-job"
                    ? "approval_expired"
                    : failure,
              );
            }
            assert.fail(path);
          },
          async (action, current) => {
            if (queued && previews === 1) await lock.promise;
            if (current && !current()) throw Error("authentication_superseded");
            return action();
          },
          {
            components: ["./ConfigurationReview.vue"],
            globals: { Error },
            api: { APIError: Rejection },
          },
        );
        const mounted = host.mount("StunView.vue", {
          locale: "en",
          active: true,
          blocked: false,
          recovery: null,
          onReceipt: (id: string) => receipts.push(id),
          state: {
            version: 2,
            identityVersion: 1,
            canWrite: true,
            writeBlocked: false,
            sessionStamp: "a".repeat(64),
            ownerStamp: "b".repeat(64),
            services: [structuredClone(config)],
            jobs: [],
          },
        });
        t.after(() => mounted.app.unmount());
        const button = (label: string) =>
          host
            .nodes()
            .find((n) => n.type === "button" && n.text?.trim() === label)!;
        if (!probe) {
          await click(button(messages.en.stunEdit));
          await set(host.id("stun-enabled"), false);
        }
        const preview = async () => {
          if (probe) await click(host.id("stun-probe-" + config.name));
          else {
            await host
              .nodes()
              .find((n) => n.type === "form")!
              .props.onSubmit({ preventDefault() {} });
            await flush();
          }
        };
        await preview();
        await click(button(messages.en.execute));
        if (queued || failure === "different-identity")
          mounted.props.state.identityVersion = 2;
        if (failure === "different-owner")
          mounted.props.state.ownerStamp = "c".repeat(64);
        if (failure === "different-session")
          mounted.props.state.sessionStamp = "c".repeat(64);
        if (failure === "observed-job" || failure === "queued-observed")
          mounted.props.state.jobs = [
            {
              id: "seen",
              digest: "d".repeat(64),
              version: 2,
              planId: "review-1",
              service: config.name,
              status: "running",
              ...(probe ? { operation: "stun.binding" } : {}),
            },
          ];
        await flush();
        lock.resolve();
        response.resolve();
        await flush();
        const expired =
          failure === "approval_expired" || failure === "local-expiry";
        const canReview = expired || failure === "queued-identity";
        if (canReview) {
          assert.equal(receipts.at(-1), "");
          assert.equal(
            host.id("stun-error").text,
            expired ? messages.en.approval_expired : messages.en.stunChanged,
          );
          assert.equal(
            host.nodes().some((n) => n.props.id === "stun-receipt"),
            false,
          );
        } else {
          assert.equal(receipts.at(-1), "review-1");
          assert.ok(host.id("stun-receipt"));
        }
        await preview();
        assert.equal(previews, canReview ? 2 : 1);
        if (failure === "queued-identity") assert.ok(host.id("stun-review"));
        assert.equal(
          calls.filter((path) => path.endsWith("execute")).length,
          queued || failure === "local-expiry" ? 0 : 1,
        );
      });
    }
  }
});

test("STUN shows an exact submitted receipt before history catches up, without launching another probe", async (t) => {
  for (const outcome of [
    "succeeded",
    "timeout",
    "sessionStamp",
    "ownerStamp",
    "identityVersion",
  ] as const) {
    await t.test(outcome, async (t) => {
      const original = {
        ...job,
        service: config.name,
        digest: "d".repeat(64),
        version: 2,
      };
      const terminal =
        outcome !== "timeout"
          ? original
          : {
              ...original,
              status: "failed",
              code: "stun_timeout",
              stun: undefined,
            };
      const answers = [
        { ...original, service: "not-the-approved-service" },
        { ...original, operation: "ddns.fixture_sync" },
        { ...original, planId: "other-plan" },
        {
          ...original,
          status: "unknown",
          code: "interrupted",
          stun: undefined,
        },
        terminal,
      ];
      const calls: string[] = [];
      const host = harness(
        async (path, body) => {
          calls.push(path);
          assert.equal(path, "stun/probe-result");
          assert.equal(body.jobId, job.id);
          return answers.shift();
        },
        undefined,
        { components: ["./ConfigurationReview.vue"] },
      );
      const mounted = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [config],
          jobs: [],
        },
        recovery: {
          plan: {
            id: job.planId,
            operation: job.operation,
            version: 2,
            digest: original.digest,
            before: null,
            after: config,
            expires: "2020-01-01T00:00:00Z",
          },
          key: "owned-original",
          jobId: job.id,
        },
      });
      t.after(() => mounted.app.unmount());
      const rows = () =>
        host.nodes().filter((n) => n.props["data-observation-id"] === job.id);
      const shows = (text: string) =>
        host.nodes().some((n) => n.text?.includes(text));
      await flush();
      for (let i = 0; i < 4; i++) {
        await click(host.id("stun-receipt"));
        assert.equal(
          rows().length,
          0,
          "a mismatch or an unknown receipt cannot become a terminal result",
        );
        assert.equal(shows(job.stun.mapped), false);
      }
      await click(host.id("stun-receipt"));
      const visible = () => {
        assert.equal(
          rows().length,
          1,
          "show the result even when the history request lags",
        );
        assert.equal(shows(job.stun.mapped), outcome !== "timeout");
        assert.equal(shows(messages.en.stunTimeout), outcome === "timeout");
        assert.equal(
          host.nodes().some((n) => n.props["data-stun-cancel"]),
          false,
        );
      };
      visible();
      if (outcome !== "succeeded" && outcome !== "timeout") {
        mounted.props.state = {
          ...mounted.props.state,
          [outcome]: outcome === "identityVersion" ? 2 : "c".repeat(64),
        };
        await flush();
        assert.equal(shows(job.stun.mapped), false);
        assert.equal(rows().length, 0);
        assert.deepEqual(calls, Array(5).fill("stun/probe-result"));
        return;
      }
      mounted.props.state = {
        ...mounted.props.state,
        jobs: [{ ...original, status: "running", stun: undefined }],
      };
      await flush();
      visible();
      mounted.props.state = { ...mounted.props.state, jobs: [terminal] };
      await flush();
      visible();
      mounted.props.state = {
        ...mounted.props.state,
        jobs: [],
        sessionStamp: "c".repeat(64),
      };
      await flush();
      assert.equal(shows(job.stun.mapped), false);
      assert.equal(rows().length, 0);
      assert.deepEqual(calls, Array(5).fill("stun/probe-result"));
    });
  }
});

test("STUN editing an IPv6 loopback timeout preserves the exact UDP profile under review", async (t) => {
  for (const mode of [
    "explicit",
    "legacy",
    "changed reply",
    "copy",
    "switch to tcp",
  ] as const) {
    await t.test(mode, async (t) => {
      const saved = {
        ...config,
        stun: {
          ...config.stun,
          server: "[::1]:16675",
          ...(mode === "legacy" ? {} : { transport: "udp" }),
        },
      };
      const calls: unknown[] = [];
      const copy = mode === "copy";
      const host = harness(
        async (path, body) => {
          calls.push([path, structuredClone(body)]);
          const after = structuredClone(body);
          if (mode === "changed reply") delete after.stun.transport;
          return {
            id: "edit-udp",
            version: 2,
            identityVersion: 1,
            actor: "owner",
            expires: "2099-01-01T00:00:00Z",
            cancelled: false,
            digest: "d".repeat(64),
            before: copy ? null : saved,
            after,
          };
        },
        undefined,
        { components: ["./ConfigurationReview.vue"] },
      );
      const mounted = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [saved],
          jobs: [],
        },
      });
      t.after(() => mounted.app.unmount());
      const label = copy ? messages.en.stunCopy : messages.en.stunEdit;
      await click(
        host
          .nodes()
          .find((n) => n.type === "button" && n.text?.trim() === label)!,
      );
      if (copy) await set(host.id("stun-name"), "second");
      if (mode === "switch to tcp") await set(host.id("stun-transport"), "tcp");
      await set(host.id("stun-timeoutMs"), 2100);
      await host
        .nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
      const transport =
        mode === "switch to tcp"
          ? "tcp"
          : copy
            ? undefined
            : saved.stun.transport;
      const expected = {
        ...saved,
        name: copy ? "second" : saved.name,
        enabled: !copy,
        stun: {
          ...config.stun,
          server: saved.stun.server,
          timeoutMs: 2100,
          ...(transport ? { transport } : {}),
        },
      };
      assert.deepEqual(JSON.parse(JSON.stringify(calls)), [
        ["preview", expected],
      ]);
      assert.equal(
        host.nodes().some((n) => n.props.id === "stun-review"),
        mode !== "changed reply",
      );
    });
  }
});

test("a queued STUN recheck must still be approved at dispatch, not merely at click", async (t) => {
  for (const change of [
    "expired",
    "leave-return",
    "edited",
    "blocked",
    "observed",
    "unchanged",
  ] as const) {
    await t.test(change, async (t) => {
      const wait = Promise.withResolvers<void>();
      const calls: string[] = [],
        receipts: string[] = [];
      const until = Date.parse("2099-01-01T00:00:00Z");
      let now = until - 1000;
      const host = harness(
        async (path) => {
          calls.push(path);
          if (path === "stun/probe-preview")
            return {
              version: 2,
              identityVersion: 1,
              id: job.planId,
              operation: job.operation,
              digest: "d".repeat(64),
              before: config,
              after: config,
              expires: new Date(until).toISOString(),
            };
          if (path === "stun/probe-execute")
            return {
              ...job,
              service: config.name,
              digest: "d".repeat(64),
              version: 2,
            };
          assert.fail(path);
        },
        async (action, current) => {
          if (calls.length) await wait.promise;
          if (current && !current()) throw Error("authentication_superseded");
          return action();
        },
        {
          components: ["./ConfigurationReview.vue"],
          globals: {
            Date: class extends Date {
              static now() {
                return now;
              }
            },
          },
        },
      );
      const mounted = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        onReceipt: (id: string) => receipts.push(id),
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [structuredClone(config)],
          jobs: [],
        },
      });
      t.after(() => mounted.app.unmount());
      await click(host.id("stun-probe-" + config.name));
      const execute = host
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === messages.en.execute,
        )!;
      const pending = click(execute);
      await flush();
      assert.deepEqual(calls, ["stun/probe-preview"]);
      assert.equal(receipts.at(-1), job.planId);
      if (change === "expired") now = until;
      if (change === "leave-return") {
        mounted.props.active = false;
        await flush();
        mounted.props.active = true;
      }
      if (change === "edited")
        mounted.props.state.services[0].stun.timeoutMs = 2000;
      if (change === "blocked") mounted.props.blocked = true;
      if (change === "observed")
        mounted.props.state.jobs = [
          {
            ...job,
            service: config.name,
            status: "running",
            stun: undefined,
            digest: "d".repeat(64),
            version: 2,
          },
        ];
      await flush();
      wait.resolve();
      await pending;
      await flush();
      assert.deepEqual(
        calls,
        change === "unchanged"
          ? ["stun/probe-preview", "stun/probe-execute"]
          : ["stun/probe-preview"],
      );
      if (change === "observed") {
        assert.equal(
          receipts.at(-1),
          job.planId,
          "an actual job still needs a receipt",
        );
        assert.ok(host.id("stun-receipt"));
      } else {
        assert.equal(receipts.at(-1), "");
        mounted.props.blocked = false;
        await flush();
        assert.equal(
          host.id("stun-probe-" + config.name).props.disabled,
          false,
        );
      }
    });
  }
});

test("only a current direct STUN execution can be stopped before its history row arrives", async (t) => {
  for (const scenario of [
    "early",
    "after read",
    "digest mismatch",
    "receipt version",
    "recovered",
    "conflict",
    "removed",
    "session",
    "owner",
    "identity",
    "version",
    "hold",
    "unknown",
    "while queued",
    "wrong read",
    "next probe",
  ]) {
    await t.test(scenario, async (t) => {
      const plan = {
        id: "1".repeat(48),
        actor: "owner",
        digest: "d".repeat(64),
        operation: "stun.binding",
        version: 2,
        identityVersion: 1,
        before: config,
        after: config,
        expires: "2099-01-01T00:00:00Z",
        cancelled: false,
      };
      const run = {
        id: "2".repeat(48),
        planId: plan.id,
        actor: "actor-alias",
        operation: plan.operation,
        service: config.name,
        status: "running",
        digest: scenario === "digest mismatch" ? "e".repeat(64) : plan.digest,
        version: scenario === "receipt version" ? 1 : 2,
        at: job.at,
      };
      const calls: string[] = [];
      const cancelled: unknown[] = [];
      const queued = Promise.withResolvers<void>();
      let pause = false;
      const host = harness(
        async (path, body) => {
          calls.push(path);
          if (path === "stun/probe-preview") return plan;
          if (path === "stun/probe-execute") return run;
          if (path === "stun/probe-cancel") {
            cancelled.push({ ...body });
            return { jobId: run.id, cancelRequested: true };
          }
          assert.equal(path, "stun/probe-result");
          assert.equal(body.jobId, run.id);
          if (scenario === "wrong read")
            return { ...run, planId: "9".repeat(48) };
          if (scenario === "next probe")
            return { ...run, status: "failed", code: "stun_timeout" };
          if (scenario === "unknown") return { ...run, status: "unknown" };
          return cancelled.length
            ? { ...run, status: "failed", code: "stun_cancelled" }
            : { ...run };
        },
        async (action, current) => {
          if (pause) await queued.promise;
          if (current && !current())
            throw new Error("authentication_superseded");
          return action();
        },
        { components: ["./ConfigurationReview.vue"] },
      );
      const m = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [config],
          jobs: [],
        },
        recovery:
          scenario === "recovered"
            ? { plan, key: "original", jobId: run.id }
            : null,
      });
      t.after(() => m.app.unmount());
      const button = () =>
        host.nodes().find((n) => n.props["data-stun-cancel"] === run.id);
      if (scenario === "recovered") await click(host.id("stun-receipt"));
      else {
        await click(host.id("stun-probe-" + config.name));
        await click(
          host
            .nodes()
            .find(
              (n) =>
                n.type === "button" && n.text?.trim() === messages.en.execute,
            )!,
        );
        assert.deepEqual(calls, ["stun/probe-preview", "stun/probe-execute"]);
      }
      const stop = button();
      if (
        ["digest mismatch", "receipt version", "recovered"].includes(scenario)
      ) {
        assert.equal(Boolean(stop), false);
        return;
      }
      assert.ok(stop);
      if (
        ["after read", "unknown", "wrong read", "next probe"].includes(scenario)
      )
        await click(host.id("stun-receipt"));
      if (scenario === "next probe") {
        plan.id = run.planId = "4".repeat(48);
        run.id = "5".repeat(48);
        await click(host.id("stun-probe-" + config.name));
        await click(
          host
            .nodes()
            .find(
              (n) =>
                n.type === "button" && n.text?.trim() === messages.en.execute,
            )!,
        );
        assert.ok(button());
        await click(stop);
        assert.deepEqual(cancelled, []);
        return;
      }
      if (scenario === "removed" || scenario === "conflict") {
        m.props.state.jobs = [
          scenario === "removed" ? run : { ...run, service: "other" },
        ];
        await flush();
        m.props.state.jobs = [];
      }
      if (scenario === "session") m.props.state.sessionStamp = "f".repeat(64);
      if (scenario === "owner") m.props.state.ownerStamp = "f".repeat(64);
      if (scenario === "identity") m.props.state.identityVersion++;
      if (scenario === "version") m.props.state.version++;
      if (scenario === "hold") m.props.state.writeBlocked = true;
      await flush();
      pause = scenario === "while queued";
      const done = click(stop);
      if (pause) {
        m.props.state.jobs = [{ ...run, status: "failed" }];
        await flush();
        queued.resolve();
      }
      await done;
      const allowed = scenario === "early" || scenario === "after read";
      assert.deepEqual(cancelled, allowed ? [{ jobId: run.id }] : []);
      if (allowed) {
        assert.deepEqual(calls.slice(-2), [
          "stun/probe-cancel",
          "stun/probe-result",
        ]);
        assert.equal(
          host.nodes().some((n) => n.text?.includes(messages.en.stunCancelled)),
          true,
        );
      }
      assert.equal(Boolean(button()), false);
    });
  }
});

test("STUN keeps the exact submitted terminal result visible outside the selected history slice", async (t) => {
  for (const mode of [
    "submit",
    "recover",
    "timeout",
    "session",
    "owner",
    "identity",
    "mismatch",
    "page",
    "filter",
  ]) {
    await t.test(mode, async (t) => {
      const plan = {
        id: "1".repeat(48),
        actor: "owner",
        digest: "d".repeat(64),
        operation: "stun.binding",
        version: 2,
        identityVersion: 1,
        before: config,
        after: config,
        expires: "2099-01-01T00:00:00Z",
        cancelled: false,
      };
      const terminal = {
        ...job,
        id: "2".repeat(48),
        planId: plan.id,
        digest: plan.digest,
        version: 2,
        service: mode === "mismatch" ? "not-approved" : config.name,
        ...(mode === "timeout"
          ? { status: "failed", code: "stun_timeout", stun: undefined }
          : {}),
      };
      const previous = Array.from({ length: 21 }, (_, i) => ({
        ...job,
        service: "earlier",
        id: "earlier-" + i,
        planId: "other-" + i,
        stun: { ...job.stun, mapped: "127.0.0.1:23455" },
      }));
      const calls: string[] = [];
      const host = harness(
        async (path) => {
          calls.push(path);
          if (path === "stun/probe-preview") return plan;
          if (path === "stun/probe-execute") return terminal;
          assert.equal(path, "stun/probe-result");
          return terminal;
        },
        undefined,
        {
          components: [
            "./ConfigurationReview.vue",
            "./ObservationHistoryControls.vue",
          ],
        },
      );
      const m = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [config],
          jobs: previous,
        },
        recovery:
          mode === "submit"
            ? null
            : { plan, key: "original", jobId: terminal.id },
      });
      t.after(() => m.app.unmount());
      await flush();
      if (mode !== "page")
        await set(host.id("stun-history-service"), "earlier");
      if (mode !== "filter") await click(host.id("stun-history-next"));
      if (mode === "submit") {
        await click(host.id("stun-probe-" + config.name));
        await click(
          host
            .nodes()
            .find(
              (n) =>
                n.type === "button" && n.text?.trim() === messages.en.execute,
            )!,
        );
      } else await click(host.id("stun-receipt"));
      const shown = () =>
        host
          .nodes()
          .filter((n) => n.props["data-observation-id"] === terminal.id).length;
      assert.equal(
        host.id("stun-history-service").value,
        mode === "page" ? "" : "earlier",
      );
      assert.equal(
        host.id("stun-history-next").props.disabled,
        mode !== "filter",
      );
      assert.equal(shown(), mode === "mismatch" ? 0 : 1);
      assert.equal(
        host.nodes().some((n) => n.text?.includes(job.stun.mapped)),
        !["mismatch", "timeout"].includes(mode),
      );
      if (mode === "timeout")
        assert.ok(
          host.nodes().some((n) => n.text?.includes(messages.en.stunTimeout)),
        );
      if (mode === "mismatch") {
        assert.ok(host.id("stun-receipt"));
      } else if (mode === "filter") {
        await set(host.id("stun-history-service"), "");
        assert.equal(shown(), 1);
        await set(host.id("stun-history-service"), "earlier");
        assert.equal(shown(), 0);
      } else if (["session", "owner", "identity"].includes(mode)) {
        m.props.state = {
          ...m.props.state,
          [mode === "identity" ? "identityVersion" : mode + "Stamp"]:
            mode === "identity" ? 2 : "c".repeat(64),
        };
        await flush();
        assert.equal(shown(), 0);
      } else {
        m.props.state = { ...m.props.state, jobs: [...previous, terminal] };
        await flush();
        assert.equal(shown(), 1);
        await click(host.id("stun-history-previous"));
        assert.equal(shown(), mode === "page" ? 1 : 0);
        await set(host.id("stun-history-service"), "earlier");
        assert.equal(shown(), 0);
        await set(host.id("stun-history-service"), "");
        assert.equal(
          shown(),
          1,
          "the matching page never duplicates the result",
        );
      }
      assert.deepEqual(
        calls,
        mode === "submit"
          ? ["stun/probe-preview", "stun/probe-execute"]
          : ["stun/probe-result"],
      );
    });
  }
});

test("STUN configuration must still match its reviewed route when an owner save leaves the queue", async (t) => {
  for (const change of [
    "changed profile",
    "changed form",
    "new collision",
    "owner",
    "session",
    "role",
    "inactive",
    "late replacement",
    "removed",
    "version",
    "read only",
    "leave-return",
    "other write",
    "expired",
    "observed",
    "edit",
    "new",
  ] as const) {
    await t.test(change, async (t) => {
      const wait = Promise.withResolvers<void>();
      const paths: string[] = [],
        receipts: string[] = [];
      const response = Promise.withResolvers<void>();
      const creating = change.startsWith("new");
      const until = Date.parse("2099-01-01T00:00:00Z");
      let now = until - 1000;
      const host = harness(
        async (path, body) => {
          paths.push(path);
          if (path === "preview")
            return {
              version: 2,
              identityVersion: 1,
              id: "setup",
              actor: "owner",
              digest: "d".repeat(64),
              before: creating ? null : config,
              after: body,
              expires: new Date(until).toISOString(),
              cancelled: false,
            };
          if (path === "execute") {
            if (change === "late replacement") await response.promise;
            return {
              id: "saved",
              planId: "setup",
              version: 3,
              status: "succeeded",
            };
          }
          assert.fail(path);
        },
        async (action, current) => {
          if (paths.length) await wait.promise;
          if (current && !current()) throw Error("authentication_superseded");
          return action();
        },
        {
          components: ["./ConfigurationReview.vue"],
          globals: {
            Date: class extends Date {
              static now() {
                return now;
              }
            },
          },
        },
      );
      const mounted = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        onReceipt: (id: string) => receipts.push(id),
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [structuredClone(config)],
          jobs: [],
        },
      });
      t.after(() => mounted.app.unmount());
      const button = (label: string) =>
        host
          .nodes()
          .find((n) => n.type === "button" && n.text?.trim() === label)!;
      if (creating) await set(host.id("stun-name"), "new-route");
      else await click(button(messages.en.stunEdit));
      await set(host.id("stun-server"), "[::1]:16675");
      await host
        .nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
      const pending = click(button(messages.en.execute));
      await flush();
      assert.deepEqual(paths, ["preview"]);
      assert.equal(receipts.at(-1), "setup");
      const state = mounted.props.state;
      if (change === "changed form")
        await set(host.id("stun-server"), "[::1]:16789");
      if (change === "owner") state.ownerStamp = "c".repeat(64);
      if (change === "session") state.sessionStamp = "c".repeat(64);
      if (change === "role") state.canWrite = false;
      if (change === "inactive") mounted.props.active = false;
      if (change === "changed profile")
        state.services[0].stun.transport = "udp";
      if (change === "new collision")
        state.services.push({ ...config, name: "new-route" });
      if (change === "removed") state.services = [];
      if (change === "version") state.version++;
      if (change === "read only") state.writeBlocked = true;
      if (change === "leave-return") {
        mounted.props.active = false;
        await flush();
        mounted.props.active = true;
      }
      if (change === "other write") mounted.props.blocked = true;
      if (change === "expired") now = until;
      if (change === "observed")
        state.jobs = [{ id: "saved", planId: "setup", status: "running" }];
      await flush();
      wait.resolve();
      if (change === "late replacement") {
        await flush();
        assert.deepEqual(paths, ["preview", "execute"]);
        state.version = 4;
        state.services[0].stun.server = "[::1]:16888";
        await flush();
        response.resolve();
      }
      await pending;
      await flush();
      const valid =
        change === "edit" || change === "new" || change === "late replacement";
      assert.deepEqual(paths, valid ? ["preview", "execute"] : ["preview"]);
      if (change === "session" || change === "owner") return;
      assert.equal(receipts.at(-1), change === "observed" ? "setup" : "");
      if (change === "late replacement")
        assert.equal(host.id("stun-error").text, messages.en.stunChanged);
      if (change === "observed") assert.ok(host.id("stun-receipt"));
      else if (!valid) assert.ok(host.id("stun-error").text);
    });
  }
});

for (const transition of [
  "none",
  "polled",
  "session",
  "owner",
  "identity",
  "version",
  "rule",
  "authority",
  "failed",
])
  test(
    "STUN setup and two explicit observations before history catches up: " +
      transition,
    async (t) => {
      const paths: string[] = [];
      let profile = structuredClone(config);
      let index = 0;
      const host = harness(
        async (path, body) => {
          paths.push(path);
          if (path === "preview") {
            profile = structuredClone(body) as typeof config;
            return {
              version: 2,
              identityVersion: 1,
              id: "save",
              actor: "owner",
              before: null,
              after: profile,
              digest: "d".repeat(64),
              expires: "2099-01-01T00:00:00Z",
            };
          }
          if (path === "execute")
            return {
              id: "saved",
              planId: "save",
              version: 3,
              status: "succeeded",
            };
          if (path === "stun/probe-preview") {
            index++;
            return {
              version: 3,
              identityVersion: 1,
              id: String(index).repeat(48),
              actor: "owner",
              operation: job.operation,
              before: profile,
              after: profile,
              digest: "d".repeat(64),
              expires: "2099-01-01T00:00:00Z",
            };
          }
          if (path === "stun/probe-execute" && transition === "polled")
            return {
              ...job,
              id: String(index + 2).repeat(48),
              planId: String(index).repeat(48),
              digest: "d".repeat(64),
              version: 3,
              service: profile.name,
              status: "running",
              stun: undefined,
            };
          if (path === "stun/probe-execute" || path === "stun/probe-result")
            return {
              ...job,
              status:
                index === 1 && transition === "failed" ? "failed" : "succeeded",
              id: String(index + 2).repeat(48),
              planId: String(index).repeat(48),
              digest: "d".repeat(64),
              version: 3,
              service: profile.name,
              stun: {
                ...job.stun,
                server: profile.stun.server,
                mapped: "127.0.0.1:" + (23455 + index),
                observedAt: "2026-11-01T00:00:0" + index + "Z",
              },
            };
          assert.fail(path);
        },
        undefined,
        { components: ["./ConfigurationReview.vue"] },
      );
      const m = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [],
          jobs: [],
        },
      });
      t.after(() => m.app.unmount());
      const approve = async () =>
        click(
          host
            .nodes()
            .find(
              (n) =>
                n.type === "button" && n.text?.trim() === messages.en.execute,
            )!,
        );
      await set(host.id("stun-name"), config.name);
      await set(host.id("stun-enabled"), true);
      await host
        .nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
      await approve();
      assert.deepEqual(paths, ["preview", "execute"]);
      m.props.state.version = 3;
      m.props.state.services = [profile];
      await flush();
      await click(host.id("stun-compare-" + profile.name));
      const read = () =>
        host
          .nodes()
          .filter((n) => host.id("stun-comparison").contains(n))
          .map((n) => n.text ?? "")
          .join(" ");
      assert.ok(read().includes(messages.en.stunCompareEmpty));
      const probe = async () => {
        await click(host.id("stun-probe-" + profile.name));
        await approve();
        await flush();
        if (transition === "polled") await click(host.id("stun-receipt"));
      };
      await probe();
      assert.equal(read().includes("127.0.0.1:23456"), transition !== "failed");
      const state = m.props.state;
      if (transition === "owner") state.ownerStamp = "c".repeat(64);
      if (transition === "session") state.sessionStamp = "e".repeat(64);
      if (transition === "identity") state.identityVersion++;
      if (transition === "authority") {
        state.canWrite = false;
        await flush();
        state.canWrite = true;
      }
      if (transition === "rule") {
        state.services[0].stun.timeoutMs++;
        await flush();
        state.services[0].stun.timeoutMs--;
      }
      if (transition === "version") {
        state.version++;
        await flush();
        state.version--;
      }
      await flush();
      if (!host.nodes().some((n) => n.props.id === "stun-comparison"))
        await click(host.id("stun-compare-" + profile.name));
      await probe();
      if (transition !== "none" && transition !== "polled") {
        assert.ok(read().includes(messages.en.stunCompareOne));
        assert.ok(!read().includes("127.0.0.1:23456"));
        assert.ok(read().includes("127.0.0.1:23457"));
        assert.equal(paths.filter((p) => p === "stun/probe-execute").length, 2);
        return;
      }
      assert.ok(read().includes(messages.en.stunCompareChanged));
      assert.ok(read().includes("127.0.0.1:23456"));
      assert.ok(read().includes("127.0.0.1:23457"));
      for (const locale of preferences.locales) {
        m.props.locale = locale;
        await flush();
        assert.ok(read().includes(messages[locale].stunCompareChanged));
        assert.ok(read().includes(messages[locale].stunCompareHelp));
      }
      // The first row can arrive after both exact receipts. Do not count it
      // twice. If history shows an intervening failure, stop comparing.
      m.props.locale = "en";
      m.props.state.jobs = [
        {
          ...job,
          id: "3".repeat(48),
          planId: "1".repeat(48),
          digest: "d".repeat(64),
          version: 3,
          service: profile.name,
          stun: { ...job.stun, observedAt: "2026-11-01T00:00:01Z" },
        },
      ];
      await flush();
      assert.ok(read().includes(messages.en.stunCompareChanged));
      assert.equal(read().split("127.0.0.1:23456").length, 2);
      m.props.state.jobs.push({
        ...m.props.state.jobs[0],
        id: "f".repeat(48),
        planId: "b".repeat(48),
        status: "failed",
        code: "stun_timeout",
        stun: undefined,
      });
      await flush();
      assert.ok(!read().includes(messages.en.stunCompareChanged));
      assert.ok(!read().includes("127.0.0.1:23456"));
      await click(host.id("stun-comparison-close"));
      assert.ok(!host.nodes().some((n) => n.props.id === "stun-comparison"));
      assert.deepEqual(paths, [
        "preview",
        "execute",
        "stun/probe-preview",
        "stun/probe-execute",
        ...(transition === "polled" ? ["stun/probe-result"] : []),
        "stun/probe-preview",
        "stun/probe-execute",
        ...(transition === "polled" ? ["stun/probe-result"] : []),
      ]);
    },
  );

test("STUN profile comparison never skips a more recent failure, changed route or withdrawn owner scope", async (t) => {
  const a = {
    ...job,
    version: 2,
    service: config.name,
    id: "1".repeat(48),
    planId: "2".repeat(48),
    digest: "a".repeat(64),
  };
  const b = {
    ...a,
    id: "3".repeat(48),
    planId: "4".repeat(48),
    stun: { ...job.stun, observedAt: "2026-11-01T00:00:02Z" },
  };
  const host = harness(async (path) => assert.fail(path), undefined, {
    components: ["./ConfigurationReview.vue"],
  });
  const m = host.mount("StunView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    state: {
      version: 2,
      identityVersion: 1,
      canWrite: true,
      writeBlocked: false,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      services: [structuredClone(config)],
      jobs: [a, b],
    },
  });
  t.after(() => m.app.unmount());
  const toggle = () => click(host.id("stun-compare-" + config.name));
  const read = () =>
    host
      .nodes()
      .filter((n) => host.id("stun-comparison").contains(n))
      .map((n) => n.text ?? "")
      .join(" ");
  await toggle();
  assert.ok(read().includes(messages.en.stunCompareSame));
  for (const patch of [
    { status: "failed" },
    { status: "running" },
    { status: "unknown" },
    { version: 1 },
    { stun: { ...b.stun, transport: "tcp" } },
    { stun: { ...b.stun, server: "127.0.0.1:16677" } },
  ]) {
    m.props.state.jobs = [a, { ...b, ...patch }];
    await flush();
    assert.ok(!read().includes(job.stun.mapped));
  }
  m.props.state.jobs = [a, { ...b, digest: "b".repeat(64) }];
  await flush();
  assert.ok(!read().includes(messages.en.stunCompareSame));
  m.props.state.services[0].stun.timeoutMs++;
  await flush();
  assert.ok(!host.nodes().some((n) => n.props.id === "stun-comparison"));
  await toggle();
  m.props.state.sessionStamp = "e".repeat(64);
  await flush();
  assert.ok(!host.nodes().some((n) => n.props.id === "stun-comparison"));
  m.props.state.canWrite = false;
  await flush();
  assert.ok(
    !host.nodes().some((n) => n.props.id === "stun-compare-" + config.name),
  );
});

test("STUN cancels only the original unsent review and can leave a missing preview", async (t) => {
  class Rejection extends Error {
    code: string;
    constructor(code: string) {
      super(code);
      this.code = code;
    }
  }
  for (const change of [
    "missing probe",
    "missing setup",
    "confirmed",
    "unconfirmed",
    "transport",
    "untyped",
    "owner",
    "session",
    "revision",
    "leave-return",
    "changed draft",
    "observed",
    "other operation",
    "lost after submit",
    "late owner",
  ]) {
    await t.test(change, async (t) => {
      const lock = Promise.withResolvers<void>();
      const response = Promise.withResolvers<void>();
      const calls: string[] = [];
      const setup = change === "missing setup" || change === "changed draft";
      const previewPath = setup ? "preview" : "stun/probe-preview";
      let previews = 0;
      const host = harness(
        async (path, body) => {
          calls.push(path);
          if (path === previewPath)
            return {
              id: "review-" + ++previews,
              actor: "owner",
              version: 2,
              identityVersion: 1,
              digest: "a".repeat(64),
              before: config,
              after: setup ? body : config,
              expires: "2099-01-01T00:00:00Z",
              ...(setup ? {} : { operation: "stun.binding" }),
            };
          if (path === "stun/probe-execute")
            throw new Rejection("connection_unknown");
          assert.equal(path, "cancel");
          assert.equal(body.planId, "review-1");
          await response.promise;
          if (change === "confirmed" || calls.length === 3)
            return { status: "cancelled" };
          if (change === "unconfirmed") return {};
          if (change === "untyped") throw Error("plan_missing");
          throw new Rejection(
            change === "transport" ? "connection_unknown" : "plan_missing",
          );
        },
        async (action, current) => {
          if (calls.length) await lock.promise;
          if (current && !current()) throw Error("authentication_superseded");
          return action();
        },
        {
          components: ["./ConfigurationReview.vue"],
          globals: { Error },
          api: { APIError: Rejection },
        },
      );
      const m = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [structuredClone(config)],
          jobs: [],
        },
      });
      t.after(() => m.app.unmount());
      const button = (label: string) =>
        host
          .nodes()
          .find((n) => n.type === "button" && n.text?.trim() === label)!;
      const preview = async () => {
        if (!setup) return click(host.id("stun-probe-" + config.name));
        await host
          .nodes()
          .find((n) => n.type === "form")!
          .props.onSubmit({ preventDefault() {} });
        await flush();
      };
      if (setup) {
        await click(button(messages.en.stunEdit));
        await set(host.id("stun-enabled"), false);
      }
      await preview();
      const cancel = button(messages.en.cancel);
      if (change === "lost after submit") {
        lock.resolve();
        await click(button(messages.en.execute));
        await click(cancel);
        assert.ok(host.id("stun-receipt"));
        assert.deepEqual(calls, [previewPath, "stun/probe-execute"]);
        return;
      }
      await click(cancel);
      const state = m.props.state;
      if (change === "owner") state.ownerStamp = "c".repeat(64);
      if (change === "session") state.sessionStamp = "c".repeat(64);
      if (change === "revision") state.identityVersion++;
      if (change === "changed draft")
        await set(host.id("stun-server"), "[::1]:16678");
      if (change === "other operation") m.props.blocked = true;
      if (change === "observed")
        state.jobs = [
          {
            ...job,
            service: config.name,
            planId: "review-1",
            status: "running",
            stun: undefined,
          },
        ];
      if (change === "leave-return") {
        m.props.active = false;
        await flush();
        m.props.active = true;
      }
      await flush();
      lock.resolve();
      await flush();
      if (change === "late owner") state.ownerStamp = "d".repeat(64);
      response.resolve();
      await flush();
      const stale = [
        "owner",
        "session",
        "revision",
        "leave-return",
        "changed draft",
        "observed",
        "other operation",
      ].includes(change);
      assert.deepEqual(calls, stale ? [previewPath] : [previewPath, "cancel"]);
      if (change === "observed") {
        assert.ok(button(messages.en.cancel).props.disabled);
        return;
      }
      if (change === "other operation") {
        m.props.blocked = false;
        await flush();
      }
      const retry = ["unconfirmed", "transport", "untyped"].includes(change);
      assert.equal(Boolean(button(messages.en.cancel)), retry);
      if (retry) {
        await click(button(messages.en.cancel));
        assert.deepEqual(calls, [previewPath, "cancel", "cancel"]);
        assert.ok(!button(messages.en.cancel));
      }
      await preview();
      assert.ok(button(messages.en.cancel));
      assert.equal(previews, 2);
      const before = calls.slice();
      await click(cancel);
      assert.deepEqual(calls, before);
    });
  }
});

test("STUN cancelled probe rejection requires exact admission evidence", async (t) => {
  for (const scenario of [
    "cancelled",
    "wrong status",
    "redirected",
    "extra field",
    "duplicate",
    "mime",
    "session",
    "owner",
    "identity",
    "changed service",
    "lost",
    "consumed",
    "job cancellation",
    "already seen",
    "late scope",
    "other job",
  ]) {
    await t.test(scenario, async (t) => {
      const paths: string[] = [];
      const original = "a".repeat(64);
      setExpectedSession(original);
      t.after(() => setExpectedSession(""));
      const reply = Promise.withResolvers<void>();
      const plan = {
        id: "1".repeat(48),
        digest: "d".repeat(64),
        version: 2,
        identityVersion: 1,
        actor: "owner",
        before: config,
        after: config,
        operation: "stun.binding",
        expires: "2099-01-01T00:00:00Z",
      };
      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, init: RequestInit) => {
          paths.push(url);
          const payload = JSON.parse(init.body as string);
          if (url === "/api/stun/probe-preview")
            return Response.json({
              ...plan,
              id: paths.length === 1 ? plan.id : "2".repeat(48),
            });
          assert.equal(payload.planId, plan.id);
          if (url === "/api/cancel") throw Error("cancel reply lost");
          assert.equal(url, "/api/stun/probe-execute");
          await reply.promise;
          if (scenario === "lost") throw Error("execute reply lost");
          const code =
            scenario === "job cancellation"
              ? "stun_cancelled"
              : scenario === "consumed"
                ? "approval_consumed"
                : "cancelled";
          const body =
            scenario === "duplicate"
              ? '{"code":"other","code":"cancelled"}'
              : JSON.stringify(
                  scenario === "extra field" ? { code, extra: true } : { code },
                );
          const response = new Response(body, {
            status: ["consumed", "wrong status"].includes(scenario) ? 409 : 400,
            headers: {
              "Content-Type":
                scenario === "mime" ? "text/plain" : "application/json",
            },
          });
          if (scenario === "redirected")
            Object.defineProperty(response, "redirected", { value: true });
          return response;
        },
      );
      const host = harness(liveAPI, undefined, {
        components: ["./ConfigurationReview.vue"],
        globals: { Error },
        api: { APIError },
      });
      const m = host.mount("StunView.vue", {
        active: true,
        blocked: false,
        recovery: null,
        locale: "en",
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: original,
          ownerStamp: "b".repeat(64),
          services: [structuredClone(config)],
          jobs: [],
        },
      });
      t.after(() => m.app.unmount());
      const button = (text: string) =>
        host
          .nodes()
          .find((n) => n.type === "button" && n.text?.trim() === text)!;
      const preview = () => click(host.id("stun-probe-" + config.name));
      await preview();
      await click(button(messages.en.cancel));
      assert.ok(host.id("stun-review"));
      assert.deepEqual(paths, ["/api/stun/probe-preview", "/api/cancel"]);
      // A lost cancellation alone cannot free the review. This is a
      // separate operator click, never a recovery action or a retry.
      await click(button(messages.en.execute));
      const state = m.props.state;
      if (scenario === "owner") state.ownerStamp = "f".repeat(64);
      if (scenario === "session") state.sessionStamp = "f".repeat(64);
      if (scenario === "late scope") setExpectedSession("f".repeat(64));
      if (scenario === "identity") state.identityVersion++;
      if (scenario === "changed service") state.services[0].stun.timeoutMs++;
      if (scenario === "already seen" || scenario === "other job")
        state.jobs = [
          {
            ...job,
            planId: plan.id,
            status: "running",
            stun: undefined,
            service: scenario === "already seen" ? config.name : "other",
          },
        ];
      await flush();
      reply.resolve();
      await flush();
      assert.deepEqual(paths, [
        "/api/stun/probe-preview",
        "/api/cancel",
        "/api/stun/probe-execute",
      ]);
      if (scenario !== "cancelled") {
        assert.ok(host.id("stun-receipt"));
        return;
      }
      assert.ok(!host.nodes().some((n) => n.props.id === "stun-receipt"));
      assert.equal(host.id("stun-error").text, messages.en.wolNotAdmitted);
      await preview();
      assert.ok(host.id("stun-review"));
      assert.equal(paths.length, 4);
      assert.equal(paths.at(-1), "/api/stun/probe-preview");
    });
  }
});

for (const change of [
  "none",
  "B history",
  "A failure",
  "A history",
  "owner",
  "version",
  "rule",
  "expired",
])
  test(
    "interleaved STUN probes compare only verified receipts from the same profile: " +
      change,
    async (t) => {
      const a = structuredClone(config);
      const b = {
        ...config,
        name: "second",
        stun: { ...config.stun, server: "127.0.0.1:16676" },
      };
      const calls: string[] = [];
      let current = a,
        index = 0;
      const terminal = () => ({
        ...job,
        service: current.name,
        version: 2,
        id: String(index + 3).repeat(48),
        planId: String(index).repeat(48),
        digest: (current === a ? "a" : "b").repeat(64),
        stun: {
          ...job.stun,
          server: current.stun.server,
          mapped: "127.0.0.1:" + (24300 + index),
          observedAt: "2026-11-01T00:00:0" + index + "Z",
        },
      });
      const host = harness(
        async (path, body) => {
          calls.push(path);
          if (path === "stun/probe-preview") {
            index++;
            current = (body as { name: string }).name === a.name ? a : b;
            return {
              version: 2,
              identityVersion: 1,
              actor: "owner",
              id: terminal().planId,
              digest: terminal().digest,
              operation: job.operation,
              before: current,
              after: current,
              expires: "2099-01-01T00:00:00Z",
            };
          }
          assert.equal(path, "stun/probe-execute");
          return terminal();
        },
        undefined,
        { components: ["./ConfigurationReview.vue"] },
      );
      const m = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [a, b],
          jobs: [],
        },
      });
      t.after(() => m.app.unmount());
      const probe = async (name: string) => {
        await click(host.id("stun-probe-" + name));
        await click(
          host
            .nodes()
            .find(
              (n) =>
                n.type === "button" && n.text?.trim() === messages.en.execute,
            )!,
        );
        await flush();
        return terminal();
      };
      const read = () =>
        host
          .nodes()
          .filter((n) => host.id("stun-comparison").contains(n))
          .map((n) => n.text ?? "")
          .join(" ");
      await click(host.id("stun-compare-" + a.name));
      const first = await probe(a.name);
      assert.ok(read().includes(first.stun.mapped));
      const second = await probe(b.name);
      assert.ok(!read().includes(second.stun.mapped));
      const s = m.props.state;
      if (change === "B history") s.jobs = [second];
      if (change === "A history") s.jobs = [first, second];
      if (change === "A failure")
        s.jobs = [
          {
            ...first,
            id: "f".repeat(48),
            planId: "e".repeat(48),
            status: "failed",
            code: "stun_timeout",
            stun: undefined,
          },
        ];
      if (change === "owner") s.ownerStamp = "c".repeat(64);
      if (change === "version") {
        s.version++;
        await flush();
        s.version--;
      }
      if (change === "rule") {
        s.services[0].stun.timeoutMs++;
        await flush();
        s.services[0].stun.timeoutMs--;
      }
      if (change === "expired") {
        const now = Date.now();
        t.mock.method(Date, "now", () => now + 121000);
      }
      await flush();
      if (!host.nodes().some((n) => n.props.id === "stun-comparison"))
        await click(host.id("stun-compare-" + a.name));
      const retained = ["none", "B history", "A history"].includes(change);
      if (retained) assert.ok(read().includes(first.stun.mapped));
      const third = await probe(a.name);

      assert.ok(read().includes(third.stun.mapped));
      assert.ok(!read().includes(second.stun.mapped));
      assert.equal(read().includes(first.stun.mapped), retained);
      assert.equal(read().includes(messages.en.stunCompareChanged), retained);
      s.jobs = [
        first,
        second,
        third,
        {
          ...third,
          id: "f".repeat(48),
          planId: "e".repeat(48),
          status: "failed",
          code: "stun_timeout",
          stun: undefined,
        },
      ];
      await flush();
      assert.ok(!read().includes(third.stun.mapped));
      assert.deepEqual(
        calls,
        Array(3).fill(["stun/probe-preview", "stun/probe-execute"]).flat(),
      );
    },
  );

for (const mode of [
  "timeout",
  "cancelled",
  "direct",
  "other",
  "success",
  "late history",
  "expired",
  "version",
])
  test(
    "STUN manual gap must not bridge an intervening failed probe: " + mode,
    async (t) => {
      const a = structuredClone(config);
      const b = {
        ...a,
        name: "second",
        stun: { ...a.stun, server: "127.0.0.1:16676" },
      };
      let index = 1;
      const reply = (n: number) => {
        const service = n === 2 && mode === "other" ? b : a;
        const failed = n === 2 && mode !== "success";
        return {
          ...job,
          service: service.name,
          version: 2,
          id: String(4 + n).repeat(48),
          planId: String(n).repeat(48),
          digest: (service === a ? "a" : "b").repeat(64),
          status: failed ? "failed" : "succeeded",
          code: failed
            ? mode === "cancelled"
              ? "stun_cancelled"
              : "stun_timeout"
            : undefined,
          stun: failed
            ? undefined
            : {
                ...job.stun,
                server: service.stun.server,
                mapped: "127.0.0.1:" + (24500 + n),
                observedAt: "2026-11-01T00:00:0" + n + "Z",
              },
        };
      };
      const calls: string[] = [];
      const host = harness(
        async (path) => {
          calls.push(path);
          if (path === "stun/probe-preview") {
            const j = reply(++index),
              profile = j.service === a.name ? a : b;
            return {
              version: 2,
              identityVersion: 1,
              actor: "owner",
              operation: j.operation,
              id: j.planId,
              digest: j.digest,
              before: profile,
              after: profile,
              expires: "2099-01-01T00:00:00Z",
            };
          }
          if (mode !== "direct" && path === "stun/probe-execute")
            return {
              ...reply(index),
              status: "running",
              code: undefined,
              stun: undefined,
            };
          assert.ok(
            path === "stun/probe-execute" || path === "stun/probe-result",
          );
          return reply(index);
        },
        undefined,
        { components: ["./ConfigurationReview.vue"] },
      );
      const m = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [a, b],
          jobs: [reply(1)],
        },
      });
      t.after(() => m.app.unmount());
      const probe = async (name: string) => {
        await click(host.id("stun-probe-" + name));
        await click(
          host
            .nodes()
            .find(
              (n) =>
                n.type === "button" && n.text?.trim() === messages.en.execute,
            )!,
        );
        await flush();
        if (mode !== "direct") await click(host.id("stun-receipt"));
      };
      const text = () =>
        host
          .nodes()
          .filter((n) => host.id("stun-comparison").contains(n))
          .map((n) => n.text ?? "")
          .join(" ");
      await click(host.id("stun-compare-" + a.name));
      assert.ok(text().includes("127.0.0.1:24501"));
      await probe(mode === "other" ? b.name : a.name);
      if (mode === "late history") m.props.state.jobs = [reply(1), reply(2)];
      if (mode === "expired") {
        const now = Date.now();
        t.mock.method(Date, "now", () => now + 121000);
      }
      await flush();
      await probe(a.name);
      const comparable = mode === "other" || mode === "success";
      assert.ok(text().includes("127.0.0.1:24503"));
      assert.equal(text().includes("127.0.0.1:24501"), mode === "other");
      assert.equal(text().includes("127.0.0.1:24502"), mode === "success");
      assert.equal(text().includes(messages.en.stunCompareChanged), comparable);
      assert.equal(text().includes(messages.en.stunCompareOne), !comparable);
      await probe(a.name);
      assert.ok(text().includes(messages.en.stunCompareChanged));
      assert.ok(
        text().includes("127.0.0.1:24503") &&
          text().includes("127.0.0.1:24504"),
      );
      m.props.state.jobs = [1, 2, 3, 4].map(reply);
      await flush();
      assert.ok(text().includes(messages.en.stunCompareChanged));
      if (mode === "version") {
        m.props.state.version++;
        await flush();
        await click(host.id("stun-compare-" + a.name));
        assert.ok(!text().includes("127.0.0.1:24504"));
      }
      assert.equal(calls.length, mode === "direct" ? 6 : 9);
    },
  );

for (const mode of [
  "missing",
  "late prefix",
  "history caught up",
  "other service",
  "fresh",
])
  test(
    "STUN expired successful observation cannot be skipped in a comparison: " +
      mode,
    async (t) => {
      const a = structuredClone(config);
      const b = {
        ...a,
        name: "other",
        stun: { ...a.stun, server: "127.0.0.1:16676" },
      };
      const attempts = [a, mode === "other service" ? b : a, b, a, a, a];
      let index = 0;
      const terminal = (n: number) => {
        const service = attempts[n]!;
        return {
          ...job,
          id: (n + 5).toString(16).repeat(48),
          planId: String(n + 1).repeat(48),
          version: 2,
          service: service.name,
          digest: (service === a ? "a" : "b").repeat(64),
          stun: {
            ...job.stun,
            server: service.stun.server,
            mapped: "127.0.0.1:" + (24600 + n),
            observedAt: "2026-11-01T00:00:0" + n + "Z",
          },
        };
      };
      const calls: string[] = [];
      const host = harness(
        async (path, body) => {
          calls.push(path);
          if (path === "stun/probe-preview") {
            const j = terminal(++index),
              service = attempts[index]!;
            assert.equal((body as { name: string }).name, service.name);
            return {
              version: 2,
              identityVersion: 1,
              actor: "owner",
              operation: j.operation,
              id: j.planId,
              digest: j.digest,
              before: service,
              after: service,
              expires: "2099-01-01T00:00:00Z",
            };
          }
          if (path === "stun/probe-execute")
            return { ...terminal(index), status: "running", stun: undefined };
          assert.equal(path, "stun/probe-result");
          assert.equal((body as { jobId: string }).jobId, terminal(index).id);
          return terminal(index);
        },
        undefined,
        { components: ["./ConfigurationReview.vue"] },
      );
      const m = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [a, b],
          jobs: [terminal(0)],
        },
      });
      t.after(() => m.app.unmount());
      const probe = async () => {
        await click(host.id("stun-probe-" + attempts[index + 1]!.name));
        await click(
          host
            .nodes()
            .find(
              (n) =>
                n.type === "button" && n.text?.trim() === messages.en.execute,
            )!,
        );
        await click(host.id("stun-receipt"));
      };
      const panel = () =>
        host
          .nodes()
          .filter((n) => host.id("stun-comparison").contains(n))
          .map((n) => n.text ?? "")
          .join(" ");
      await click(host.id("stun-compare-" + a.name));
      await probe();
      await probe();
      if (mode !== "fresh") {
        const now = Date.now();
        t.mock.method(Date, "now", () => now + 121000);
      }
      if (mode === "history caught up") {
        m.props.state.jobs = [terminal(0), terminal(1), terminal(2)];
        await flush();
      }
      await probe();
      assert.ok(panel().includes(terminal(3).stun.mapped));
      assert.equal(
        panel().includes(terminal(0).stun.mapped),
        mode === "other service",
      );
      assert.equal(
        panel().includes(terminal(1).stun.mapped),
        mode === "history caught up" || mode === "fresh",
      );
      assert.equal(
        panel().includes(messages.en.stunCompareOne),
        mode === "missing" || mode === "late prefix",
      );
      if (mode === "late prefix") {
        m.props.state.jobs = [terminal(0), terminal(1), terminal(2)];
        await flush();
        assert.ok(
          panel().includes(terminal(1).stun.mapped) &&
            panel().includes(terminal(3).stun.mapped),
        );
        assert.ok(panel().includes(messages.en.stunCompareChanged));
      }
      await probe();
      if (mode === "late prefix") {
        // The partial refresh retired the local pair. A3 cannot pair with
        // the dashboard's A1 while A2 is missing. Two fresh probes recover.
        assert.ok(panel().includes(messages.en.stunCompareOne));
        assert.ok(panel().includes(terminal(4).stun.mapped));
        assert.ok(!panel().includes(terminal(1).stun.mapped));
        await probe();
        assert.ok(
          panel().includes(terminal(4).stun.mapped) &&
            panel().includes(terminal(5).stun.mapped),
        );
      } else {
        assert.ok(
          panel().includes(terminal(3).stun.mapped) &&
            panel().includes(terminal(4).stun.mapped),
        );
      }
      assert.ok(panel().includes(messages.en.stunCompareChanged));
      assert.deepEqual(
        calls,
        Array(attempts.length - (mode === "late prefix" ? 1 : 2))
          .fill([
            "stun/probe-preview",
            "stun/probe-execute",
            "stun/probe-result",
          ])
          .flat(),
      );
    },
  );

test("STUN history reappears after an explicit receipt arrived during a partial refresh", async (t) => {
  for (const mode of [
    "success",
    "cancelled",
    "different version",
    "different digest",
    "different service",
    "other owner",
    "new session",
    "new authority",
    "unsettled",
    "changed receipt",
    "changed at return",
    "other terminal",
  ] as const) {
    await t.test(mode, async (t) => {
      const original = {
        ...job,
        id: "a".repeat(48),
        planId: "b".repeat(48),
        service: config.name,
        digest: "c".repeat(64),
        version: 2,
        status: "running",
        stun: undefined,
      };
      const read = Promise.withResolvers<void>(),
        calls: string[] = [];
      const h = harness(
        async (path, body) => {
          calls.push(path);
          assert.equal(path, "stun/probe-result");
          assert.equal(body.jobId, original.id);
          await read.promise;
          if (mode === "cancelled")
            return { ...original, status: "failed", code: "stun_cancelled" };
          if (mode === "unsettled") return original;
          return {
            ...original,
            status: "succeeded",
            stun: job.stun,
            ...(mode === "different version"
              ? { version: 1 }
              : mode === "different digest"
                ? { digest: "d".repeat(64) }
                : mode === "different service"
                  ? { service: "other-profile" }
                  : {}),
          };
        },
        undefined,
        { components: ["./ConfigurationReview.vue"] },
      );
      const m = h.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "1".repeat(64),
          ownerStamp: "2".repeat(64),
          services: [config],
          jobs: [original],
        },
      });
      t.after(() => m.app.unmount());
      const stop = () =>
        h.nodes().find((n) => n.props["data-stun-cancel"] === original.id);
      const visible = (s: string) => h.nodes().some((n) => n.text?.includes(s));
      await flush();
      const old = stop();
      assert.ok(old);
      const done = click(
        h
          .nodes()
          .find(
            (n) => n.type === "button" && n.text === messages.en.accessReceipt,
          )!,
      );
      await flush();
      assert.deepEqual(calls, ["stun/probe-result"]);
      m.props.state = {
        ...m.props.state,
        jobs: [],
        ...(mode === "other owner"
          ? { ownerStamp: "3".repeat(64) }
          : mode === "new session"
            ? { sessionStamp: "4".repeat(64) }
            : mode === "new authority"
              ? { identityVersion: 2 }
              : {}),
      };
      await flush();
      read.resolve();
      await done;
      await flush();
      assert.ok(
        !h.nodes().some((n) => n.props["data-observation-id"] === original.id),
      );
      m.props.state = {
        ...m.props.state,
        jobs: [
          mode === "changed receipt"
            ? { ...original, digest: "4".repeat(64) }
            : mode === "changed at return"
              ? { ...original, version: 3 }
              : mode === "other terminal"
                ? { ...original, status: "failed", code: "stun_cancelled" }
                : { ...original },
        ],
      };
      await flush();
      const settled =
        mode === "success" || mode === "cancelled" || mode === "other terminal";
      assert.equal(!!stop(), !settled);
      assert.equal(visible(job.stun.mapped), mode === "success");
      assert.equal(
        visible(messages.en.stunCancelled),
        mode === "cancelled" || mode === "other terminal",
      );
      assert.equal(
        h.nodes().find((n) => n.props["data-stun-probe"] !== undefined)?.props
          .disabled,
        !settled,
      );
      if (settled) await old.props.onClick();
      assert.deepEqual(calls, ["stun/probe-result"]);
    });
  }
});

test("STUN login expiry is specific to the active first-party probe response", async (t) => {
  const origin = "https://happy.test";
  const prior = Object.getOwnPropertyDescriptor(globalThis, "location");
  Object.defineProperty(globalThis, "location", {
    value: { origin },
    configurable: true,
  });
  setExpectedSession("a".repeat(64));
  t.after(() => {
    setExpectedSession("");
    if (prior) Object.defineProperty(globalThis, "location", prior);
    else Reflect.deleteProperty(globalThis, "location");
  });
  let variant = "";
  t.mock.method(globalThis, "fetch", async (url: string) => {
    const headers = new Headers({
      "Content-Type": variant === "mime" ? "text/html" : "application/json",
      "Cache-Control": variant === "cache" ? "public" : "no-store",
    });
    if (variant === "partial") headers.set("Content-Range", "bytes 0-1/2");
    const response = Response.json(
      variant === "extra"
        ? { code: "unauthorized", more: true }
        : { code: "unauthorized" },
      { status: 401, headers },
    );
    Object.defineProperties(response, {
      url: { value: origin + (variant === "route" ? "/api/execute" : url) },
      type: { value: "basic" },
    });
    return response;
  });
  for (const operation of ["preview", "execute", "result", "cancel"]) {
    for (variant of ["route", "extra", "mime", "cache", "partial", "exact"]) {
      await assert.rejects(liveAPI("stun/probe-" + operation, {}), {
        code: variant === "exact" ? "unauthorized" : "connection_unknown",
      });
    }
  }
});

test("STUN capacity admission releases only an exact pre-job refusal or current login expiry", async (t) => {
  for (const scenario of [
    "expired",
    "denied conflict",
    "denied unavailable",
    "denied old session",
    "denied redirect",
    "denied duplicate",
    "capacity",
    "storage_limit",
    "late running",
    "changed owner",
    "changed session",
    "changed identity",
    "lost",
    "other error",
    "no code",
    "duplicate",
    "extra",
    "partial",
    "mime",
    "cache",
    "redirect",
    "wrong endpoint",
    "wrong origin",
    "503",
    "429",
    "409",
  ] as const) {
    await t.test(scenario, async (t) => {
      let logouts = 0;
      const denied = scenario === "expired" || scenario.startsWith("denied");
      const original = "a".repeat(64),
        origin = "https://happy.test",
        paths: string[] = [];
      setExpectedSession(original);
      const location = Object.getOwnPropertyDescriptor(globalThis, "location");
      Object.defineProperty(globalThis, "location", {
        value: { origin },
        configurable: true,
      });
      t.after(() => {
        setExpectedSession("");
        if (location) Object.defineProperty(globalThis, "location", location);
        else Reflect.deleteProperty(globalThis, "location");
      });
      const release = Promise.withResolvers<void>();
      const plan = {
        id: "1".repeat(48),
        digest: "c".repeat(64),
        operation: "stun.binding",
        before: config,
        after: config,
        actor: "owner",
        version: 2,
        identityVersion: 1,
        expires: "2099-01-01T00:00:00Z",
      };
      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, init: RequestInit) => {
          paths.push(url);
          assert.equal(
            new Headers(init.headers).get("X-Happy-Session"),
            original,
          );
          if (url === "/api/stun/probe-preview")
            return Response.json({
              ...plan,
              id: paths.length === 1 ? plan.id : "3".repeat(48),
            });
          assert.equal(url, "/api/stun/probe-execute");
          assert.equal(JSON.parse(init.body as string).planId, plan.id);
          await release.promise;
          if (scenario === "lost") throw Error("unknown");
          const code = denied
            ? "unauthorized"
            : scenario === "storage_limit"
              ? "storage_limit"
              : scenario === "other error"
                ? "outcome_unknown"
                : "capacity";
          const headers = new Headers({
            "Cache-Control": scenario === "cache" ? "public" : "no-store",
            "Content-Type":
              scenario === "mime" ? "text/plain" : "application/json",
          });
          if (scenario === "partial")
            headers.set("Content-Range", "bytes 0-1/2");
          const response = new Response(
            scenario === "denied duplicate"
              ? '{"code":"other","code":"unauthorized"}'
              : scenario === "duplicate"
                ? '{"code":"other","code":"capacity"}'
                : JSON.stringify(
                    scenario === "no code"
                      ? {}
                      : scenario === "extra"
                        ? { code, extra: true }
                        : { code },
                  ) + "\n",
            {
              status: denied
                ? scenario === "denied conflict"
                  ? 409
                  : scenario === "denied unavailable"
                    ? 503
                    : 401
                : ["503", "429", "409"].includes(scenario)
                  ? Number(scenario)
                  : 400,
              headers,
            },
          );
          Object.defineProperties(response, {
            url: {
              value:
                (scenario === "wrong origin" ? "https://other.test" : origin) +
                (scenario === "wrong endpoint" ? "/api/execute" : url),
            },
            redirected: {
              value: scenario === "redirect" || scenario === "denied redirect",
            },
            type: { value: "basic" },
          });
          return response;
        },
      );
      const h = harness(liveAPI, undefined, {
        components: ["./ConfigurationReview.vue"],
        globals: { Error },
        api: { APIError },
      });
      const m = h.mount("StunView.vue", {
        active: true,
        locale: "en",
        blocked: false,
        recovery: null,
        onUnauthorized: () => logouts++,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: original,
          ownerStamp: "b".repeat(64),
          services: [structuredClone(config)],
          jobs: [],
        },
      });
      t.after(() => m.app.unmount());
      const preview = () => click(h.id("stun-probe-" + config.name));
      await preview();
      await click(
        h
          .nodes()
          .find(
            (n) =>
              n.type === "button" && n.text?.trim() === messages.en.execute,
          )!,
      );
      await flush();
      const state = m.props.state;
      if (scenario === "changed owner") state.ownerStamp = "e".repeat(64);
      if (scenario === "changed session" || scenario === "denied old session")
        setExpectedSession("e".repeat(64));
      if (scenario === "changed identity") state.identityVersion++;
      if (scenario === "late running")
        state.jobs = [
          {
            ...job,
            id: "4".repeat(48),
            service: config.name,
            planId: plan.id,
            digest: plan.digest,
            version: 2,
            status: "running",
            stun: undefined,
          },
        ];
      await flush();
      release.resolve();
      await flush();
      assert.deepEqual(paths, [
        "/api/stun/probe-preview",
        "/api/stun/probe-execute",
      ]);
      assert.equal(logouts, scenario === "expired" ? 1 : 0);
      if (scenario === "expired") {
        assert.ok(!h.nodes().some((n) => n.props.id === "stun-receipt"));
        return;
      }
      if (scenario !== "capacity" && scenario !== "storage_limit") {
        assert.ok(h.id("stun-receipt"));
        return;
      }
      assert.ok(!h.nodes().some((n) => n.props.id === "stun-receipt"));
      assert.equal(h.id("stun-error").text, messages.en.storage_limit);
      await preview();
      assert.ok(h.id("stun-review"));
      assert.deepEqual(paths, [
        "/api/stun/probe-preview",
        "/api/stun/probe-execute",
        "/api/stun/probe-preview",
      ]);
    });
  }
});

test("STUN stop waits for a competing receipt without losing its own read", async (t) => {
  for (const mode of [
    "same",
    "session",
    "leave",
    "terminal",
    "version",
    "read only",
    "same read",
    "other approval",
    "B failed",
  ]) {
    await t.test(mode, async (t) => {
      const a = {
        ...job,
        id: "a".repeat(48),
        planId: "1".repeat(48),
        digest: "d".repeat(64),
        version: 2,
        service: config.name,
        status: "running",
        stun: undefined,
      };
      const b = {
        ...a,
        id: "b".repeat(48),
        planId: "2".repeat(48),
        service: "owned-second",
      };
      const paths: string[] = [];
      let allowStop!: () => void, allowRead!: () => void;
      const stopping = new Promise<void>((r) => {
        allowStop = r;
      });
      const reading = new Promise<void>((r) => {
        allowRead = r;
      });
      let turn = Promise.resolve();
      const h = harness(
        async (path, body) => {
          const current = body.jobId === a.id ? a : b;
          paths.push(path + ":" + current.id[0]);
          if (path === "stun/probe-cancel") {
            await stopping;
            return { jobId: a.id, cancelRequested: true };
          }
          if (current === b || mode === "same read") {
            await reading;
            if (mode === "B failed") throw Error("unavailable");
          }
          return { ...current, status: "failed", code: "stun_cancelled" };
        },
        async (action, current) => {
          const result = turn.then(() => {
            if (current && !current()) throw Error("authentication_superseded");
            return action();
          });
          turn = result.then(
            () => {},
            () => {},
          );
          return result;
        },
        { components: ["./ConfigurationReview.vue"] },
      );
      const m = h.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        recovery: null,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [config, { ...config, name: b.service }],
          jobs: [a, b],
        },
      });
      t.after(() => m.app.unmount());
      const stop = () =>
        h.nodes().find((n) => n.props["data-stun-cancel"] === a.id);
      await flush();
      const done = click(stop()!);
      await flush();
      const button = h
        .nodes()
        .filter(
          (n) => n.type === "button" && n.text === messages.en.accessReceipt,
        )[mode === "same read" ? 1 : 0]!;
      assert.ok(button && !button.props.disabled);
      const read = click(button);
      await flush();
      assert.deepEqual(paths, ["stun/probe-cancel:a"]);
      allowStop();
      await flush();
      const concurrent =
        mode === "same read" ? "stun/probe-result:a" : "stun/probe-result:b";
      assert.deepEqual(paths, ["stun/probe-cancel:a", concurrent]);
      if (mode === "version") m.props.state = { ...m.props.state, version: 3 };
      if (mode === "read only") {
        m.props.state.canWrite = false;
        await flush();
        m.props.state.canWrite = true;
      }
      if (mode === "session")
        m.props.state = { ...m.props.state, sessionStamp: "f".repeat(64) };
      if (mode === "leave") {
        m.props.active = false;
        await flush();
        m.props.active = true;
      }
      if (mode === "terminal")
        m.props.state = {
          ...m.props.state,
          jobs: [{ ...a, status: "failed", code: "stun_cancelled" }, b],
        };
      if (mode === "other approval")
        m.props.state = {
          ...m.props.state,
          jobs: [{ ...a, digest: "e".repeat(64) }, b],
        };
      await flush();
      allowRead();
      await Promise.all([read, done]);
      await flush();
      const follow = mode === "same" || mode === "B failed";
      assert.deepEqual(paths, [
        "stun/probe-cancel:a",
        concurrent,
        ...(follow ? ["stun/probe-result:a"] : []),
      ]);
      if (follow || mode === "terminal" || mode === "same read")
        assert.equal(stop(), undefined);
    });
  }
});

test("STUN automatic receipt budget stops without releasing the original job", async (t) => {
  for (const mode of [
    "cancelled",
    "raced success",
    "running",
    "lost",
    "session",
  ]) {
    await t.test(mode, async (t) => {
      t.mock.timers.enable({ apis: ["setTimeout"] });
      const original = {
        ...job,
        id: "1".repeat(48),
        planId: "2".repeat(48),
        digest: "a".repeat(64),
        version: 2,
        service: config.name,
        status: "running",
        stun: undefined,
      };
      const terminal =
        mode === "raced success"
          ? { ...original, status: "succeeded", stun: job.stun }
          : { ...original, status: "failed", code: "stun_cancelled" };
      const paths: string[] = [];
      let reads = 0,
        manual = false;
      const h = harness(
        async (path, body) => {
          paths.push(path);
          assert.equal(body.jobId, original.id);
          if (path === "stun/probe-cancel")
            return { jobId: original.id, cancelRequested: true };
          assert.equal(path, "stun/probe-result");
          reads++;
          if (manual) return terminal;
          if (mode === "lost" && reads > 1) throw Error("unavailable");
          return (mode === "cancelled" || mode === "raced success") &&
            reads >= 7
            ? terminal
            : original;
        },
        undefined,
        { components: ["./ConfigurationReview.vue"] },
      );
      const m = h.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        state: {
          version: 2,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "c".repeat(64),
          ownerStamp: "d".repeat(64),
          services: [config],
          jobs: [original],
        },
        recovery: {
          plan: {
            id: original.planId,
            digest: original.digest,
            operation: "stun.binding",
            version: 2,
            before: config,
            after: config,
            expires: "2020-01-01T00:00:00Z",
          },
          key: "owned-original",
          jobId: original.id,
        },
      });
      t.after(() => m.app.unmount());
      const turn = async () => {
        await nextTick();
        await new Promise<void>((r) => setImmediate(r));
      };
      const stop = () =>
        h.nodes().find((n) => n.props["data-stun-cancel"] === original.id);
      const receipt = () =>
        h.nodes().find((n) => n.props.id === "stun-receipt");
      await turn();
      await stop()!.props.onClick();
      await turn();
      assert.deepEqual(paths, ["stun/probe-cancel", "stun/probe-result"]);
      if (mode === "session") {
        m.props.state = { ...m.props.state, sessionStamp: "e".repeat(64) };
        await turn();
      }
      for (let i = 0; i < 13; i++) {
        t.mock.timers.tick(500);
        await turn();
        if (i === 9) {
          m.props.state = { ...m.props.state, jobs: [{ ...original }] };
          await turn();
        }
      }
      assert.equal(
        reads,
        mode === "session"
          ? 1
          : mode === "lost"
            ? 2
            : mode === "running"
              ? 9
              : 7,
      );
      if (mode === "running" || mode === "lost") {
        assert.ok(receipt() && !receipt()!.props.disabled);
        assert.ok(
          h.nodes().find((n) => n.props["data-stun-probe"])?.props.disabled,
        );
        manual = true;
        await receipt()!.props.onClick();
        await turn();
      }
      if (mode !== "session") {
        assert.equal(receipt(), undefined);
        assert.equal(stop(), undefined);
        assert.equal(
          h.nodes().find((n) => n.props["data-stun-probe"])?.props.disabled,
          false,
        );
        assert.ok(
          h
            .nodes()
            .some((n) =>
              n.text?.includes(
                mode === "raced success"
                  ? job.stun.mapped
                  : messages.en.stunCancelled,
              ),
            ),
        );
      }
      assert.deepEqual(paths, [
        "stun/probe-cancel",
        ...Array(reads).fill("stun/probe-result"),
      ]);
    });
  }
});

for (const fault of ["digest", "version", "interrupted", "missing digest"]) {
  test(
    "STUN readback keeps the submitted profile on " + fault + " mismatch",
    async (t) => {
      const plan = {
        id: "1".repeat(48),
        digest: "d".repeat(64),
        operation: job.operation,
        version: 2,
        before: config,
        after: config,
        expires: "2020-01-01T00:00:00Z",
      };
      const original = {
        ...job,
        id: "2".repeat(48),
        planId: plan.id,
        service: config.name,
        digest: plan.digest,
        version: plan.version,
        status: "unknown",
        code: "interrupted",
        stun: undefined,
      };
      const exact = {
        ...original,
        status: "succeeded",
        code: undefined,
        stun: job.stun,
      };
      const other =
        fault === "interrupted"
          ? { ...original, digest: "e".repeat(64) }
          : fault === "version"
            ? { ...exact, version: 3 }
            : {
                ...exact,
                digest: fault === "digest" ? "e".repeat(64) : undefined,
              };
      const calls: string[] = [];
      const host = harness(
        async (path, body) => {
          calls.push(path);
          assert.equal(body.jobId, original.id);
          return calls.length === 1 ? other : exact;
        },
        undefined,
        { components: ["./ConfigurationReview.vue"] },
      );
      const recoveries: unknown[] = [];
      const mounted = host.mount("StunView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        state: {
          version: 3,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [{ ...config, stun: { ...config.stun, timeoutMs: 2000 } }],
          jobs: fault === "interrupted" ? [original] : [],
        },
        recovery: { plan, key: "original", jobId: original.id },
        onRecovery: (value: unknown) => recoveries.push(value),
      });
      t.after(() => mounted.app.unmount());
      await flush();
      await click(host.id("stun-receipt"));
      assert.ok(!recoveries.includes(null));
      assert.ok(!host.nodes().some((n) => n.text?.includes(job.stun.mapped)));
      assert.ok(
        !host
          .nodes()
          .some((n) => n.props["data-stun-acknowledge"] === original.id),
      );
      await click(host.id("stun-receipt"));
      assert.ok(recoveries.includes(null));
      assert.ok(host.nodes().some((n) => n.text?.includes(job.stun.mapped)));
      assert.deepEqual(calls, ["stun/probe-result", "stun/probe-result"]);
    },
  );
}
