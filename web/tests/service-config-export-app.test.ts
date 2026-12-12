/* eslint-disable @typescript-eslint/no-explicit-any -- Real Vue App with synthetic HTTP and download URL boundaries. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import * as shared from "../src/api.ts";
import * as inventory from "../src/service-inventory.ts";
import { themes, locales } from "../src/preferences.ts";
import { serviceConfigExportText } from "../src/service-config-export-locales.ts";
import { clock } from "./helpers/json-deadline.ts";
const service = (name: string, kind = "tcp", enabled = true) => ({
  name,
  kind,
  enabled,
  listen: "127.0.0.1:80",
  target: "host:90",
});
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
function setup(
  t: test.TestContext,
  override?: (body: any, init: RequestInit) => Promise<Response>,
) {
  const current: any = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    version: 7,
    appliedVersion: 7,
    identityVersion: 2,
    canWrite: false,
    writeBlocked: false,
    services: [
      ...Array.from({ length: 12 }, (_, i) =>
        service(`match${String(i).padStart(2, "0")}`),
      ),
      service("exclude"),
      service("web", "http"),
    ],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
  };
  const saved = {
    fetch: globalThis.fetch,
    create: URL.createObjectURL,
    revoke: URL.revokeObjectURL,
  };
  const created: Blob[] = [],
    revoked: string[] = [],
    calls: any[] = [];
  let signed = false;
  URL.createObjectURL = (blob: Blob) => {
    created.push(blob);
    return `blob:synthetic-${created.length}`;
  };
  URL.revokeObjectURL = (url) => revoked.push(url);
  const attachment = (body: any) => {
    const raw =
      JSON.stringify({
        format: "happy-authorized-service-config",
        formatVersion: 1,
        generatedAt: "2026-11-16T12:00:00Z",
        version: body.version,
        names: body.names,
        services: body.names.map((name: string) => ({
          ...current.services.find((s: any) => s.name === name),
          httpText: { version: "v1", status: 200, body: "<script>終😀\u202e" },
        })),
        purpose: "review-and-migration-preparation",
        restorable: false,
        dependenciesIncluded: false,
      }) + "\n";
    return new Response(raw, {
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": `attachment; filename="happy-services-v${body.version}.json"`,
        "Content-Length": String(new TextEncoder().encode(raw).length),
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  };
  globalThis.fetch = async (url, init = {}) => {
    const path = String(url),
      body = typeof init.body === "string" ? JSON.parse(init.body) : init.body;
    calls.push({ path, body, init });
    if (path === "/api/services/export")
      return override ? override(body, init) : attachment(body);
    let value: any = {};
    if (path === "/api/auth/mode") value = { kind: "local-account" };
    if (path === "/api/login") signed = true;
    if (path === "/api/state")
      value = signed
        ? structuredClone(current)
        : new Response('{"code":"unauthorized"}', {
            status: 401,
            headers: { "Content-Type": "application/json" },
          });
    return value instanceof Response
      ? value
      : new Response(JSON.stringify(value), {
          headers: { "Content-Type": "application/json" },
        });
  };
  const h = harness(shared.api, undefined, {
    components: ["./ServiceConfigExport.vue"],
    expose: [
      "state",
      "prefs",
      "servicePage",
      "serviceFilters",
      "mutations",
      "form",
      "busy",
      "workspace",
      "sessionStamp",
    ],
    api: {
      ...shared,
      authenticationTransaction: (f: any, current?: () => boolean) =>
        !current || current() ? f() : undefined,
    },
  });
  const mounted = h.mount("App.vue"),
    s = mounted.exposed.value.testState;
  t.after(() => {
    mounted.app.unmount();
    globalThis.fetch = saved.fetch;
    URL.createObjectURL = saved.create;
    URL.revokeObjectURL = saved.revoke;
    shared.setExpectedSession("");
  });
  return {
    ...h,
    current,
    calls,
    created,
    revoked,
    s,
    mounted,
    attachment,
    async login() {
      await flush();
      await set(h.id("login-username"), "viewer");
      await set(h.id("login-password"), "synthetic-only");
      await h
        .nodes()
        .find((n) => n.type === "form" && n.props.onSubmit)!
        .props.onSubmit({ preventDefault() {} });
      await flush();
      await click(h.id("nav-forwarding"));
    },
    generate() {
      return click(h.id("service-config-export-generate"));
    },
  };
}
test("shared matching inventory is cross-page and excludes all nonmatching criteria", () => {
  assert.equal(typeof inventory.matchingServices, "function");
  const rows = [
    ...Array.from({ length: 12 }, (_, i) => service(`match${i}`)),
    service("exclude"),
    service("matchDisabled", "tcp", false),
    service("matchWeb", "http"),
  ];
  const filter = {
    query: "match",
    kind: "tcp" as const,
    enabled: "enabled" as const,
  };
  assert.equal(inventory.matchingServices(rows, filter).length, 12);
  assert.equal(inventory.serviceInventory(rows, filter, 2).rows.length, 2);
});
test("actual App viewer generates all current matches across pages, never bulk/draft or an automatic download", async (t) => {
  const h = setup(t);
  await h.login();
  await set(h.id("services-query"), "match");
  assert.ok(h.id("service-config-export-generate"));
  assert.equal(h.id("service-config-export-generate").props.disabled, false);
  h.s.form.target = "unsaved-only:90";
  h.s.mutations.modules.other = {
    pending: true,
    unknown: true,
    awaiting: true,
  };
  await flush();
  assert.equal(h.id("service-config-export-generate").props.disabled, false);
  await h.generate();
  const requests = h.calls.filter((c) => c.path === "/api/services/export");
  assert.equal(requests.length, 1);
  assert.deepEqual(
    requests[0].body.names,
    Array.from({ length: 12 }, (_, i) => `match${String(i).padStart(2, "0")}`),
  );
  assert.equal(requests[0].body.version, 7);
  assert.equal(h.s.form.target, "unsaved-only:90");
  assert.equal(h.s.mutations.modules.other.unknown, true);
  assert.equal(h.created.length, 1);
  const link = h.id("service-config-export-download");
  assert.equal(link.type, "a");
  assert.equal(link.props.download, "happy-services-v7.json");
  assert.equal(h.calls.filter((c) => c.path.includes("bulk-stop")).length, 0);
  assert.ok((await h.created[0]!.text()).includes("<script>"));
  assert.equal(
    h.nodes().some((n) => n.type === "script"),
    false,
  );
  assert.ok(text(h.id("service-config-export-preview")).includes("<script>"));
  assert.ok(text(h.id("service-config-export-preview")).includes("\\u202e"));
  assert.equal(
    text(h.id("service-config-export-preview")).includes("\u202e"),
    false,
  );
  assert.ok((await h.created[0]!.text()).includes("\u202e"));
  assert.ok(h.nodes().every((n) => !n.props.innerHTML));
  h.s.servicePage.value = 2;
  await flush();
  assert.ok(h.id("service-config-export-download"));
  assert.equal(h.revoked.length, 0);
  h.s.serviceFilters.query = "exclude";
  await flush();
  assert.equal(
    h.nodes().some((n) => n.props.id === "service-config-export-download"),
    false,
  );
  assert.deepEqual(h.revoked, ["blob:synthetic-1"]);
});
test("pending cancel and replacement context reject late success and stale unauthorized", async (t) => {
  let finish!: (r: Response) => void;
  const h = setup(t, () => new Promise((resolve) => (finish = resolve)));
  await h.login();
  const pending = h.generate();
  await flush();
  assert.equal(h.id("service-config-export-generate").props.disabled, true);
  const signal = h.calls.find((c) => c.path === "/api/services/export").init
    .signal;
  await click(h.id("service-config-export-cancel"));
  assert.equal(signal.aborted, true);
  finish(
    h.attachment({
      version: 7,
      names: h.current.services
        .filter((s: any) => s.kind === "tcp")
        .map((s: any) => s.name)
        .sort(),
    }),
  );
  await pending;
  await flush();
  assert.equal(h.created.length, 0);
  const second = h.generate();
  await flush();
  h.s.state.value = { ...h.s.state.value, identityVersion: 3 };
  await flush();
  finish(
    new Response('{"code":"unauthorized"}', {
      status: 401,
      headers: { "Content-Type": "application/json" },
    }),
  );
  await second;
  await flush();
  assert.equal(h.created.length, 0);
  assert.ok(h.id("service-config-export-generate"));
});
test("all authority, locale, route, filter and version changes revoke while theme and page preserve", async (t) => {
  const h = setup(t);
  await h.login();
  for (const change of [
    () => {
      h.s.state.value.version++;
    },
    () => {
      h.s.state.value.identityVersion++;
    },
    () => {
      h.s.sessionStamp.value = "c".repeat(64);
    },
    () => {
      h.s.workspace.owner = "d".repeat(64);
      h.s.state.value.ownerStamp = "d".repeat(64);
    },
    () => {
      h.s.prefs.locale = "en";
    },
    () => {
      h.s.serviceFilters.enabled = "enabled";
    },
  ]) {
    await h.generate();
    assert.ok(h.id("service-config-export-download"));
    const before = h.revoked.length;
    change();
    await flush();
    assert.equal(
      h.nodes().some((n) => n.props.id === "service-config-export-download"),
      false,
    );
    assert.equal(h.revoked.length, before + 1);
  }
  // Restore real session correlation for subsequent requests after synthetic session-only change.
  h.s.sessionStamp.value = h.current.sessionStamp;
  await flush();
  await h.generate();
  for (const theme of themes) {
    h.s.prefs.theme = theme;
    await flush();
    assert.ok(h.id("service-config-export-download"));
  }
  await click(h.id("nav-web"));
  assert.equal(
    h.nodes().some((n) => n.props.id === "service-config-export-download"),
    false,
  );
  await h.generate();
  assert.ok(h.id("service-config-export-download"));
  const before = h.revoked.length;
  h.mounted.app.unmount();
  assert.equal(h.revoked.length, before + 1);
});
test("six locales keep scope/review/non-backup disclosure and empty matching state", async (t) => {
  const h = setup(t);
  await h.login();
  for (const locale of locales) {
    h.s.prefs.locale = locale;
    await flush();
    await h.generate();
    const panel = h.id("service-config-export");
    for (const key of [
      "scope",
      "help",
      "review",
      "exclusions",
      "clearReport",
      "preview",
    ] as const)
      assert.ok(
        text(panel).includes(serviceConfigExportText(locale, key)),
        locale + ":" + key,
      );
    assert.ok(text(panel).includes("128"));
    assert.ok(text(panel).includes("16 KiB"));
  }
  h.s.serviceFilters.query = "nothing-matches";
  await flush();
  assert.equal(h.id("service-config-export-generate").props.disabled, true);
});
test("stale native download click is prevented using live root ownership before prop delivery", async (t) => {
  const h = setup(t);
  await h.login();
  await h.generate();
  const link = h.id("service-config-export-download");
  let prevented = false;
  h.s.state.value.version++;
  link.props.onClick({
    preventDefault() {
      prevented = true;
    },
  });
  assert.equal(prevented, true);
  assert.deepEqual(h.revoked, ["blob:synthetic-1"]);
  await flush();
  assert.equal(
    h.nodes().some((n) => n.props.id === "service-config-export-download"),
    false,
  );
});
test("replacement generation revokes original URL; current transport failure never leaves a partial file", async (t) => {
  let fail = false;
  const h = setup(t, async (body) =>
    fail
      ? new Response('{"code":"config_conflict"}', {
          status: 409,
          headers: { "Content-Type": "application/json" },
        })
      : h.attachment(body),
  );
  await h.login();
  await h.generate();
  assert.ok(h.id("service-config-export-download"));
  fail = true;
  await h.generate();
  assert.deepEqual(h.revoked, ["blob:synthetic-1"]);
  assert.equal(h.created.length, 1);
  assert.equal(
    h.nodes().some((n) => n.props.id === "service-config-export-download"),
    false,
  );
  assert.ok(
    h.nodes().some((n) => n.props.role === "alert" && text(n).length > 0),
  );
});
test("pending page-only navigation preserves complete all-match generation", async (t) => {
  let finish!: (r: Response) => void;
  const h = setup(t, () => new Promise((resolve) => (finish = resolve)));
  await h.login();
  const pending = h.generate();
  await flush();
  const call = h.calls.find((c) => c.path === "/api/services/export");
  await click(h.id("services-next"));
  assert.equal(call.init.signal.aborted, false);
  finish(h.attachment(call.body));
  await pending;
  await flush();
  assert.equal(h.created.length, 1);
  assert.equal(JSON.parse(await h.created[0]!.text()).names.length, 13);
});
test("active unauthorized export uses existing session-ended owner", async (t) => {
  const h = setup(
    t,
    async () =>
      new Response('{"code":"unauthorized"}', {
        status: 401,
        headers: { "Content-Type": "application/json" },
      }),
  );
  await h.login();
  await h.generate();
  await flush();
  assert.equal(h.created.length, 0);
  assert.ok(h.id("login-username"));
  assert.equal(
    h.nodes().some((n) => n.props.id === "service-config-export"),
    false,
  );
});
test("128 item UI bound never turns an empty or over-cap set into all services", async (t) => {
  const h = setup(t);
  await h.login();
  h.s.state.value.services = Array.from({ length: 129 }, (_, i) =>
    service(`svc${i}`),
  );
  await flush();
  assert.equal(h.id("service-config-export-generate").props.disabled, true);
  await h.generate();
  assert.equal(
    h.calls.filter((c) => c.path === "/api/services/export").length,
    0,
  );
});
test("mounted App timeout settles generation without creating a URL or retaining a file", async (t) => {
  // Keep the renderer's zero-delay flush timers real; only the production
  // eight-second transport deadlines use the deterministic clock boundary.
  const nativeSet = globalThis.setTimeout,
    nativeClear = globalThis.clearTimeout;
  const time = clock(t),
    deadlineSet = globalThis.setTimeout,
    deadlineClear = globalThis.clearTimeout;
  globalThis.setTimeout = ((callback: any, ms: number, ...args: any[]) =>
    ms === 8000
      ? deadlineSet(callback, ms, ...args)
      : nativeSet(callback, ms, ...args)) as typeof setTimeout;
  globalThis.clearTimeout = ((id: any) =>
    typeof id === "number"
      ? deadlineClear(id)
      : nativeClear(id)) as typeof clearTimeout;
  const h = setup(t, () => new Promise(() => {}));
  await h.login();
  const pending = h.generate();
  await flush();
  assert.equal(h.id("service-config-export-generate").props.disabled, true);
  time.fire();
  await pending;
  await flush();
  assert.equal(h.created.length, 0);
  assert.equal(h.id("service-config-export-generate").props.disabled, false);
  assert.ok(h.nodes().some((n) => n.props.role === "alert"));
});
test("mounted App never publishes truncated success bytes as a complete file", async (t) => {
  const h = setup(t, async (body) => {
    const good = h.attachment(body),
      bytes = new Uint8Array(await good.arrayBuffer());
    return new Response(bytes.slice(0, -2), { headers: good.headers });
  });
  await h.login();
  await h.generate();
  assert.equal(h.created.length, 0);
  assert.ok(h.nodes().some((n) => n.props.role === "alert"));
  assert.equal(
    h.nodes().some((n) => n.props.id === "service-config-export-download"),
    false,
  );
});
test("every pending root ownership transition aborts transport and rejects a late complete success", async (t) => {
  const transitions: {
    [key: string]: (h: ReturnType<typeof setup>) => void | Promise<void>;
  } = {
    version: (h) => {
      h.s.state.value.version++;
    },
    identity: (h) => {
      h.s.state.value.identityVersion++;
    },
    session: (h) => {
      h.s.sessionStamp.value = "c".repeat(64);
    },
    owner: (h) => {
      h.s.workspace.owner = "d".repeat(64);
      h.s.state.value.ownerStamp = "d".repeat(64);
    },
    filter: (h) => {
      h.s.serviceFilters.query = "exclude";
    },
    locale: (h) => {
      h.s.prefs.locale = "en";
    },
    workspace: (h) => click(h.id("nav-web")),
  };
  for (const [label, transition] of Object.entries(transitions))
    await t.test(label, async (t) => {
      let finish!: (r: Response) => void;
      const h = setup(t, () => new Promise((resolve) => (finish = resolve)));
      await h.login();
      const pending = h.generate();
      await flush();
      const call = h.calls.find((c) => c.path === "/api/services/export");
      await transition(h);
      await flush();
      assert.equal(call.init.signal.aborted, true, label);
      finish(h.attachment(call.body));
      await pending;
      await flush();
      assert.equal(h.created.length, 0, label);
    });
});

test("an explicit secondary endpoint search exports the whole matching proxy in saved order", async (t) => {
  const h = setup(t);
  const endpoint = "edge.test:19092";
  const pool = {
    mode: "priority",
    healthPath: "/ready",
    intervalSeconds: 5,
    timeoutMillis: 200,
    targets: [
      { target: "127.0.0.1:19091", tlsServerName: "one.test" },
      {
        target: endpoint,
        backendDNS: {
          resolver: "127.0.0.1:19053",
          addresses: ["127.0.0.1"],
          family: "dual",
          preferIPv6: true,
        },
      },
    ],
  };
  const proxy = {
    ...service("pool", "http", false),
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    upstreamScheme: "https",
    tlsServerName: "primary.test",
    httpTransfer: {
      version: "bounded-v1",
      totalSeconds: 120,
      uploadSeconds: 80,
      responseHeaderSeconds: 12,
    },
    httpResponseHeaders: [{ name: "X-Owner", value: "public-never-search" }],
    backendPool: pool,
  };
  h.current.services.push(proxy);
  await h.login();
  await click(h.id("nav-web"));
  await set(h.id("services-query"), endpoint.toUpperCase());
  assert.ok(h.id("service-config-export-generate").props.disabled);
  h.calls.length = 0;
  await set(h.id("services-search-secondary"), true);
  assert.equal(h.id("service-config-export-generate").props.disabled, false);
  assert.ok(h.id("service-inspect-pool"));
  assert.deepEqual(h.calls, []);
  await h.generate();
  assert.deepEqual(
    h.calls.map((c) => c.path),
    ["/api/services/export"],
  );
  assert.deepEqual(h.calls[0].body, { version: 7, names: ["pool"] });
  const output = JSON.parse(await h.created[0]!.text());
  assert.equal(output.restorable, false);
  for (const key of [
    "target",
    "tlsServerName",
    "httpTransfer",
    "httpResponseHeaders",
    "backendPool",
  ] as const)
    assert.deepEqual(output.services[0][key], proxy[key]);
  await set(h.id("services-search-secondary"), false);
  assert.deepEqual(h.revoked, ["blob:synthetic-1"]);
  assert.ok(h.id("service-config-export-generate").props.disabled);
  await set(h.id("services-search-secondary"), true);
  for (const hidden of ["one.test", "public-never-search", "19053", "/ready"]) {
    await set(h.id("services-query"), hidden);
    assert.ok(h.id("service-config-export-generate").props.disabled, hidden);
  }
  await click(h.id("services-query-clear"));
  await set(h.id("services-query"), endpoint);
  assert.ok(h.id("service-config-export-generate").props.disabled);
  assert.equal(h.calls.length, 1);
});

test("clear the generated report and its active comparison, not independent saved reports or a later export", async (t) => {
  const h = setup(t);
  await h.login();
  await set(h.id("services-query"), "match");
  await h.generate();
  const has = (id: string) => h.nodes().some((n) => n.props.id === id);
  const before = h.calls.length;
  const clear = h.id("service-config-export-clear");
  const select = (input: N, file: unknown) => {
    (input as any).files = [file];
    return input.props.onChange({ target: input });
  };
  const local = new File([h.created[0]!], "local.json");
  for (const slot of ["first", "second"])
    await select(h.id("service-config-saved-" + slot), local);
  await flush();
  assert.equal(h.id("service-config-saved-compare").props.disabled, false);
  let stopped = 0;
  const pending = select(h.id("service-config-compare-file"), {
    size: 32,
    stream: () =>
      new ReadableStream({
        cancel() {
          stopped++;
        },
      }),
  });
  await flush();
  assert.ok(has("service-config-compare-pending"));
  clear.focus();
  await click(clear);
  await pending;
  await flush();
  assert.equal(stopped, 1);
  assert.deepEqual(h.revoked, ["blob:synthetic-1"]);
  assert.ok(
    clear.getRootNode().activeElement ===
      h.id("service-config-export-generate"),
  );
  for (const id of [
    "export-clear",
    "export-preview",
    "export-download",
    "compare-file",
    "compare-results",
    "compare-error",
  ])
    assert.equal(has("service-config-" + id), false);
  assert.equal(h.s.serviceFilters.query, "match");
  await click(h.id("service-config-saved-compare"));
  assert.ok(has("service-config-saved-results"));
  assert.equal(h.calls.length, before);
  await h.generate();
  await click(clear);
  assert.equal(
    h.id("service-config-export-download").props.href,
    "blob:synthetic-2",
  );
  assert.deepEqual(h.revoked, ["blob:synthetic-1"]);
  await click(h.id("service-config-export-clear"));
  assert.deepEqual(h.revoked, ["blob:synthetic-1", "blob:synthetic-2"]);
  assert.ok(has("service-config-saved-results"));
  assert.equal(h.calls.length, before + 1);
});
