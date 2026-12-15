/* eslint-disable @typescript-eslint/no-explicit-any -- Real Vue App with synthetic HTTP and download URL boundaries. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import * as shared from "../src/api.ts";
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

const has = (h: ReturnType<typeof setup>, id: string) =>
  h.nodes().some((n) => n.props.id === id);
const choose = async (h: ReturnType<typeof setup>, file?: File) => {
  const input = h.id("service-config-compare-file");
  input.value = "C:/private-file.json";
  (input as any).files = file ? [file] : [];
  const pending = input.props.onChange({ target: input });
  await pending;
  await flush();
};
const local = (raw: string) =>
  new File([raw], "SECRET-FILENAME.json", { type: "application/json" });
async function currentText(h: ReturnType<typeof setup>) {
  return h.created.at(-1)!.text();
}
test("mounted App requires an explicit current artifact and compares locally with only names/status/field names", async (t) => {
  const h = setup(t);
  await h.login();
  assert.equal(has(h, "service-config-compare-file"), false);
  await h.generate();
  h.s.prefs.locale = "en";
  await flush();
  await h.generate();
  const raw = await currentText(h),
    doc = JSON.parse(raw);
  doc.services.find((s: any) => s.name === "match00").target =
    "PRIVATE-LOCAL-VALUE<script>";
  doc.services = doc.services.filter((s: any) => s.name !== "exclude");
  doc.services.push({
    name: "local_only",
    listen: "secret",
    target: "secret",
    enabled: false,
  });
  doc.services.sort((a: any, b: any) => (a.name < b.name ? -1 : 1));
  doc.names = doc.services.map((s: any) => s.name);
  const count = h.calls.length,
    mutation = JSON.stringify(h.s.mutations);
  const href = h.id("service-config-export-download").props.href;
  await choose(h, local(JSON.stringify(doc)));
  assert.equal(h.calls.length, count);
  assert.equal(JSON.stringify(h.s.mutations), mutation);
  const output = text(h.id("service-config-compare-results"));
  for (const s of [
    "equal",
    "changed",
    "current-report-only",
    "local-report-only",
  ])
    assert.ok(output.toLowerCase().includes(s), s);
  assert.ok(output.includes("Equal configuration: 11."));
  assert.ok(output.includes("Changed configuration: 1."));
  assert.ok(output.includes("Current-report-only: 1."));
  assert.ok(output.includes("Local-report-only: 1."));
  assert.equal(
    h
      .id("service-config-compare-results")
      .children.find((n) => n.type === "ul")!
      .children.filter((n) => n.type === "li").length,
    14,
  );
  assert.ok(output.includes("target"));
  assert.ok(output.includes("local_only"));
  assert.ok(!output.includes("PRIVATE-LOCAL-VALUE"));
  assert.ok(!text(h.id("service-config-export")).includes("SECRET-FILENAME"));
  assert.equal(h.id("service-config-export-download").props.href, href);
  assert.equal(h.nodes().filter((n) => n.type === "script").length, 0);
  await click(h.id("service-config-compare-clear"));
  assert.equal(has(h, "service-config-compare-results"), false);
  assert.equal(h.id("service-config-export-download").props.href, href);
});
test("same-file reselection resets native picker and new artifact with identical context clears comparison", async (t) => {
  const h = setup(t);
  await h.login();
  await h.generate();
  const file = local(await currentText(h));
  await choose(h, file);
  assert.ok(has(h, "service-config-compare-results"));
  assert.equal(h.id("service-config-compare-file").value ?? "", "");
  await choose(h, file);
  assert.ok(has(h, "service-config-compare-results"));
  await h.generate();
  assert.equal(has(h, "service-config-compare-results"), false);
  assert.equal(h.id("service-config-compare-file").value ?? "", "");
});
test("local Error and SyntaxError are fixed local failures, never authentication failures or raw error output", async (t) => {
  const h = setup(t);
  await h.login();
  await h.generate();
  const count = h.calls.length;
  for (const file of [
    local('{"code":"unauthorized"}'),
    {
      size: 1,
      stream() {
        throw new SyntaxError("PRIVATE 401 unauthorized");
      },
    } as unknown as File,
  ]) {
    await choose(h, file);
    assert.ok(has(h, "service-config-compare-error"));
    assert.equal(
      text(h.id("service-config-compare-error")),
      serviceConfigExportText(h.s.prefs.locale, "compareError"),
    );
    assert.ok(has(h, "service-config-export-download"));
    assert.equal(has(h, "login-username"), false);
  }
  assert.equal(h.calls.length, count);
});
function blockedFile() {
  let release!: (value: any) => void,
    reject!: (reason: unknown) => void,
    cancelled = 0;
  const pending = new Promise<any>((yes, no) => {
    release = yes;
    reject = no;
  });
  return {
    file: {
      size: 1,
      stream: () => ({
        getReader: () => ({
          read: () => pending,
          cancel() {
            cancelled++;
            return new Promise(() => {});
          },
          releaseLock() {},
        }),
      }),
    } as unknown as File,
    release,
    reject,
    get cancelled() {
      return cancelled;
    },
  };
}
test("a new selection or clear cancels hostile old reads and cannot overwrite new results or error", async (t) => {
  const h = setup(t);
  await h.login();
  await h.generate();
  const old = blockedFile();
  const pending = choose(h, old.file);
  await flush();
  assert.ok(has(h, "service-config-compare-pending"));
  await choose(h, local(await currentText(h)));
  assert.ok(has(h, "service-config-compare-results"));
  assert.equal(old.cancelled, 1);
  old.reject(new Error("unauthorized 401"));
  await pending;
  assert.ok(has(h, "service-config-compare-results"));
  assert.equal(has(h, "service-config-compare-error"), false);
  const next = blockedFile(),
    reading = choose(h, next.file);
  await flush();
  await click(h.id("service-config-compare-clear"));
  await reading;
  assert.equal(next.cancelled, 1);
  assert.equal(has(h, "service-config-compare-pending"), false);
  assert.equal(has(h, "service-config-compare-results"), false);
});
test("every root owner transition and unmount cancels local reads and suppresses stale failures", async (t) => {
  const transitions: Record<string, (h: ReturnType<typeof setup>) => unknown> =
    {
      version: (h) => h.s.state.value.version++,
      identity: (h) => h.s.state.value.identityVersion++,
      session: (h) => (h.s.sessionStamp.value = "c".repeat(64)),
      owner: (h) => {
        h.s.workspace.owner = "d".repeat(64);
        h.s.state.value.ownerStamp = "d".repeat(64);
      },
      filter: (h) => (h.s.serviceFilters.query = "match"),
      locale: (h) => (h.s.prefs.locale = "en"),
      workspace: (h) => click(h.id("nav-web")),
      regenerate: (h) => h.generate(),
      unmount: (h) => h.mounted.app.unmount(),
    };
  for (const [label, transition] of Object.entries(transitions))
    await t.test(label, async (t) => {
      const h = setup(t);
      await h.login();
      await h.generate();
      const old = blockedFile();
      const pending = choose(h, old.file);
      await flush();
      await transition(h);
      await flush();
      assert.equal(old.cancelled, 1, label);
      old.reject(new Error("PRIVATE"));
      await pending;
      assert.equal(has(h, "service-config-compare-results"), false, label);
      assert.equal(has(h, "service-config-compare-error"), false, label);
    });
});
test("live root ownership fences stale input handlers before prop flush", async (t) => {
  const h = setup(t);
  await h.login();
  await h.generate();
  const input = h.id("service-config-compare-file");
  let opened = 0;
  h.s.state.value.version++;
  (input as any).files = [
    {
      size: 1,
      stream() {
        opened++;
        throw Error();
      },
    },
  ];
  await input.props.onChange({ target: input });
  await flush();
  assert.equal(opened, 0);
  assert.equal(has(h, "service-config-compare-results"), false);
  assert.equal(has(h, "service-config-compare-error"), false);
});
test("page and all four themes preserve the comparison while six locales expose local scope and native labels", async (t) => {
  const h = setup(t);
  await h.login();
  for (const locale of locales) {
    h.s.prefs.locale = locale;
    await flush();
    await h.generate();
    await choose(h, local(await currentText(h)));
    for (const key of [
      "compareTitle",
      "compareHelp",
      "compareFile",
      "compareClear",
      "compareEqual",
    ] as const)
      assert.ok(
        text(h.id("service-config-export")).includes(
          serviceConfigExportText(locale, key),
        ),
        locale + key,
      );
    assert.equal(h.id("service-config-compare-file").props.type, "file");
    const label = h
      .nodes()
      .find(
        (n) =>
          n.type === "label" && n.props.for === "service-config-compare-file",
      );
    assert.ok(label);
    for (const theme of themes) {
      h.s.prefs.theme = theme;
      await flush();
      assert.ok(has(h, "service-config-compare-results"));
    }
    await click(h.id("services-next"));
    assert.ok(has(h, "service-config-compare-results"));
  }
});
test("cancelled file picker clears prior comparison with no request", async (t) => {
  const h = setup(t);
  await h.login();
  await h.generate();
  await choose(h, local(await currentText(h)));
  const count = h.calls.length;
  await choose(h);
  assert.equal(has(h, "service-config-compare-results"), false);
  assert.equal(h.calls.length, count);
});
test("a removed old picker cannot attach a late selection to a new artifact", async (t) => {
  const h = setup(t);
  await h.login();
  await h.generate();
  const old = h.id("service-config-compare-file");
  (old as any).files = [local(await currentText(h))];
  await h.generate();
  await old.props.onChange({ target: old });
  await flush();
  assert.equal(has(h, "service-config-compare-results"), false);
});
test("mounted local oversized, false-size and fatal UTF8 errors never request data or change artifact/mutation ownership", async (t) => {
  const h = setup(t);
  await h.login();
  await h.generate();
  const count = h.calls.length,
    mutation = JSON.stringify(h.s.mutations),
    href = h.id("service-config-export-download").props.href;
  for (const file of [
    new File([new Uint8Array(8388609)], "private"),
    new File([new Uint8Array([0xff])], "private"),
    {
      size: 1,
      stream: () =>
        new ReadableStream({
          start(c) {
            c.enqueue(new Uint8Array(2));
          },
        }),
    } as unknown as File,
  ]) {
    await choose(h, file);
    assert.ok(has(h, "service-config-compare-error"));
    assert.equal(has(h, "service-config-compare-results"), false);
    assert.equal(h.id("service-config-export-download").props.href, href);
    assert.equal(h.calls.length, count);
    assert.equal(JSON.stringify(h.s.mutations), mutation);
  }
});
test("mounted local timeout settles despite never-settling cancel with no additional request or signout", async (t) => {
  const h = setup(t);
  await h.login();
  await h.generate();
  const count = h.calls.length;
  const nativeSet = globalThis.setTimeout,
    nativeClear = globalThis.clearTimeout,
    time = clock(t),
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
  const old = blockedFile(),
    pending = choose(h, old.file);
  await flush();
  time.fire();
  await pending;
  assert.equal(old.cancelled, 1);
  assert.ok(has(h, "service-config-compare-error"));
  assert.equal(has(h, "service-config-compare-pending"), false);
  assert.equal(h.calls.length, count);
  assert.ok(has(h, "service-config-export-download"));
  assert.equal(has(h, "login-username"), false);
  old.release({ done: true });
  await flush();
  assert.equal(has(h, "service-config-compare-results"), false);
});
test("deadline around synchronous current-artifact parsing prevents publishing a late comparison", async (t) => {
  const h = setup(t);
  await h.login();
  await h.generate();
  const raw = await currentText(h),
    count = h.calls.length;
  const nativeSet = globalThis.setTimeout,
    nativeClear = globalThis.clearTimeout,
    time = clock(t),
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
  const parse = JSON.parse;
  let documents = 0;
  t.after(() => {
    JSON.parse = parse;
  });
  JSON.parse = (...args: Parameters<typeof parse>) => {
    const value = parse(...args);
    if (
      typeof args[0] === "string" &&
      args[0].startsWith('{"format":"happy-authorized-service-config"') &&
      ++documents === 2
    )
      time.move(-9000, 8000);
    return value;
  };
  await choose(h, local(raw));
  assert.equal(documents, 2);
  assert.equal(has(h, "service-config-compare-results"), false);
  assert.ok(has(h, "service-config-compare-error"));
  assert.equal(h.calls.length, count);
  assert.ok(has(h, "service-config-export-download"));
});

test("compare two saved reports without generating or transmitting a current artifact", async (t) => {
  const x = setup(t);
  await x.login();
  x.s.prefs.locale = "en";
  await flush();
  const build = (services: ReturnType<typeof service>[], version: number) =>
    local(
      JSON.stringify({
        format: "happy-authorized-service-config",
        formatVersion: 1,
        generatedAt: "2026-11-16T12:00:00Z",
        version,
        names: services.map((s) => s.name),
        services,
        purpose: "review-and-migration-preparation",
        restorable: false,
        dependenciesIncluded: false,
      }),
    );
  const before = build([service("shared"), service("startOnly")], 5);
  const after = build(
    [
      service("endOnly"),
      { ...service("shared"), target: "PRIVATE-NOT-RENDERED" },
    ],
    6,
  );
  const upload = async (slot: string, file: File) => {
    const input = x.id("service-config-saved-" + slot);
    input.value = "PRIVATE-FILENAME";
    (input as any).files = [file];
    await input.props.onChange({ target: input });
    await flush();
    assert.equal(input.value, "");
  };
  const requests = x.calls.length;
  assert.equal(has(x, "service-config-export-download"), false);
  await upload("first", before);
  assert.ok(x.id("service-config-saved-compare").props.disabled);
  await upload("second", after);
  assert.equal(x.id("service-config-saved-compare").props.disabled, false);
  await click(x.id("service-config-saved-compare"));
  const output = text(x.id("service-config-saved-results"));
  for (const value of ["startOnly", "endOnly", "shared", "target"])
    assert.ok(output.includes(value));
  assert.ok(!output.includes("PRIVATE"));
  assert.equal(x.calls.length, requests);
  assert.equal(x.created.length, 0);
  assert.ok(
    x.id("service-config-saved-compare").props.disabled,
    "decoded documents released after diff",
  );
  const originalPrepare = x.id("service-config-saved-prepare");
  await click(originalPrepare);
  assert.equal(x.created.length, 1);
  assert.equal(x.created[0].type, "application/json");
  assert.deepEqual(JSON.parse(await x.created[0].text()), {
    format: "happy-service-field-diff",
    formatVersion: 1,
    restorable: false,
    rows: [
      { row: 1, status: "second-only", fields: [] },
      { row: 2, status: "changed", fields: ["target"] },
      { row: 3, status: "first-only", fields: [] },
    ],
  });
  const originalDownload = x.id("service-config-saved-download");
  assert.equal(originalDownload.props.href, "blob:synthetic-1");
  assert.equal(
    originalDownload.props.download,
    "happy-service-field-diff.json",
  );
  let stopped = false;
  const useOriginal = () =>
    originalDownload.props.onClick({
      target: originalDownload,
      preventDefault() {
        stopped = true;
      },
    });
  useOriginal();
  assert.equal(stopped, false);
  await upload("first", after);
  assert.deepEqual(x.revoked, ["blob:synthetic-1"]);
  assert.ok(!has(x, "service-config-saved-download"));
  await upload("second", before);
  await click(x.id("service-config-saved-compare"));
  await click(originalPrepare);
  assert.equal(x.created.length, 1);
  await click(x.id("service-config-saved-prepare"));
  assert.equal(x.created.length, 2);
  useOriginal();
  assert.equal(stopped, true);
  assert.equal(
    x.id("service-config-saved-download").props.href,
    "blob:synthetic-2",
  );
  assert.equal(x.calls.length, requests);
  x.s.state.value = { ...x.s.state.value, ownerStamp: "c".repeat(64) };
  const link = x.id("service-config-saved-download");
  stopped = false;
  link.props.onClick({
    target: link,
    preventDefault() {
      stopped = true;
    },
  });
  assert.ok(stopped);
  await flush();
  assert.ok(!has(x, "service-config-saved-results"));
  assert.deepEqual(x.revoked, ["blob:synthetic-1", "blob:synthetic-2"]);
});

test("saved comparison cancels both in-flight private reads on scope loss", async (t) => {
  const x = setup(t);
  await x.login();
  const pending: Promise<void>[] = [];
  const left = blockedFile(),
    right = blockedFile();
  for (const [slot, item] of [
    ["first", left],
    ["second", right],
  ] as const) {
    const input = x.id("service-config-saved-" + slot);
    (input as any).files = [item.file];
    pending.push(input.props.onChange({ target: input }));
  }
  await flush();
  assert.ok(x.id("service-config-saved-compare").props.disabled);
  x.s.state.value = {
    ...x.s.state.value,
    identityVersion: x.s.state.value.identityVersion + 1,
  };
  await flush();
  assert.equal(left.cancelled, 1);
  assert.equal(right.cancelled, 1);
  left.reject(Error("LEFT-PRIVATE"));
  right.reject(Error("RIGHT-PRIVATE"));
  await Promise.all(pending);
  assert.ok(!has(x, "service-config-saved-results"));
  assert.ok(x.id("service-config-saved-compare").props.disabled);
  assert.ok(!text(x.id("service-config-saved")).includes("PRIVATE"));
});
