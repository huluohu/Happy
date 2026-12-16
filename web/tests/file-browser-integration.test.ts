/* eslint-disable @typescript-eslint/no-explicit-any -- Mounted Vue host and adversarial synthetic wire fixtures. */
import test from "node:test";
import assert from "node:assert/strict";
import { proxyRefs } from "vue";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import { MutationRegistry } from "../src/mutation-registry.ts";
import { fileMessages } from "../src/file-browser-locales.ts";
import { FileBrowserController } from "../src/file-browser-model.ts";
import { messages } from "../src/locales.ts";
import { locales, themes } from "../src/preferences.ts";
import corpus from "./fixtures/file-browser-contracts.json" with { type: "json" };
const shared: any = await import("../src/api.ts");
const mainState = () => ({
  schema: 18,
  version: 37,
  appliedVersion: 31,
  identityVersion: 7,
  sessionStamp: "a".repeat(64),
  ownerStamp: "b".repeat(64),
  canWrite: true,
  canManageAccounts: true,
  canManageIcons: true,
  writeBlocked: false,
  snapshots: [],
  services: [],
  jobs: [],
  audit: [],
  runtime: {},
  fileBrowser: { available: true, initialized: false, blocked: false },
});
const initPlan = () => ({
  id: "6".repeat(48),
  operation: "files.initialize",
  version: 37,
  identityVersion: 7,
  storeId: "fs-" + "3".repeat(32),
  schemaFloor: 19,
  expiresAt: new Date(Date.now() + 90000).toISOString(),
  digest: "7".repeat(64),
});
const initJob = (patch = {}) => ({
  id: "8".repeat(48),
  planId: initPlan().id,
  actor: "synthetic-owner",
  operation: "files.initialize",
  digest: initPlan().digest,
  version: 37,
  status: "succeeded",
  at: "2026-11-09T20:00:00Z",
  ...patch,
});
const filePlan = () => ({
  ...structuredClone(corpus.digests[0]!.plan),
  expiresAt: new Date(Date.now() + 90000).toISOString(),
});
const snapshot = () => ({
  schema: 1,
  storeId: filePlan().storeId,
  version: 0,
  blocked: false,
  observation: "current",
  items: [],
  stages: [],
  receipts: [],
  limits: {
    fileBytes: 16777216,
    ownerFiles: 64,
    payloadBytes: 130023424,
    ownerReceipts: 256,
  },
});
function deferred<T = any>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: any) => void;
  const promise = new Promise<T>((a, b) => {
    resolve = a;
    reject = b;
  });
  return { promise, resolve, reject };
}
function setup(
  t: any,
  override?: (path: string, body: any, init: RequestInit) => any,
  components: string[] = [],
  beforeAuth?: () => Promise<void> | undefined,
) {
  const current: any = mainState(),
    calls: any[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const path = String(url),
      body = typeof init.body === "string" ? JSON.parse(init.body) : init.body;
    calls.push({ path, body, signal: init.signal, headers: init.headers });
    let value = override?.(path, body, init);
    if (value !== undefined) value = await value;
    else if (path === "/api/auth/mode") value = { kind: "local-account" };
    else if (path === "/api/state") value = structuredClone(current);
    else if (path === "/api/files/initialize/preview") value = initPlan();
    else if (
      path === "/api/files/initialize/execute" ||
      path === "/api/files/initialize/receipt"
    )
      value = initJob();
    else if (path.endsWith("/cancel")) value = { cancelled: true };
    else if (path === "/api/files") value = snapshot();
    else value = {};
    return value instanceof Response
      ? value
      : new Response(JSON.stringify(value), {
          headers: { "Content-Type": "application/json" },
        });
  };
  const h = harness(shared.api, undefined, {
    components: ["./FileBrowserView.vue", ...components],
    routes: ["files", "icons", "wol", "schedule"],
    accountActions: ["profile", "sessions", "accounts", "preferences"],
    api: {
      ...shared,
      authenticationTransaction: (f: any, current?: any) => {
        const wait = beforeAuth?.();
        const run = () => (!current || current() ? f() : undefined);
        return wait ? wait.then(run) : run();
      },
    },
  });
  const mounted = h.mount("App.vue");
  t.after(() => {
    try {
      mounted.app.unmount();
    } finally {
      globalThis.fetch = original;
      shared.setExpectedSession("");
    }
  });
  function find(v: any, file: string): any {
    if (!v) return null;
    if (v.component?.type === h.component(file)) return v.component;
    if (v.component) {
      const found = find(v.component.subTree, file);
      if (found) return found;
    }
    for (const child of Array.isArray(v.children) ? v.children : []) {
      const found = find(child, file);
      if (found) return found;
    }
    return null;
  }
  const componentView = (file: string) => {
    const instance = find(mounted.app._instance!.subTree, file);
    assert.ok(instance, "App mounts actual FileBrowserView");
    return {
      vm: proxyRefs(instance.exposed ?? {}) as any,
      props: instance.props,
      emit: instance.emit,
    };
  };
  const file = () => componentView("FileBrowserView.vue");
  const button = (label: string) => {
    const n = h
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          (n.text === label || n.children.some((c) => c.text === label)),
      );
    assert.ok(n, label);
    return n;
  };
  return {
    ...h,
    get focused() {
      return h.focused;
    },
    calls,
    current,
    file,
    componentView,
    button,
    refresh: async () => {
      await click(button(messages["zh-Hans"].refresh));
      await flush();
    },
    login: async () => {
      if (!h.nodes().some((n) => n.props.id === "login-username"))
        await click(h.id("nav-overview"));
      await set(h.id("login-username"), "owner");
      await set(h.id("login-password"), "fixture-only");
      const form = h.nodes().find((n) => n.type === "form" && n.props.onSubmit);
      assert.ok(form);
      await form.props.onSubmit({ preventDefault() {} });
      await flush();
    },
  };
}

test("literal absolute files injection preserves the shared whitelist, session headers and abort", async (t) => {
  assert.equal(
    typeof shared.fileManagementRequest,
    "function",
    "canonical API wrapper exists",
  );
  const original = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = original;
    shared.setExpectedSession("");
  });
  const calls: any[] = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    return new Response(JSON.stringify(snapshot()), {
      headers: { "Content-Type": "application/json" },
    });
  };
  shared.setExpectedSession("a".repeat(64));
  await shared.fileManagementRequest("/api/files");
  assert.equal(calls[0].url, "/api/files");
  assert.equal(calls[0].init.headers["X-Happy-Session"], "a".repeat(64));
  for (const path of [
    "files",
    "/API/files",
    "//api/files",
    "https://management.test/api/files",
    "/api/%66iles",
    "/api/files/../state",
    "/api/state",
    "/api/files?x=1",
    "/api/files/",
  ])
    await assert.rejects(
      () => shared.fileManagementRequest(path),
      undefined,
      path,
    );
  assert.equal(calls.length, 1);
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(() =>
    shared.fileManagementRequest("/api/files", undefined, controller.signal),
  );
  assert.equal(calls.length, 1);
});

test("registry typed file receipts cannot be reconciled by a same-ID generic core Job", () => {
  const r = new MutationRegistry();
  (r.receipt as any)("files", initPlan().id, "file");
  r.state("files", true, true, false);
  r.signedOut();
  assert.equal(r.unknown, true);
  assert.equal(
    r.reconcile([{ planId: initPlan().id, status: "succeeded" }]),
    "",
  );
  assert.equal(r.unknown, true);
  assert.equal(r.modules.files!.receipt, initPlan().id);
  r.receipt("certificate", "other");
  r.reconcile([{ planId: "other", status: "succeeded" }]);
  assert.equal(r.unknown, true);
  r.receipt("files", "");
  r.state("files", false, false, false);
  assert.equal(r.unknown, false);
});

test("mounted App passes canonical locale, main version and exact authenticated capability", async (t) => {
  const h = setup(t);
  await flush();
  await click(h.id("nav-files"));
  const f = h.file();
  assert.equal(f.props.active, true);
  assert.equal(f.props.mainVersion, 37);
  assert.equal(f.props.locale, "zh-Hans");
  assert.equal(f.props.canManage, true);
  assert.equal(f.props.initialized, false);
  await click(h.id("file-initialize"));
  assert.deepEqual(
    h.calls.find((c) => c.path.endsWith("initialize/preview")).body,
    { version: 37 },
  );
  const id = f.vm.c.initPlan.id;
  for (const locale of locales)
    for (const theme of themes) {
      await set(h.id("top-locale"), locale);
      await set(h.id("top-theme"), theme);
      assert.equal(f.vm.c.initPlan.id, id);
      assert.equal(f.props.locale, locale);
    }
  assert.equal(
    h.calls.filter((c) => c.path.endsWith("initialize/preview")).length,
    1,
  );
  await set(h.id("top-locale"), "zh-Hans");
  h.current.version = 38;
  await h.refresh();
  assert.equal(f.vm.c.initPlan, null);
  for (const bad of [
    undefined,
    null,
    {},
    { available: true, initialized: false, blocked: "false" },
    { available: true, initialized: false, blocked: false, extra: true },
  ]) {
    h.current.fileBrowser = bad;
    await h.refresh();
    assert.equal(f.props.canManage, false);
    assert.equal(f.props.externallyBlocked, true);
  }
});

test("owner-keyed detached initializer recovery retains original V across logout, other owner and main advances", async (t) => {
  const h = setup(t, (path) =>
    path.endsWith("initialize/execute")
      ? Promise.reject(Error("lost"))
      : undefined,
  );
  await flush();
  await click(h.id("nav-files"));
  const first = h.file();
  await click(h.id("file-initialize"));
  await first.vm.c.initializeApprove();
  await flush();
  assert.equal(first.vm.c.unknown, true);
  const originalReference = first.vm.c.recovery;
  const recovery = JSON.parse(JSON.stringify(originalReference));
  assert.deepEqual(Object.keys(recovery).sort(), [
    "digest",
    "jobId",
    "kind",
    "planId",
    "version",
  ]);
  h.current.version = 51;
  h.current.jobs = [initJob()];
  await h.refresh();
  assert.equal(first.vm.c.recovery.version, 37);
  assert.equal(first.vm.c.unknown, true);
  await click(h.id("account-signout"));
  assert.equal(first.vm.c.selected, null);
  assert.equal(first.vm.c.snapshot, null);
  originalReference.version = 99; // Even the old controller's actual object cannot mutate owner RAM.
  h.current.sessionStamp = "c".repeat(64);
  h.current.ownerStamp = "d".repeat(64);
  await h.login();
  assert.equal(h.file().vm.c.recovery, null);
  assert.equal(h.file().vm.c.selected, null);
  first.emit("state", {
    pending: false,
    unknown: false,
    awaiting: false,
    dirty: false,
    recovery: null,
  });
  await flush();
  await click(h.id("account-signout"));
  h.current.sessionStamp = "e".repeat(64);
  h.current.ownerStamp = "b".repeat(64);
  await h.login();
  const restored = h.file();
  assert.equal(restored.vm.c.recovery.version, 37);
  assert.equal(restored.vm.c.initPlan, null);
  assert.equal(restored.vm.c.plan, null);
  await restored.vm.c.initializeApprove();
  assert.equal(
    h.calls.filter((c) => c.path.endsWith("initialize/execute")).length,
    1,
  );
  await restored.vm.c.initializeCheckReceipt();
  await flush();
  assert.equal(restored.vm.c.recovery, null);
  assert.equal(
    h.calls.filter((c) => c.path.endsWith("initialize/receipt")).length,
    1,
  );
  assert.equal(restored.props.mainVersion, 51);
});

test("mounted shared navigation asks existing inline discard and does not treat dirty=false as confirmation", async (t) => {
  const h = setup(t);
  h.current.schema = 19;
  h.current.fileBrowser.initialized = true;
  await flush();
  await click(h.id("nav-files"));
  const f = h.file();
  f.vm.name = "unuploaded.txt";
  f.vm.c.select(new File([], "unuploaded.txt"), "unuploaded.txt");
  await flush();
  h.id("nav-settings").focus();
  await click(h.id("nav-settings"));
  assert.equal(f.props.active, true);
  assert.equal(h.focused, "file-discard-keep");
  h.id("file-discard-confirm");
  f.emit("dirty", false);
  await flush();
  assert.equal(f.props.active, true);
  await click(h.id("file-discard-keep"));
  assert.equal(f.vm.c.name, "unuploaded.txt");
  assert.equal(f.props.active, true);
  await click(h.id("nav-settings"));
  await click(h.id("file-discard-confirm"));
  assert.equal(f.props.active, false);
  assert.equal(f.vm.c.selected, null);
  await click(h.id("nav-files"));
  assert.equal(f.props.active, true);
  assert.equal(f.vm.c.name, "");
});

test("route hide cancels staged work and drops uploaded bytes while true unuploaded drafts survive", async () => {
  const calls: string[] = [];
  const c = new FileBrowserController(
    {
      json: async <T>(p: string) => {
        calls.push(p);
        return { cancelled: true } as T;
      },
      upload: async () => {
        throw Error("unused");
      },
      download: async () => new Blob(),
    },
    () => {},
  );
  c.setAuthority("a".repeat(64), 7);
  c.configure(true, true, false);
  const f = new File([], "draft.txt");
  c.select(f, "draft.txt");
  c.setActive(false);
  assert.equal(c.selected, f);
  c.setActive(true);
  c.stageRecord = {
    id: filePlan().stageId!,
    name: "draft.txt",
    bytes: 0,
    sha256: filePlan().after.sha256,
    status: "ready",
    expiresAt: filePlan().expiresAt,
  };
  c.setActive(false);
  assert.equal(c.selected, null);
  assert.equal(c.name, "");
  assert.equal(c.stageRecord, null);
  assert.ok(calls.includes("/api/files/stages/cancel"));
  c.dispose();
});

test("mounted identity and display-name refresh keep owner recovery but never execution authority", async (t) => {
  let receipt = initJob({ version: 38 });
  const h = setup(t, (path) =>
    path.endsWith("initialize/execute")
      ? Promise.reject(Error("lost"))
      : path.endsWith("initialize/receipt")
        ? receipt
        : undefined,
  );
  await flush();
  await click(h.id("nav-files"));
  const f = h.file();
  await click(h.id("file-initialize"));
  await f.vm.c.initializeApprove();
  await flush();
  h.current.version = 38;
  h.current.identityVersion = 8;
  h.current.displayName = "Changed synthetic label";
  await h.refresh();
  assert.equal(h.file().vm.c, f.vm.c);
  assert.equal(f.vm.c.recovery.version, 37);
  assert.equal(f.vm.c.unknown, true);
  await f.vm.c.initializeCheckReceipt();
  assert.equal(f.vm.c.unknown, true);
  assert.equal(f.vm.c.error, "files_invalid");
  receipt = initJob();
  await f.vm.c.initializeCheckReceipt();
  await flush();
  assert.equal(f.vm.c.unknown, false);
  assert.equal(
    h.calls.filter((c) => c.path.endsWith("initialize/execute")).length,
    1,
  );
});

test("mounted mutation recovery is exact receipt-only and survives generic jobs and owner return", async (t) => {
  const h = setup(t, (path) =>
    path === "/api/files/preview"
      ? filePlan()
      : path === "/api/files/execute"
        ? Promise.reject(Error("lost"))
        : undefined,
  );
  h.current.schema = 19;
  h.current.fileBrowser.initialized = true;
  await flush();
  await click(h.id("nav-files"));
  const f = h.file();
  const p = filePlan();
  f.vm.c.select(new File([], p.after.name), p.after.name);
  f.vm.name = p.after.name;
  f.vm.c.stageRecord = {
    id: p.stageId,
    name: p.after.name,
    bytes: 0,
    sha256: p.after.sha256,
    status: "ready",
    expiresAt: p.expiresAt,
  };
  await f.vm.c.previewPublish();
  await f.vm.c.approve();
  await flush();
  assert.equal(f.vm.c.unknown, true);
  const expected = JSON.parse(JSON.stringify(f.vm.c.recovery));
  assert.equal(expected.kind, "mutation");
  assert.deepEqual(Object.keys(expected).sort(), [
    "baseVersion",
    "bytes",
    "expectedRevision",
    "fileId",
    "kind",
    "operation",
    "planDigest",
    "planId",
    "sha256",
    "storeId",
  ]);
  h.current.jobs = [{ planId: expected.planId, status: "succeeded" }];
  await h.refresh();
  assert.equal(f.vm.c.unknown, true);
  await click(h.id("nav-settings"));
  assert.equal(f.vm.c.selected, null);
  assert.equal(f.vm.c.name, "");
  assert.deepEqual(JSON.parse(JSON.stringify(f.vm.c.recovery)), expected);
  await click(h.id("account-signout"));
  h.current.sessionStamp = "c".repeat(64);
  await h.login();
  await click(h.id("nav-files"));
  const returned = h.file();
  assert.deepEqual(
    JSON.parse(JSON.stringify(returned.vm.c.recovery)),
    expected,
  );
  assert.equal(returned.vm.c.selected, null);
  assert.equal(returned.vm.c.plan, null);
  await returned.vm.c.approve();
  assert.equal(
    h.calls.filter((c) => c.path === "/api/files/execute").length,
    1,
  );
  assert.ok(
    h.storage.every(
      (v) => !v.includes(expected.planId) && !v.includes(p.after.name),
    ),
  );
});

test("a newer navigation or session invalidates the old explicit discard result", async (t) => {
  const h = setup(t);
  h.current.schema = 19;
  h.current.fileBrowser.initialized = true;
  await flush();
  await click(h.id("nav-files"));
  const f = h.file();
  f.vm.name = "draft.txt";
  f.vm.c.select(new File([], "draft.txt"), "draft.txt");
  await flush();
  const ids: number[] = [];
  const request = f.vm.requestDiscard;
  f.vm.requestDiscard = (id: number) => {
    ids.push(id);
    return request(id);
  };
  await click(h.id("nav-settings"));
  const original = ids.at(-1)!;
  await click(h.id("nav-overview"));
  f.emit("discard-result", "discard", original);
  await flush();
  assert.equal(f.props.active, true);
  await click(h.id("nav-files"));
  const superseded = ids.at(-1);
  f.vm.c.selected = null;
  f.vm.c.name = "";
  f.vm.name = "";
  await flush();
  f.emit("discard-result", "discard", superseded);
  await flush();
  assert.equal(
    f.props.active,
    true,
    "stay on files supersedes old leave intent",
  );
  await click(h.id("account-expiry"));
  h.current.sessionStamp = "c".repeat(64);
  await h.login();
  f.emit("discard-result", "discard", original);
  await flush();
  assert.equal(h.file().props.active, true);
  assert.equal(h.file().vm.c.selected, null);
});

test("route hiding during upload aborts, drops body and rejects late stage before returning", async () => {
  const upload = deferred();
  let signal: AbortSignal | undefined;
  const p = filePlan(),
    calls: string[] = [];
  const c = new FileBrowserController(
    {
      json: async <T>(path: string) => {
        calls.push(path);
        return (
          path.endsWith("cancel")
            ? { cancelled: true }
            : {
                id: p.stageId,
                name: p.after.name,
                bytes: 0,
                sha256: null,
                status: "reserved",
                expiresAt: p.expiresAt,
              }
        ) as T;
      },
      upload: async (_id, _file, s) => {
        signal = s;
        return upload.promise;
      },
      download: async () => new Blob(),
    },
    () => {},
  );
  c.setAuthority("a".repeat(64), 7);
  c.configure(true, true, false);
  c.select(new File([], p.after.name), p.after.name);
  const staged = c.stage();
  await flush();
  assert.equal(c.phase, "uploading");
  c.setActive(false);
  assert.equal(signal?.aborted, true);
  assert.equal(c.selected, null);
  assert.equal(c.name, "");
  assert.equal(c.pending, false);
  c.setActive(true);
  upload.resolve({
    id: p.stageId,
    name: p.after.name,
    bytes: 0,
    sha256: p.after.sha256,
    status: "ready",
    expiresAt: p.expiresAt,
  });
  await staged;
  assert.equal(c.stageRecord, null);
  assert.equal(c.plan, null);
  assert.equal(c.selected, null);
  assert.equal(c.unknown, false);
  assert.equal(calls.filter((p) => p.endsWith("cancel")).length, 1);
  c.dispose();
});

test("mounted pending initializer cancel is bounded and late state reads cannot cross a session", async (t) => {
  const preview = deferred(),
    read = deferred();
  let holdState = false;
  const h = setup(t, (path) =>
    path.endsWith("initialize/preview")
      ? preview.promise
      : path === "/api/state" && holdState
        ? read.promise
        : undefined,
  );
  await flush();
  await click(h.id("nav-files"));
  const f = h.file();
  const pending = f.vm.c.initializePreview(37);
  await flush();
  const call = h.calls.find((c) => c.path.endsWith("initialize/preview"));
  assert.equal(f.vm.c.pending, true);
  assert.equal(h.id("file-cancel").props.disabled, false);
  await click(h.id("file-cancel"));
  await pending;
  assert.equal(call.signal.aborted, true);
  assert.equal(f.vm.c.pending, false);
  assert.equal(f.vm.c.initPlan, null);
  preview.resolve(initPlan());
  await flush();
  assert.equal(f.vm.c.initPlan, null);
  holdState = true;
  const refreshing = h.refresh();
  await flush();
  await click(h.id("account-expiry"));
  holdState = false;
  h.current.sessionStamp = "c".repeat(64);
  h.current.ownerStamp = "d".repeat(64);
  await h.login();
  read.resolve(mainState());
  await refreshing;
  assert.equal(h.file().props.sessionStamp, "c".repeat(64));
});

test("mounted shared mutation registry blocks files and sibling/root writes in both directions", async (t) => {
  const h = setup(
    t,
    (path) =>
      path.endsWith("initialize/execute")
        ? Promise.reject(Error("lost"))
        : undefined,
    ["./IconLibraryView.vue", "./ScheduleView.vue", "./WOLView.vue"],
  );
  await flush();
  await click(h.id("nav-files"));
  const f = h.file();
  await click(h.id("file-initialize"));
  assert.equal(f.vm.c.awaiting, true);
  for (const name of ["IconLibraryView.vue", "ScheduleView.vue", "WOLView.vue"])
    assert.equal(h.componentView(name).props.blocked, true, name);
  await f.vm.c.initializeApprove();
  await flush();
  await click(h.id("nav-forwarding"));
  assert.equal(h.id("root-preview").parent!.props.disabled, true);
  await click(h.id("nav-files"));
  await f.vm.c.initializeCheckReceipt();
  await flush();
  const schedule = h.componentView("ScheduleView.vue");
  for (const flags of [
    [true, false, false],
    [false, true, false],
    [false, false, true],
  ]) {
    schedule.emit("mutation-state", ...flags);
    await flush();
    assert.equal(f.props.externallyBlocked, true);
    const before = h.calls.length;
    await f.vm.c.initializePreview(37);
    assert.equal(h.calls.length, before);
    schedule.emit("mutation-state", false, false, false);
    await flush();
    assert.equal(f.props.externallyBlocked, false);
  }
});

test("successful initializer requires fresh state capability and preference changes preserve a local draft", async (t) => {
  const h = setup(t);
  await flush();
  await click(h.id("nav-files"));
  const f = h.file();
  await f.vm.c.initializePreview(37);
  await f.vm.c.initializeApprove();
  await flush();
  assert.equal(f.vm.c.unknown, false);
  assert.equal(f.props.initialized, false);
  assert.ok(h.calls.filter((c) => c.path === "/api/state").length >= 2);
  h.current.schema = 19;
  h.current.fileBrowser.initialized = true;
  await h.refresh();
  assert.equal(f.props.initialized, true);
  f.vm.name = "untouched.txt";
  f.vm.query = "search";
  const body = new File([], "untouched.txt");
  f.vm.c.select(body, "untouched.txt");
  await flush();
  const requests = h.calls.length;
  for (const locale of locales)
    for (const theme of themes) {
      await set(h.id("top-locale"), locale);
      await set(h.id("top-theme"), theme);
      assert.equal(f.vm.c.selected, body);
      assert.equal(f.vm.name, "untouched.txt");
      assert.equal(f.vm.query, "search");
    }
  assert.equal(h.calls.length, requests);
  assert.ok(
    h.storage.every(
      (v) => !v.includes("untouched.txt") && !v.includes("search"),
    ),
  );
});

test("old JSON and binary adapters cannot send with a new owner's shared headers", async (t) => {
  const h = setup(t);
  await flush();
  await click(h.id("nav-files"));
  const f = h.file(),
    transport = f.props.transport;
  await click(h.id("account-expiry"));
  h.current.sessionStamp = "c".repeat(64);
  h.current.ownerStamp = "d".repeat(64);
  await h.login();
  const before = h.calls.length;
  await assert.rejects(() => transport.json("/api/files"), /cancelled/);
  await assert.rejects(
    () =>
      transport.upload(
        filePlan().stageId,
        new File([], "fixture.txt"),
        new AbortController().signal,
      ),
    /cancelled/,
  );
  await assert.rejects(
    () => transport.download(filePlan().after, new AbortController().signal),
    /cancelled/,
  );
  assert.equal(h.calls.length, before);
  await h.file().props.transport.json("/api/files");
  assert.equal(h.calls.at(-1).headers["X-Happy-Session"], "c".repeat(64));
});

test("fix1 uploaded selection cannot survive invalidation then a pending catalog read and route hide", async (t) => {
  const p = filePlan(),
    read = deferred();
  let hold = false;
  const stage = {
    id: p.stageId,
    name: p.after.name,
    bytes: 0,
    sha256: null,
    status: "reserved",
    expiresAt: p.expiresAt,
  };
  const h = setup(t, (path) =>
    path === "/api/files/stages"
      ? new Response(JSON.stringify(stage), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        })
      : path === "/api/files/stages/body"
        ? { ...stage, sha256: p.after.sha256, status: "ready" }
        : path === "/api/files" && hold
          ? read.promise
          : undefined,
  );
  t.after(() => read.resolve(snapshot()));
  h.current.schema = 19;
  h.current.fileBrowser.initialized = true;
  await flush();
  await click(h.id("nav-files"));
  const f = h.file();
  f.vm.name = p.after.name;
  f.vm.c.select(new File([], p.after.name), p.after.name);
  await f.vm.c.stage();
  await flush();
  assert.equal(f.vm.c.stageRecord.status, "ready");
  hold = true;
  h.current.fileBrowser.blocked = true;
  await h.refresh();
  assert.equal(f.vm.c.stageRecord, null);
  assert.equal(f.vm.c.phase, "loading");
  assert.equal(f.vm.c.pending, true);
  const pendingRead = h.calls.filter((c) => c.path === "/api/files").at(-1);
  await click(h.id("nav-settings"));
  assert.equal(f.props.active, false);
  assert.equal(f.vm.c.selected, null);
  assert.equal(f.vm.c.name, "");
  assert.equal(f.vm.name, "");
  assert.equal(pendingRead.signal.aborted, true);
  read.resolve(snapshot());
  await flush();
  assert.equal(f.vm.c.selected, null);
  assert.equal(f.vm.c.stageRecord, null);
  assert.equal(f.vm.c.plan, null);
  assert.equal(f.vm.c.unknown, false);
});

test("fix1 inline Keep restores its launcher and does not steal newer focus", async (t) => {
  const h = setup(t);
  h.current.schema = 19;
  h.current.fileBrowser.initialized = true;
  await flush();
  await click(h.id("nav-files"));
  const f = h.file();
  f.vm.name = "draft.txt";
  f.vm.c.select(new File([], "draft.txt"), "draft.txt");
  await flush();
  h.id("nav-settings").focus();
  await click(h.id("nav-settings"));
  assert.equal(h.focused, "file-discard-keep");
  await click(h.id("file-discard-keep"));
  assert.equal(h.focused, "nav-settings");
  assert.equal(f.props.active, true);
  assert.equal(f.vm.c.name, "draft.txt");
  h.id("nav-settings").focus();
  await click(h.id("nav-settings"));
  const keeping = h.id("file-discard-keep").props.onClick();
  h.id("nav-overview").focus();
  await keeping;
  await flush();
  assert.equal(h.focused, "nav-overview");
});

for (const [action, component, target] of [
  ["profile", "ProfileView.vue", "profile-heading"],
  ["sessions", "AccountSessionsView.vue", "sessions-heading"],
]) {
  test(
    "fix1 deferred discard preserves canonical " +
      action +
      " destination focus",
    async (t) => {
      const h = setup(t, undefined, ["./" + component]);
      h.current.canEditProfile = true;
      h.current.schema = 19;
      h.current.fileBrowser.initialized = true;
      await flush();
      await click(h.id("nav-files"));
      const f = h.file();
      f.vm.name = "draft.txt";
      f.vm.c.select(new File([], "draft.txt"), "draft.txt");
      await flush();
      h.id("account-" + action).focus();
      await click(h.id("account-" + action));
      assert.equal(h.focused, "file-discard-keep");
      assert.equal(f.props.active, true);
      h.id("file-discard-confirm").focus();
      await click(h.id("file-discard-confirm"));
      assert.equal(f.props.active, false);
      assert.equal(h.focused, target);
      assert.equal(h.componentView(component).props.active, true);
    },
  );
}

test("fix1 deferred departure and Keep cannot restore focus into a replacement session", async (t) => {
  const h = setup(t, undefined, ["./ProfileView.vue"]);
  h.current.canEditProfile = true;
  h.current.schema = 19;
  h.current.fileBrowser.initialized = true;
  await flush();
  await click(h.id("nav-files"));
  let f = h.file();
  f.vm.name = "draft.txt";
  f.vm.c.select(new File([], "draft.txt"), "draft.txt");
  await flush();
  h.id("account-profile").focus();
  await click(h.id("account-profile"));
  h.id("file-discard-confirm").focus();
  const leaving = h.id("file-discard-confirm").props.onClick();
  h.id("account-expiry").focus();
  h.id("account-expiry").props.onClick();
  await leaving;
  await flush();
  assert.equal(h.focused, "account-expiry");
  h.current.sessionStamp = "c".repeat(64);
  await h.login();
  await click(h.id("nav-files"));
  f = h.file();
  f.vm.name = "new.txt";
  f.vm.c.select(new File([], "new.txt"), "new.txt");
  await flush();
  h.id("nav-settings").focus();
  await click(h.id("nav-settings"));
  const keeping = h.id("file-discard-keep").props.onClick();
  h.id("account-expiry").focus();
  h.id("account-expiry").props.onClick();
  await keeping;
  await flush();
  assert.equal(h.focused, "account-expiry");
});

test("fix1 upload provenance survives cancel/read but resets for a genuinely new selection", async () => {
  const p = filePlan();
  const stage = {
    id: p.stageId!,
    name: p.after.name,
    bytes: 0,
    sha256: null,
    status: "reserved",
    expiresAt: p.expiresAt,
  };
  const c = new FileBrowserController(
    {
      json: async <T>(path: string) =>
        (path === "/api/files/stages"
          ? stage
          : path === "/api/files"
            ? snapshot()
            : { cancelled: true }) as T,
      upload: async () => ({
        ...stage,
        sha256: p.after.sha256,
        status: "ready" as const,
      }),
      download: async () => new Blob(),
    },
    () => {},
  );
  c.setAuthority("a".repeat(64), 7);
  c.configure(true, true, false);
  c.select(new File([], p.after.name), p.after.name);
  await c.stage();
  await c.cancel();
  await c.load();
  assert.equal(c.stageRecord, null);
  assert.equal(c.phase, "idle");
  c.setActive(false);
  assert.equal(c.selected, null);
  assert.equal(c.name, "");
  c.setActive(true);
  const local = new File([], "fresh.txt");
  c.select(local, "fresh.txt");
  await c.load();
  c.setActive(false);
  assert.equal(c.selected, local);
  assert.equal(c.name, "fresh.txt");
  c.setAuthority("b".repeat(64), 8);
  assert.equal(c.selected, null);
  c.dispose();
});

test("fix1 deferred focus cannot overwrite a newer route and explicit focus destination", async (t) => {
  const h = setup(t, undefined, ["./ProfileView.vue"]);
  h.current.canEditProfile = true;
  h.current.schema = 19;
  h.current.fileBrowser.initialized = true;
  await flush();
  await click(h.id("nav-files"));
  const f = h.file();
  f.vm.name = "draft.txt";
  f.vm.c.select(new File([], "draft.txt"), "draft.txt");
  await flush();
  h.id("account-profile").focus();
  await click(h.id("account-profile"));
  h.id("file-discard-confirm").focus();
  const leaving = h.id("file-discard-confirm").props.onClick();
  h.id("nav-settings").focus();
  h.id("nav-settings").props.onClick({ target: h.id("nav-settings") });
  await leaving;
  await flush();
  assert.equal(h.focused, "nav-settings");
  assert.equal(h.componentView("ProfileView.vue").props.active, false);
});

for (const departure of ["keep", "discard"] as const) {
  test(`mounted rename draft departure ${departure} uses App's explicit inline result`, async (t) => {
    const item = filePlan().after;
    const h = setup(t, (path) =>
      path === "/api/files"
        ? { ...snapshot(), schema: 2, version: 3, items: [item] }
        : undefined,
    );
    h.current.schema = 19;
    h.current.fileBrowser.initialized = true;
    await flush();
    await click(h.id("nav-files"));
    const f = h.file();
    await click(h.id("file-rename-" + item.id));
    await set(h.id("file-rename-name"), "Unsaved rename.txt");
    assert.equal(f.vm.c.name, "");
    h.id("nav-settings").focus();
    const count = h.calls.length;
    await click(h.id("nav-settings"));
    assert.equal(f.props.active, true);
    assert.equal(h.focused, "file-discard-keep");
    f.emit("dirty", false);
    await flush();
    assert.equal(
      f.props.active,
      true,
      "dirty=false never authorizes departure",
    );
    await click(
      h.id(departure === "keep" ? "file-discard-keep" : "file-discard-confirm"),
    );
    assert.equal(
      h.calls.length,
      count,
      "departure sends no mutation or preview",
    );
    if (departure === "keep") {
      assert.equal(f.props.active, true);
      assert.equal(f.vm.c.renameDraft.name, "Unsaved rename.txt");
      assert.equal(h.focused, "nav-settings");
    } else {
      assert.equal(f.props.active, false);
      assert.equal(f.vm.c.renameDraft, null);
      assert.equal(f.vm.c.snapshot.items[0].name, item.name);
    }
  });
}

test("mounted App rename uses the real management transport and preserves review across all preferences", async (t) => {
  const { createHash } = await import("node:crypto");
  const original = { ...filePlan().after, name: "Original.txt", revision: 1 };
  let catalog: any = {
    ...snapshot(),
    schema: 2,
    version: 3,
    items: [original],
  };
  let plan: any;
  let originalReceipt: any;
  const h = setup(t, (path, body) => {
    if (path === "/api/files") return catalog;
    if (path === "/api/files/preview") {
      plan = {
        ...filePlan(),
        operation: "rename",
        version: 3,
        before: original,
        after: { ...original, name: body.name, revision: 2 },
        stageId: null,
      };
      const raw = JSON.stringify({
        operation: plan.operation,
        storeId: plan.storeId,
        identityVersion: 7,
        version: 3,
        before: original,
        after: plan.after,
        stageId: null,
      });
      plan.digest = createHash("sha256").update(raw).digest("hex");
      return plan;
    }
    if (path === "/api/files/execute") {
      originalReceipt = {
        id: "r-" + "4".repeat(32),
        planId: plan.id,
        operation: "rename",
        storeId: plan.storeId,
        identityVersion: 7,
        stageId: null,
        planDigest: plan.digest,
        fileId: original.id,
        baseVersion: 3,
        resultVersion: 4,
        before: original,
        after: plan.after,
        status: "committed",
        recordedAt: "2026-11-13T00:00:00Z",
      };
      catalog = {
        ...catalog,
        version: 4,
        items: [plan.after],
        receipts: [originalReceipt],
      };
      return originalReceipt;
    }
    return undefined;
  });
  h.current.schema = 19;
  h.current.fileBrowser.initialized = true;
  await flush();
  await click(h.id("nav-files"));
  await set(h.id("top-locale"), "en");
  const f = h.file();
  await click(h.id("file-rename-" + original.id));
  await set(h.id("file-rename-name"), "Été 文件.txt");
  let count = h.calls.length;
  for (const locale of locales)
    for (const theme of themes) {
      await set(h.id("top-locale"), locale);
      await set(h.id("top-theme"), theme);
      assert.equal(f.vm.c.renameDraft.name, "Été 文件.txt");
      assert.equal(
        h.calls.length,
        count,
        "preferences never dispatch rename requests",
      );
    }
  await set(h.id("top-locale"), "en");
  await h.id("file-rename-form").props.onSubmit({ preventDefault() {} });
  await flush();
  const digest = f.vm.c.plan.digest;
  const request = h.calls
    .filter((call) => call.path === "/api/files/preview")
    .at(-1);
  assert.deepEqual(request.body, {
    operation: "rename",
    version: 3,
    fileId: original.id,
    revision: 1,
    name: "Été 文件.txt",
  });
  assert.equal(
    new Headers(request.headers).get("X-Happy-Session"),
    h.current.sessionStamp,
  );
  count = h.calls.length;
  for (const locale of locales)
    for (const theme of themes) {
      await set(h.id("top-locale"), locale);
      await set(h.id("top-theme"), theme);
      assert.equal(f.vm.c.plan.digest, digest);
      assert.equal(f.vm.c.plan.before.name, "Original.txt");
      assert.equal(f.vm.c.plan.after.name, "Été 文件.txt");
      assert.equal(h.calls.length, count);
    }
  await set(h.id("top-locale"), "en");
  h.id("file-review").focus();
  await click(h.button(messages.en.execute));
  const deadline = Date.now() + 2000;
  while (
    (f.vm.c.snapshot.version !== 4 || f.vm.c.pending) &&
    Date.now() < deadline
  )
    await flush();
  assert.equal(f.vm.c.snapshot.version, 4);
  assert.equal(f.vm.c.snapshot.items[0].name, "Été 文件.txt");
  assert.equal(f.vm.c.snapshot.items[0].sha256, original.sha256);
  assert.equal(f.vm.c.unknown, false);
  assert.equal(
    h.calls.filter((call) => call.path === "/api/files/execute").length,
    1,
  );
  assert.equal(h.focused, "file-rename-" + original.id);
  assert.ok(!h.storage.some((value) => value.includes("Été 文件.txt")));
});

test("mounted App can explicitly discard and leave a rename draft after storage becomes blocked", async (t) => {
  const item = filePlan().after;
  let blocked = false;
  const h = setup(t, (path) =>
    path === "/api/files"
      ? {
          ...snapshot(),
          schema: 2,
          version: 3,
          items: [item],
          blocked,
          observation: blocked ? "last_verified" : "current",
        }
      : undefined,
  );
  h.current.schema = 19;
  h.current.fileBrowser.initialized = true;
  await flush();
  await click(h.id("nav-files"));
  const f = h.file();
  await click(h.id("file-rename-" + item.id));
  await set(h.id("file-rename-name"), "Unsaved rename.txt");
  blocked = true;
  await click(h.id("file-refresh"));
  assert.equal(f.vm.c.locked, true);
  const calls = h.calls.length;
  h.id("nav-settings").focus();
  await click(h.id("nav-settings"));
  assert.equal(f.props.active, true);
  await click(h.id("file-discard-keep"));
  assert.equal(f.vm.c.renameDraft.name, "Unsaved rename.txt");
  assert.equal(f.props.active, true);
  await click(h.id("nav-settings"));
  await click(h.id("file-discard-confirm"));
  assert.equal(
    f.props.active,
    false,
    "explicit discard must finish the pending departure",
  );
  assert.equal(f.vm.c.renameDraft, null);
  assert.equal(f.vm.c.dirty, false);
  assert.equal(f.vm.c.snapshot.items[0].name, item.name);
  assert.equal(
    h.calls.length,
    calls,
    "departure remains local, without cancel/preview/execute",
  );
});

test("mounted Files lets the owner list, create and enter enrolled folders without replacing flat files", async (t) => {
  const parent = "d-" + "1".repeat(32);
  const child = "d-" + "2".repeat(32);
  const root = { id: "root", parent: "", name: "root", revision: 2 };
  const projects = {
    id: parent,
    parent: "root",
    name: "Projects",
    revision: 1,
  };
  const invoices = { id: child, parent, name: "Invoices", revision: 1 };
  let created = false;
  const h = setup(
    t,
    (path, body, init) => {
      if (path === "/api/files/folders?parent=root")
        return {
          version: 2,
          generation: 2,
          current: root,
          children: [projects],
        };
      if (path === "/api/files/folders?parent=" + parent)
        return {
          version: created ? 3 : 2,
          generation: created ? 3 : 2,
          current: { ...projects, revision: created ? 2 : 1 },
          children: created ? [invoices] : [],
        };
      if (path === "/api/files/folders/create") {
        assert.equal(init.method, "POST");
        assert.equal(
          new Headers(init.headers).get("X-Happy-Session"),
          "a".repeat(64),
        );
        assert.equal(
          new Headers(init.headers).has("X-Happy-File-Protocol"),
          false,
        );
        assert.deepEqual(body, {
          parent,
          parentRevision: 1,
          name: "Invoices",
          version: 2,
          generation: 2,
        });
        created = true;
        return new Response(JSON.stringify(invoices), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        });
      }
    },
    ["./OwnedFoldersPane.vue"],
  );
  await flush();
  await click(h.id("nav-files"));
  assert.ok(h.file(), "flat files remain");
  assert.equal(
    h.calls.some((c) => c.path.includes("/folders")),
    false,
  );
  await click(h.id("owned-folders-toggle"));
  await h.button("Projects").props.onClick();
  await flush();
  await set(h.id("owned-folder-name"), "Invoices");
  await h.id("owned-folder-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(created, true);
  assert.ok(h.button("Invoices"));
  await click(h.id("nav-overview"));
  assert.equal(
    h.nodes().some((node) => node.props.id === "owned-folders-toggle"),
    false,
  );
});

test("owned folder pane closes across same-tick navigation with the same owner", async (t) => {
  let reads = 0;
  const h = setup(
    t,
    (path) => {
      if (path === "/api/files/folders?parent=root") {
        reads++;
        return {
          version: 1,
          generation: 1,
          current: { id: "root", parent: "", name: "root", revision: 1 },
          children: [],
        };
      }
    },
    ["./OwnedFoldersPane.vue"],
  );
  await flush();
  await click(h.id("nav-files"));
  await click(h.id("owned-folders-toggle"));
  assert.equal(reads, 1);
  const pane = () => h.componentView("OwnedFoldersPane.vue").props;
  const previous = pane().scope;
  for (const id of ["nav-overview", "nav-files"]) {
    const button = h.id(id);
    button.props.onClick({ target: button });
  }
  await flush();
  assert.notEqual(pane().scope, previous);
  assert.ok(!h.nodes().some((node) => node.props.id === "owned-folder-name"));
  assert.equal(reads, 1);
  await click(h.id("owned-folders-toggle"));
  assert.equal(reads, 2);
  assert.ok(h.id("owned-folder-name"));
});

test("owned folder conflicts preserve the draft and never auto-repeat a create; late data is dropped", async (t) => {
  let post = 0;
  const pending = deferred();
  let reads = 0;
  const h = setup(
    t,
    (path) => {
      if (path === "/api/files/folders?parent=root") {
        if (++reads > 1) return pending.promise;
        return {
          version: 1,
          generation: 1,
          current: { id: "root", parent: "", name: "root", revision: 1 },
          children: [],
        };
      }
      if (path === "/api/files/folders/create") {
        post++;
        return new Response('{"code":"files_conflict"}', {
          status: 409,
          headers: { "Content-Type": "application/json" },
        });
      }
    },
    ["./OwnedFoldersPane.vue"],
  );
  await flush();
  await click(h.id("nav-files"));
  await click(h.id("owned-folders-toggle"));
  await set(h.id("owned-folder-name"), "Invoices");
  const form = h.id("owned-folder-form");
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(post, 1);
  assert.equal(reads, 1, "no internal re-dispatch");
  assert.match(
    h
      .nodes()
      .map((n) => n.text ?? "")
      .join(" "),
    /请刷新/,
  );
  await form.props.onSubmit({ preventDefault() {} });
  assert.equal(post, 1);
  const refresh = h.button("刷新目录").props.onClick();
  await flush();
  const read = h.calls.findLast(
    (c) => c.path === "/api/files/folders?parent=root",
  );
  assert.ok(read && !read.signal.aborted);
  await click(h.id("nav-overview"));
  assert.ok(read.signal.aborted, "cancelled on route exit");
  pending.resolve({
    version: 2,
    generation: 2,
    current: { id: "root", parent: "", name: "root", revision: 2 },
    children: [
      {
        id: "d-" + "1".repeat(32),
        parent: "root",
        name: "Stale private result",
        revision: 1,
      },
    ],
  });
  await refresh;
  await flush();
  assert.equal(
    h.nodes().some((n) => n.text === "Stale private result"),
    false,
  );
});

test("mounted Files stages a folder move, requires explicit destination confirmation, and reads back revised folders", async (t) => {
  const from = "d-" + "1".repeat(32);
  const to = "d-" + "2".repeat(32);
  const child = "d-" + "3".repeat(32);
  const source = { id: from, parent: "root", name: "Pending", revision: 2 };
  const target = { id: to, parent: "root", name: "Archive", revision: 1 };
  const folder = { id: child, parent: from, name: "合同归档", revision: 1 };
  const moved = { ...folder, parent: to, revision: 2 };
  let writes = 0;
  let unknownWrites = 0;
  const h = setup(
    t,
    (path, body, init) => {
      const version = 4 + writes;
      const listing = (
        current: typeof source,
        children: (typeof source)[],
      ) => ({
        current,
        children,
        version,
        generation: version,
      });
      if (path === "/api/files/folders?parent=root")
        return listing({ id: "root", name: "root", parent: "", revision: 3 }, [
          source,
          target,
        ]);
      if (path === "/api/files/folders?parent=" + from)
        return listing(
          { ...source, revision: 2 + writes },
          writes ? [] : [folder],
        );
      if (path === "/api/files/folders?parent=" + to)
        return listing(
          { ...target, revision: 1 + writes },
          writes ? [moved] : [],
        );
      if (path === "/api/files/folders/move") {
        assert.equal(init.method, "POST");
        if (writes) {
          unknownWrites++;
          return new Response('{"code":"files_storage_uncertain"}', {
            status: 503,
            headers: { "Content-Type": "application/json" },
          });
        }
        assert.deepEqual(body, {
          from,
          to,
          folder: child,
          fromRevision: 2,
          toRevision: 1,
          folderRevision: 1,
          version: 4,
          generation: 4,
        });
        writes++;
        return moved;
      }
    },
    ["./OwnedFoldersPane.vue"],
  );
  await flush();
  await click(h.id("nav-files"));
  await click(h.id("owned-folders-toggle"));
  await click(h.button("Pending"));
  await click(h.id("owned-folder-pick-" + child));
  await click(h.button("上一级"));
  await click(h.button("Archive"));
  await click(h.id("owned-folder-review"));
  assert.equal(writes, 0);
  assert.match(
    h
      .nodes()
      .map((n) => n.text ?? "")
      .join(" "),
    /合同归档/,
  );
  await click(h.id("owned-folder-cancel"));
  assert.equal(writes, 0);
  assert.ok(!h.nodes().some((n) => n.props.id === "owned-folder-confirm"));
  await click(h.id("owned-folder-review"));
  await click(h.id("owned-folder-confirm"));
  await flush();
  assert.equal(writes, 1);
  assert.ok(h.button("合同归档"));
  await click(h.button("上一级"));
  await click(h.button("Pending"));
  assert.ok(
    !h.nodes().some((n) => n.props.id === "owned-folder-pick-" + child),
  );
  await click(h.button("上一级"));
  await click(h.button("Archive"));
  await click(h.id("owned-folder-pick-" + child));
  await click(h.button("上一级"));
  await click(h.button("Pending"));
  await click(h.id("owned-folder-review"));
  const confirm = h.id("owned-folder-confirm").props.onClick;
  await confirm();
  await flush();
  assert.equal(unknownWrites, 1);
  assert.match(
    h
      .nodes()
      .map((n) => n.text ?? "")
      .join(" "),
    /无法确认移动结果/,
  );
  assert.ok(!h.nodes().some((n) => n.props.id === "owned-folder-confirm"));
  await confirm();
  assert.equal(unknownWrites, 1);
});

test("mounted Files uploads into the selected folder and prepares only verified bytes for saving", async (t) => {
  const id = "d-" + "4".repeat(32);
  const bin = new Uint8Array([0, 255, 7]);
  const file = new File([bin], "验收.bin");
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bin));
  const sha256 = Array.from(digest, (v) =>
    v.toString(16).padStart(2, "0"),
  ).join("");
  const item = {
    id: "f-" + "a".repeat(32),
    name: file.name,
    bytes: file.size,
    sha256,
    revision: 1,
    trashed: false,
  };
  let writes = 0;
  let downloads = 0;
  let accepted = 0;
  let offsetReadbacks = 0;
  let chunkRequests = 0;
  const resumeID = "b".repeat(32);
  const h = setup(
    t,
    (path, body, init) => {
      const row = {
        id,
        name: "Evidence",
        parent: "root",
        revision: 1 + writes,
      };
      if (path === "/api/files/folders?parent=root")
        return {
          version: 2 + writes,
          generation: 2 + 2 * writes,
          current: { id: "root", name: "root", parent: "", revision: 2 },
          children: [row],
        };
      if (path === "/api/files/folders?parent=" + id)
        return {
          version: 2 + writes,
          generation: 2 + 2 * writes,
          current: row,
          children: [],
          ...(writes ? { items: [item] } : {}),
        };
      if (path === "/api/files/folders/upload-resume") {
        const m = new Headers(init.headers).get("X-Happy-Folder-Resume")!;
        const request = JSON.parse(Buffer.from(m, "base64url").toString());
        const reply = (status: number, payload = {}) =>
          new Response(
            JSON.stringify({
              id: resumeID,
              size: file.size,
              offset: accepted,
              ...payload,
            }),
            { status, headers: { "Content-Type": "application/json" } },
          );
        switch (request.action) {
          case "start":
            assert.equal(request.sha256, sha256);
            assert.deepEqual(request.upload, {
              parent: id,
              name: file.name,
              parentRevision: 1,
              version: 2,
              generation: 2,
            });
            return reply(201);
          case "chunk":
            return body.arrayBuffer().then((raw: ArrayBuffer) => {
              assert.equal(request.id, resumeID);
              assert.equal(request.offset, accepted);
              assert.deepEqual(new Uint8Array(raw), bin);
              chunkRequests++;
              accepted = bin.length;
              // The server accepted this chunk, but its response never reached the browser.
              throw new TypeError("synthetic lost chunk receipt");
            });
          case "status":
            assert.equal(request.id, resumeID);
            offsetReadbacks++;
            return reply(200);
          case "finish":
            assert.equal(request.id, resumeID);
            assert.equal(accepted, bin.length);
            writes++;
            return reply(201, { item });
          default:
            throw Error("unexpected action " + request.action);
        }
      }
      if (path === "/api/files/folders/download") {
        assert.deepEqual(body, {
          parent: id,
          fileId: item.id,
          revision: 1,
          sha256,
        });
        downloads++;
        return new Response(
          downloads === 1 ? new Uint8Array([0, 255, 6]) : bin,
          {
            headers: {
              "Content-Type": "application/octet-stream",
              "Content-Length": String(bin.length),
              "Content-Disposition": 'attachment; filename="untrusted.bin"',
              "Cache-Control": "no-store",
              "X-Content-Type-Options": "nosniff",
              "Referrer-Policy": "no-referrer",
              "Content-Security-Policy": "default-src 'none'; sandbox",
            },
          },
        );
      }
    },
    ["./OwnedFoldersPane.vue"],
  );
  await flush();
  await click(h.id("nav-files"));
  await click(h.id("owned-folders-toggle"));
  await click(h.button("Evidence"));
  await h
    .id("owned-folder-upload-input")
    .props.onChange({ target: { files: [file], value: "fixture" } });
  assert.equal(writes, 0);
  await click(h.id("owned-folder-upload"));
  assert.equal(writes, 1);
  assert.equal(offsetReadbacks, 1);
  assert.equal(chunkRequests, 1);
  await click(h.id("owned-folder-download-" + item.id));
  assert.equal(downloads, 1);
  assert.ok(!h.nodes().some((n) => n.props.id === "owned-folder-save"));
  await click(h.id("owned-folder-download-" + item.id));
  assert.equal(downloads, 2);
  assert.equal(h.id("owned-folder-save").props.download, file.name);
  const picker = h.id("owned-folder-verify-copy");
  Object.assign(picker, { files: [file], value: "local" });
  await picker.props.onChange({ target: picker });
  await flush();
  assert.equal(
    h.id("owned-folder-copy-result").text,
    fileMessages["zh-Hans"].localCopyMatch,
  );
  assert.equal(downloads, 2);
  assert.equal(writes, 1);
  await click(h.button("上一级"));
  assert.ok(!h.nodes().some((n) => n.props.id === "owned-folder-copy-result"));
  assert.ok(!h.nodes().some((n) => n.props.id === "owned-folder-save"));
});

test("mounted Files independently moves one file after review, with verified destination readback", async (t) => {
  const from = "d-" + "1".repeat(32);
  const to = "d-" + "2".repeat(32);
  const file = {
    id: "f-" + "a".repeat(32),
    name: "记录.bin",
    bytes: 1,
    sha256: "b".repeat(64),
    revision: 1,
    trashed: false,
  };
  const moved = { ...file, revision: 2 };
  let writes = 0;
  const h = setup(
    t,
    (path, body, init) => {
      const state = {
        version: 4 + writes,
        generation: 5 + writes,
        children: [],
      };
      const parent = {
        id: from,
        name: "Source",
        parent: "root",
        revision: 2 + writes,
      };
      const target = {
        id: to,
        name: "Destination",
        parent: "root",
        revision: 1 + writes,
      };
      if (path === "/api/files/folders?parent=root")
        return {
          ...state,
          current: { id: "root", name: "root", parent: "", revision: 3 },
          children: [parent, target],
        };
      if (path === "/api/files/folders?parent=" + from)
        return {
          ...state,
          current: parent,
          ...(!writes ? { items: [file] } : {}),
        };
      if (path === "/api/files/folders?parent=" + to)
        return {
          ...state,
          current: target,
          ...(writes ? { items: [moved] } : {}),
        };
      if (path === "/api/files/folders/move-file") {
        assert.equal(init.method, "POST");
        assert.deepEqual(body, {
          from,
          to,
          fileId: file.id,
          fileRevision: 1,
          fromRevision: 2,
          toRevision: 1,
          version: 4,
          generation: 5,
        });
        writes++;
        return moved;
      }
    },
    ["./OwnedFoldersPane.vue"],
  );
  await flush();
  await click(h.id("nav-files"));
  await click(h.id("owned-folders-toggle"));
  await click(h.button("Source"));
  await click(h.id("owned-folder-move-file-" + file.id));
  await click(h.button("上一级"));
  await click(h.button("Destination"));
  await click(h.id("owned-folder-review"));
  assert.equal(writes, 0);
  await click(h.id("owned-folder-confirm"));
  assert.equal(writes, 1);
  assert.ok(h.id("owned-folder-download-" + file.id));
  await click(h.button("上一级"));
  await click(h.button("Source"));
  assert.ok(
    !h.nodes().some((n) => n.props.id === "owned-folder-download-" + file.id),
  );
});

// A successful native listing returns the enrolled library observation even
// at root, where the profile is intentionally absent. Within these fixtures,
// the session identifies a single unchanged enrollment.
function observedMoveListing(body: unknown, init: RequestInit) {
  const observation = new Headers(init.headers).get("X-Happy-Session") ?? "";
  assert.match(observation, /^[a-f0-9]{64}$/);
  return Response.json(body, {
    headers: { "X-Happy-Folder-Observation": observation },
  });
}

for (const delay of ["wall", "monotonic", "fresh", "lost after dispatch"])
  test(
    "mounted Files rejects stale large move and verifies same-profile destination readback: " +
      delay,
    async (t) => {
      const from = "d-" + "1".repeat(32);
      const to = "d-" + "2".repeat(32);
      const file = {
        id: "f-" + "a".repeat(32),
        name: "录音.wav",
        bytes: 16_777_220,
        sha256: "b".repeat(64),
        revision: 1,
        trashed: false,
      };
      const moved = { ...file, revision: 2 };
      let writes = 0,
        queued = false;
      const auth = deferred<void>(),
        reply = deferred<void>();
      const h = setup(
        t,
        (path, body, init) => {
          const state = {
            version: 4 + writes,
            generation: 5 + writes,
            children: [],
          };
          const parent = {
            id: from,
            name: "Source",
            parent: "root",
            revision: 2 + writes,
          };
          const target = {
            id: to,
            name: "Destination",
            parent: "root",
            revision: 1 + writes,
          };
          if (path === "/api/files/folders?parent=root")
            return observedMoveListing(
              {
                ...state,
                current: { id: "root", name: "root", parent: "", revision: 3 },
                children: [parent, target],
              },
              init,
            );
          if (path === "/api/files/folders?parent=" + from)
            return observedMoveListing(
              {
                ...state,
                current: parent,
                mountedMedia: "mounted-media-v1",
                ...(!writes ? { items: [file] } : {}),
              },
              init,
            );
          if (path === "/api/files/folders?parent=" + to)
            return observedMoveListing(
              {
                ...state,
                current: target,
                mountedMedia: "mounted-media-v1",
                ...(writes ? { items: [moved] } : {}),
              },
              init,
            );
          if (path === "/api/files/folders/move-file") {
            assert.equal(init.method, "POST");
            assert.deepEqual(body, {
              from,
              to,
              fileId: file.id,
              fileRevision: 1,
              fromRevision: 2,
              toRevision: 1,
              version: 4,
              generation: 5,
            });
            writes++;
            if (delay === "lost after dispatch") return reply.promise;
            return moved;
          }
        },
        ["./OwnedFoldersPane.vue"],
        () => (queued ? auth.promise : undefined),
      );
      await flush();
      await click(h.id("nav-files"));
      await click(h.id("owned-folders-toggle"));
      await click(h.button("Source"));
      await click(h.id("owned-folder-move-file-" + file.id));
      await click(h.button("上一级"));
      assert.equal(h.id("owned-folder-review").props.disabled, true);
      await click(h.button("Destination"));
      await click(h.id("owned-folder-review"));
      assert.equal(writes, 0);
      const realNow = Date.now;
      const start = realNow();
      try {
        Date.now = () => start + 76_000;
        await click(h.id("owned-folder-confirm"));
      } finally {
        Date.now = realNow;
      }
      assert.equal(writes, 0);
      await click(h.button("上一级"));
      await click(h.button("Source"));
      await click(h.id("owned-folder-move-file-" + file.id));
      await click(h.button("上一级"));
      await click(h.button("Destination"));
      await click(h.id("owned-folder-review"));
      queued = true;
      const pending = click(h.id("owned-folder-confirm"));
      await flush();
      assert.equal(writes, 0);
      queued = false;
      const expired = () =>
        h.nodes().some((n) => n.text === "确认已过期，请重新选择文件。");
      const uncertain = () =>
        h
          .nodes()
          .some(
            (n) =>
              n.text === "无法确认移动结果。请先刷新，核对原目录和目标目录。",
          );
      const mono = performance.now.bind(performance);
      try {
        if (delay === "wall") Date.now = () => realNow() + 76_000;
        if (delay === "monotonic")
          t.mock.method(performance, "now", () => mono() + 76_000);
        auth.resolve();
        if (delay === "lost after dispatch") {
          await flush();
          assert.equal(writes, 1);
          Date.now = () => realNow() + 76_000;
          reply.reject(Error("lost after sending MOVE"));
        }
        await pending;
        await flush();
      } finally {
        Date.now = realNow;
        t.mock.restoreAll();
      }
      if (delay === "lost after dispatch") {
        assert.equal(writes, 1);
        assert.ok(uncertain() && !expired());
        return;
      }
      if (delay !== "fresh") {
        assert.equal(writes, 0, "queued confirmation expired before dispatch");
        assert.ok(expired() && !uncertain());
        assert.ok(
          !h.nodes().some((n) => n.props.id === "owned-folder-confirm"),
        );
        await click(h.button("上一级"));
        await click(h.button("Source"));
        await click(h.id("owned-folder-move-file-" + file.id));
        await click(h.button("上一级"));
        await click(h.button("Destination"));
        await click(h.id("owned-folder-review"));
        await click(h.id("owned-folder-confirm"));
      }
      assert.equal(writes, 1);
      assert.ok(h.id("owned-folder-download-" + file.id));
      await click(h.button("上一级"));
      await click(h.button("Source"));
      assert.ok(
        !h
          .nodes()
          .some((n) => n.props.id === "owned-folder-download-" + file.id),
      );
    },
  );

test("mounted Files renames only after explicit submit and confirms the renamed file readback", async (t) => {
  const parent = "d-" + "1".repeat(32);
  const item = {
    id: "f-" + "2".repeat(32),
    name: "旧名.bin",
    bytes: 5,
    sha256: "b".repeat(64),
    revision: 1,
    trashed: false,
  };
  const renamed = { ...item, name: "审阅完成.bin", revision: 2 };
  let writes = 0;
  const h = setup(
    t,
    (path, body, init) => {
      const listing = { version: 3 + writes, generation: 4 + writes };
      const directory = {
        id: parent,
        name: "Evidence",
        parent: "root",
        revision: 2 + writes,
      };
      if (path === "/api/files/folders?parent=root")
        return {
          ...listing,
          current: { id: "root", name: "root", parent: "", revision: 2 },
          children: [directory],
        };
      if (path === "/api/files/folders?parent=" + parent)
        return {
          ...listing,
          current: directory,
          children: [],
          items: [writes ? renamed : item],
        };
      if (path === "/api/files/folders/rename-file") {
        assert.equal(init.method, "POST");
        assert.deepEqual(body, {
          parent,
          fileId: item.id,
          fileRevision: 1,
          parentRevision: 2,
          version: 3,
          generation: 4,
          name: renamed.name,
        });
        writes++;
        return renamed;
      }
    },
    ["./OwnedFoldersPane.vue"],
  );
  await flush();
  await click(h.id("nav-files"));
  await click(h.id("owned-folders-toggle"));
  await click(h.button("Evidence"));
  await click(h.id("owned-folder-rename-file-" + item.id));
  await set(h.id("owned-folder-rename-name"), renamed.name);
  assert.equal(writes, 0);
  await h
    .id("owned-folder-rename-form")
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(writes, 1);
  assert.match(
    String(h.id("owned-folder-download-" + item.id).props["aria-label"]),
    /审阅完成\.bin/,
  );
});

for (const operation of ["trash", "restore", "overlapping hold"]) {
  const restore = operation !== "trash",
    held = operation === "overlapping hold";
  test(
    "mounted Files checks the original record after a lost reply: " + operation,
    async (t) => {
      const item = {
        id: "f-" + "2".repeat(32),
        name: "合同.bin",
        bytes: 5,
        sha256: "b".repeat(64),
        revision: 1,
        trashed: restore,
      };
      const reply = deferred();
      let writes = 0,
        reads = 0;
      const h = setup(
        t,
        (path) => {
          if (path === "/api/files/folders?parent=root") {
            reads++;
            const row = writes
              ? { ...item, trashed: !restore, revision: 2 }
              : item;
            return Response.json(
              {
                version: 2 + writes,
                generation: 2 + writes,
                current: {
                  id: "root",
                  name: "root",
                  parent: "",
                  revision: 2 + writes,
                },
                children: [],
                ...(row.trashed ? { trash: [row] } : { items: [row] }),
              },
              { headers: { "X-Happy-Folder-Observation": "a".repeat(64) } },
            );
          }
          if (
            path ===
            "/api/files/folders/" + (restore ? "restore-file" : "trash-file")
          ) {
            writes++;
            return reply.promise;
          }
        },
        ["./OwnedFoldersPane.vue"],
      );
      await flush();
      await click(h.id("nav-files"));
      await click(h.id("owned-folders-toggle"));
      await click(
        h.id(
          (restore
            ? "owned-folder-restore-file-"
            : "owned-folder-trash-file-") + item.id,
        ),
      );
      const submit = h.id("owned-folder-trash-confirm").props.onSubmit;
      const pending = submit({ preventDefault() {} });
      await flush();
      assert.equal(writes, 1);
      assert.equal(
        h.componentView("OwnedFoldersPane.vue").props.canCreate,
        false,
      );
      if (held) {
        // Both transitions happen while the folder mutation keeps canCreate false.
        for (const pending of [true, false]) {
          h.file().emit("state", {
            pending,
            unknown: false,
            awaiting: false,
            recovery: null,
            dirty: false,
          });
          await flush();
          assert.equal(
            h.componentView("OwnedFoldersPane.vue").props.canCreate,
            false,
          );
        }
      }
      reply.reject(Error("lost reply"));
      await pending;
      await flush();
      assert.equal(reads, 1);
      assert.equal(
        h.componentView("OwnedFoldersPane.vue").props.canCreate,
        true,
      );
      const shown = (text: string) =>
        h.nodes().some((n) => n.props.role === "status" && n.text === text);
      assert.ok(shown("无法确认操作结果。请刷新目录查看。"));
      await click(h.button("刷新目录"));
      await flush();
      assert.equal(reads, 2);
      assert.equal(
        shown(
          restore
            ? "已核对目录记录：原文件现位于此目录。"
            : "已核对目录记录：原文件现位于回收站。",
        ),
        !held,
      );
      await submit({ preventDefault() {} });
      assert.equal(writes, 1);
    },
  );
}

test("mounted Files moves a file to recycle bin only after confirmation, then restores it", async (t) => {
  const item = {
    id: "f-" + "2".repeat(32),
    name: "合同.bin",
    bytes: 5,
    sha256: "b".repeat(64),
    revision: 1,
    trashed: false,
  };
  let writes = 0;
  const current = () => ({
    ...item,
    revision: 1 + writes,
    trashed: writes === 1,
  });
  const h = setup(
    t,
    (path, body, transport) => {
      if (path === "/api/files/folders?parent=root")
        return Response.json(
          {
            version: 2 + writes,
            generation: 2 + writes,
            current: {
              id: "root",
              name: "root",
              parent: "",
              revision: 2 + writes,
            },
            children: [],
            ...(writes === 1 ? { trash: [current()] } : { items: [current()] }),
          },
          { headers: { "X-Happy-Folder-Observation": "a".repeat(64) } },
        );
      if (
        path === "/api/files/folders/trash-file" ||
        path === "/api/files/folders/restore-file"
      ) {
        assert.equal(transport.method, "POST");
        assert.equal(
          path.split("/").pop(),
          writes === 0 ? "trash-file" : "restore-file",
        );
        assert.deepEqual(body, {
          parent: "root",
          fileId: item.id,
          fileRevision: 1 + writes,
          parentRevision: 2 + writes,
          version: 2 + writes,
          generation: 2 + writes,
        });
        writes++;
        return current();
      }
    },
    ["./OwnedFoldersPane.vue"],
  );
  await flush();
  await click(h.id("nav-files"));
  await click(h.id("owned-folders-toggle"));
  await click(h.id("owned-folder-trash-file-" + item.id));
  assert.equal(writes, 0);
  const submit = () =>
    h.id("owned-folder-trash-confirm").props.onSubmit({ preventDefault() {} });
  await submit();
  await flush();
  assert.equal(writes, 1);
  assert.throws(() => h.id("owned-folder-download-" + item.id));
  await click(h.id("owned-folder-restore-file-" + item.id));
  assert.equal(writes, 1);
  await submit();
  await flush();
  assert.equal(writes, 2);
  assert.match(
    String(h.id("owned-folder-download-" + item.id).props["aria-label"]),
    /合同\.bin/,
  );
});

test("mounted Files renames a populated folder only after confirmation and verifies exact readback", async (t) => {
  const folder = {
    id: "d-" + "1".repeat(32),
    name: "合同",
    parent: "root",
    revision: 2,
  };
  const child = {
    id: "d-" + "2".repeat(32),
    name: "发票",
    parent: folder.id,
    revision: 1,
  };
  const renamed = { ...folder, name: "已归档合同", revision: 3 };
  let writes = 0;
  const h = setup(
    t,
    (path, body, init) => {
      const listing = { version: 3 + writes, generation: 3 + writes };
      if (path === "/api/files/folders?parent=root")
        return {
          ...listing,
          current: {
            id: "root",
            name: "root",
            parent: "",
            revision: 2 + writes,
          },
          children: [writes ? renamed : folder],
        };
      if (path === "/api/files/folders?parent=" + folder.id)
        return {
          ...listing,
          current: writes ? renamed : folder,
          children: [child],
        };
      if (path === "/api/files/folders/rename") {
        assert.equal(init.method, "POST");
        assert.deepEqual(body, {
          parent: "root",
          folder: folder.id,
          name: renamed.name,
          parentRevision: 2,
          folderRevision: 2,
          version: 3,
          generation: 3,
        });
        writes++;
        return renamed;
      }
    },
    ["./OwnedFoldersPane.vue"],
  );
  await flush();
  await click(h.id("nav-files"));
  await click(h.id("owned-folders-toggle"));
  await click(h.id("owned-folder-rename-dir-" + folder.id));
  await set(h.id("owned-folder-rename-name"), "未提交");
  await click(h.id("owned-folder-rename-cancel"));
  assert.equal(writes, 0);
  await click(h.id("owned-folder-rename-dir-" + folder.id));
  await set(h.id("owned-folder-rename-name"), renamed.name);
  assert.equal(writes, 0);
  await h
    .id("owned-folder-rename-form")
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(writes, 1);
  await click(h.button(renamed.name));
  assert.ok(h.button(child.name));
});

test("mounted Files verifies the chosen larger folder item before offering an expiring save", async (t) => {
  const { fileSHA256 } = await import("../src/file-browser-model.ts");
  const id = "d-" + "9".repeat(32);
  const directory = { id, parent: "root", name: "Reviewed DLNA", revision: 2 };
  const media = new Uint8Array(16_777_220);
  media.set([5, 6, 7, 8], media.length - 4);
  const row = {
    id: "f-" + "c".repeat(32),
    name: "approved.wav",
    bytes: media.length,
    sha256: await fileSHA256(media),
    revision: 1,
    trashed: false,
  };
  let corrupt = false;
  let reads = 0;
  const h = setup(
    t,
    (path, body) => {
      if (path === "/api/files/folders?parent=root")
        return {
          version: 3,
          generation: 4,
          current: { id: "root", parent: "", name: "root", revision: 2 },
          children: [directory],
        };
      if (path === "/api/files/folders?parent=" + id)
        return {
          version: 3,
          generation: 4,
          current: directory,
          children: [],
          items: [row],
          mountedMedia: "mounted-media-v1",
        };
      if (path === "/api/files/folders/download") {
        assert.deepEqual(body, {
          parent: id,
          fileId: row.id,
          revision: row.revision,
          sha256: row.sha256,
        });
        reads++;
        return new Response(corrupt ? new Uint8Array(media.length) : media, {
          headers: {
            "Content-Type": "application/octet-stream",
            "Content-Length": String(media.length),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Disposition": "attachment; filename=ignored.bin",
            "Content-Security-Policy": "default-src 'none'; sandbox",
          },
        });
      }
    },
    ["./OwnedFoldersPane.vue"],
  );
  const revoke = URL.revokeObjectURL;
  const revoked: string[] = [];
  URL.revokeObjectURL = (url: string) => {
    revoked.push(url);
    revoke.call(URL, url);
  };
  t.after(() => {
    URL.revokeObjectURL = revoke;
  });
  await flush();
  await click(h.id("nav-files"));
  await click(h.id("owned-folders-toggle"));
  await click(h.button("Reviewed DLNA"));
  assert.equal(reads, 0);
  assert.equal(
    h
      .nodes()
      .some((node) => node.props.id === "owned-folder-trash-file-" + row.id),
    true,
  );
  await click(h.id("owned-folder-download-" + row.id));
  const save = h.id("owned-folder-save");
  const url = String(save.props.href);
  assert.match(url, /^blob:/);
  assert.equal(save.props.download, row.name);
  assert.equal(reads, 1);
  const realNow = Date.now;
  let blocked = false;
  try {
    const base = realNow();
    Date.now = () => base + 61_000;
    save.props.onClick({
      preventDefault() {
        blocked = true;
      },
    });
  } finally {
    Date.now = realNow;
  }
  await flush();
  assert.equal(blocked, true);
  assert.deepEqual(revoked, [url]);
  assert.equal(
    h.nodes().some((node) => node.props.id === "owned-folder-save"),
    false,
  );
  corrupt = true;
  await click(h.id("owned-folder-download-" + row.id));
  assert.equal(reads, 2);
  assert.equal(
    h.nodes().some((node) => node.props.id === "owned-folder-save"),
    false,
  );
});

test("mounted Files reviews one larger same-folder rename without sending stale or retyped intent", async (t) => {
  const doc = "d-" + "d".repeat(32);
  const name = "field recording.wav";
  const item = {
    id: "f-" + "e".repeat(32),
    name,
    bytes: 16_777_220,
    revision: 1,
    sha256: "a".repeat(64),
    trashed: false,
  };
  let writes = 0;
  const renamed = { ...item, name: "field archive.wav", revision: 2 };
  const recycled = { ...renamed, revision: 3, trashed: true };
  const restored = { ...renamed, revision: 4 };
  let listingReads = 0;
  const folder = () => ({
    id: doc,
    parent: "root",
    name: "Field Media",
    revision: 2 + writes,
  });
  const h = setup(
    t,
    (path, body) => {
      if (path === "/api/files/folders?parent=root")
        return {
          version: 3 + writes,
          generation: 4 + writes,
          current: { id: "root", parent: "", name: "root", revision: 2 },
          children: [folder()],
        };
      if (path === "/api/files/folders?parent=" + doc) {
        listingReads++;
        return Response.json(
          {
            version: 3 + writes,
            generation: 4 + writes,
            current: folder(),
            children: [],
            ...(writes === 2
              ? { trash: [recycled] }
              : { items: [writes === 3 ? restored : writes ? renamed : item] }),
            mountedMedia: "mounted-media-v1",
          },
          { headers: { "X-Happy-Folder-Observation": "b".repeat(64) } },
        );
      }
      if (
        path === "/api/files/folders/trash-file" ||
        path === "/api/files/folders/restore-file"
      ) {
        assert.equal(
          path,
          "/api/files/folders/" +
            (writes === 1 ? "trash-file" : "restore-file"),
        );
        assert.deepEqual(body, {
          parent: doc,
          parentRevision: 2 + writes,
          fileId: item.id,
          fileRevision: 1 + writes,
          version: 3 + writes,
          generation: 4 + writes,
        });
        writes++;
        return writes === 2 ? recycled : restored;
      }
      if (path === "/api/files/folders/rename-file") {
        assert.deepEqual(body, {
          parent: doc,
          parentRevision: 2,
          fileId: item.id,
          fileRevision: 1,
          version: 3,
          generation: 4,
          name: renamed.name,
        });
        writes++;
        return renamed;
      }
    },
    ["./OwnedFoldersPane.vue"],
  );
  await flush();
  await click(h.id("nav-files"));
  await click(h.id("owned-folders-toggle"));
  await click(h.button("Field Media"));
  const choice = () => click(h.id("owned-folder-rename-file-" + item.id));
  const submit = async () => {
    await h
      .id("owned-folder-rename-form")
      .props.onSubmit({ preventDefault() {} });
    await flush();
  };
  await choice();
  assert.ok(h.id("owned-large-rename-review"));
  await set(h.id("owned-folder-rename-name"), "not a video.mp4");
  await submit();
  assert.equal(writes, 0);
  await set(h.id("owned-folder-rename-name"), renamed.name);
  const now = Date.now;
  try {
    const base = now();
    Date.now = () => base + 76_000;
    await submit();
  } finally {
    Date.now = now;
  }
  assert.equal(writes, 0);
  await click(h.button("刷新目录"));
  await choice();
  await set(h.id("owned-folder-rename-name"), renamed.name);
  assert.equal(writes, 0);
  await submit();
  assert.equal(writes, 1);
  assert.match(
    String(h.id("owned-folder-rename-file-" + item.id).props["aria-label"]),
    /field archive\.wav/,
  );
  assert.equal(
    h.nodes().some((n) => n.props.id === "owned-folder-trash-file-" + item.id),
    true,
  );
  assert.equal(
    h.nodes().some((n) => n.props.id === "owned-folder-move-file-" + item.id),
    true,
  );
  for (const [before, action] of [
    [1, "trash"],
    [2, "restore"],
  ] as const) {
    const reads = listingReads;
    await click(h.id("owned-folder-" + action + "-file-" + item.id));
    assert.equal(writes, before);
    await h
      .id("owned-folder-trash-confirm")
      .props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(writes, before + 1);
    assert.equal(listingReads, reads + 2);
  }
  assert.match(
    String(h.id("owned-folder-rename-file-" + item.id).props["aria-label"]),
    /field archive\.wav/,
  );
});

test("retained file history follows the file ID across rename, trash and restore, not a reused name", async (t) => {
  const { filePlanDigest } = await import("../src/file-browser-model.ts");
  const first = { ...filePlan().after, name: "Original.txt" };
  const renamed = { ...first, name: "Renamed.txt", revision: 2 };
  const trash = { ...renamed, revision: 3, trashed: true };
  const restored = { ...renamed, revision: 4 };
  const reused = { ...first, id: "f-" + "2".repeat(32) };
  const missing = { ...first, id: "f-" + "3".repeat(32) };
  const row = async (
    n: number,
    operation: "publish" | "rename" | "trash" | "restore",
    before: typeof first | null,
    after: typeof first,
    applied = true,
  ) => {
    const bound = {
      operation,
      storeId: snapshot().storeId,
      identityVersion: 7,
      before,
      after,
      stageId: operation === "publish" ? filePlan().stageId : null,
    };
    return {
      ...bound,
      id: "r-" + String(n).repeat(32),
      planId: "p-" + String(n).repeat(32),
      planDigest: await filePlanDigest({ ...bound, version: n }, 2),
      fileId: after.id,
      baseVersion: n,
      resultVersion: applied ? n + 1 : n,
      status: applied ? "committed" : "not_applied",
      recordedAt: "2026-11-13T00:00:00Z",
    };
  };
  const receipts = [
    await row(1, "rename", first, renamed),
    await row(2, "trash", renamed, trash),
    await row(3, "restore", trash, restored),
    await row(4, "publish", null, missing, false),
    await row(
      5,
      "trash",
      reused,
      { ...reused, revision: 2, trashed: true },
      false,
    ),
  ];
  const catalog = {
    ...snapshot(),
    schema: 2,
    version: 5,
    items: [restored, reused],
    receipts,
  };
  const h = setup(t, (path) => (path === "/api/files" ? catalog : undefined));
  h.current.schema = 19;
  h.current.fileBrowser.initialized = true;
  await flush();
  await click(h.id("nav-files"));
  await set(h.id("top-locale"), "en");
  const rows = () =>
    h
      .nodes()
      .filter((n) => n.type === "code" && all.includes(n.text ?? ""))
      .map((n) => n.text);
  const all = receipts.map((r) => r.id);
  const waitForSnapshot = async () => {
    const c = h.file().vm.c;
    const deadline = Date.now() + 2000;
    while (c.pending && Date.now() < deadline) await flush();
    assert.equal(c.snapshot?.version, 5);
  };
  await waitForSnapshot();
  assert.deepEqual(rows(), all);
  const before = h.calls.length;
  await set(h.id("file-history-filter"), first.id);
  assert.deepEqual(rows(), all.slice(0, 3));
  assert.equal(h.id("file-history-revision").text, "4");
  await set(h.id("file-history-filter"), reused.id);
  assert.deepEqual(rows(), all.slice(4));
  assert.equal(h.id("file-history-revision").text, "1");
  await set(h.id("file-history-filter"), missing.id);
  assert.deepEqual(rows(), all.slice(3, 4));
  assert.ok(
    h
      .nodes()
      .some((n) => n.type === "p" && n.text === fileMessages.en.historyAbsent),
  );
  assert.ok(
    h
      .nodes()
      .some((n) => n.type === "td" && n.text === fileMessages.en.not_applied),
  );
  assert.equal(h.calls.length, before);
  catalog.blocked = true;
  catalog.observation = "last_verified";
  await click(h.id("file-refresh"));
  await waitForSnapshot();
  assert.deepEqual(rows(), all);
  assert.equal(
    h.nodes().some((n) => n.props.id === "file-history-revision"),
    false,
  );
  await set(h.id("file-history-filter"), first.id);
  assert.deepEqual(rows(), all.slice(0, 3));
  assert.ok(
    h
      .nodes()
      .some(
        (n) =>
          n.type === "p" &&
          n.text === fileMessages.en.lastVerified &&
          n.parent?.props["aria-live"] === "polite",
      ),
  );
  assert.ok(
    !h.storage.some(
      (value) => value.includes(first.id) || value.includes(reused.id),
    ),
  );
});

test("history reviews and restores the current recycled ID, never the reused historic name", async (t) => {
  const { filePlanDigest } = await import("../src/file-browser-model.ts");
  const first = { ...filePlan().after, name: "Archive.txt", revision: 1 };
  const renamed = { ...first, name: "Original archive.txt", revision: 2 };
  const trash = { ...renamed, revision: 3, trashed: true };
  const other = { ...first, id: "f-" + "2".repeat(32) };
  const otherTrash = { ...other, revision: 2, trashed: true };
  const restored = { ...trash, revision: 4, trashed: false };
  async function receipt(
    n: number,
    operation: "rename" | "trash" | "restore",
    before: typeof first,
    after: typeof first,
  ) {
    const bound = {
      operation,
      storeId: snapshot().storeId,
      identityVersion: 7,
      before,
      after,
      stageId: null,
    };
    return {
      ...bound,
      id: "r-" + String(n).repeat(32),
      planId: "p-" + String(n).repeat(32),
      planDigest: await filePlanDigest({ ...bound, version: n }, 2),
      fileId: after.id,
      baseVersion: n,
      resultVersion: n + 1,
      status: "committed",
      recordedAt: "2026-12-13T00:00:00Z",
    };
  }
  const receipts = [
    await receipt(2, "rename", first, renamed),
    await receipt(3, "trash", renamed, trash),
    await receipt(5, "trash", other, otherTrash),
  ];
  const recovery = await receipt(6, "restore", trash, restored);
  const catalog = {
    ...snapshot(),
    schema: 2,
    version: 6,
    items: [trash, otherTrash],
    receipts,
  };
  const h = setup(t, (path) => {
    if (path === "/api/files") return catalog;
    if (path === "/api/files/preview")
      return {
        ...filePlan(),
        id: recovery.planId,
        operation: "restore",
        version: 6,
        stageId: null,
        before: trash,
        after: restored,
        digest: recovery.planDigest,
      };
    if (path === "/api/files/execute") {
      catalog.version = 7;
      catalog.items = [restored, otherTrash];
      catalog.receipts.push(recovery);
      return recovery;
    }
    return undefined;
  });
  h.current.schema = 19;
  h.current.fileBrowser.initialized = true;
  await flush();
  await click(h.id("nav-files"));
  await set(h.id("top-locale"), "en");
  const c = h.file().vm.c;
  const loaded = async (version: number) => {
    const deadline = Date.now() + 2000;
    while (c.pending && Date.now() < deadline) await flush();
    assert.equal(c.snapshot?.version, version);
  };
  await loaded(6);
  const edits = () =>
    h.calls.filter(
      (x) => x.path === "/api/files/preview" || x.path === "/api/files/execute",
    );
  const review = () =>
    h.nodes().find((n) => n.props.id === "file-history-restore");
  await set(h.id("file-history-filter"), other.id);
  const stale = review();
  assert.ok(stale);
  await set(h.id("file-history-filter"), first.id);
  await stale.props.onClick({ currentTarget: stale });
  await flush();
  assert.equal(edits().length, 0);
  const chosen = review()!;
  await chosen.props.onClick({ currentTarget: chosen });
  await flush();
  assert.deepEqual(
    edits().map((x) => x.body),
    [{ operation: "restore", version: 6, fileId: first.id, revision: 3 }],
  );
  assert.equal(c.plan.before.name, renamed.name);
  assert.equal(c.plan.after.name, renamed.name);
  assert.equal(h.id("file-restore-id").text, first.id);
  assert.equal(h.id("file-history-filter").props.disabled, true);
  assert.equal(c.snapshot.items[0].trashed, true);
  await click(h.button(messages.en.execute));
  await loaded(7);
  assert.equal(edits().length, 2);
  assert.equal(edits()[1]?.body.planId, recovery.planId);
  assert.deepEqual(
    c.snapshot.items.map((x: typeof first) => [
      x.id,
      x.name,
      x.trashed,
      x.revision,
    ]),
    [
      [first.id, renamed.name, false, 4],
      [other.id, other.name, true, 2],
    ],
  );
  assert.equal(h.id("file-history-revision").text, "4");
  assert.ok(!review());
  await chosen.props.onClick({ currentTarget: chosen });
  assert.equal(edits().length, 2);
  catalog.observation = "last_verified";
  catalog.blocked = true;
  await click(h.id("file-refresh"));
  await loaded(7);
  await set(h.id("file-history-filter"), other.id);
  assert.ok(!review());
  assert.equal(edits().length, 2);
});

for (const mode of [
  "ack",
  "stop",
  "lost",
  "lost closed",
  "lost rotated",
  "queued",
  "owner",
  "sync",
  "queued stop",
  "sync reject",
  "queued role",
  "queued target",
]) {
  test(
    "App keeps dispatched mounted media in its reviewed directory: " + mode,
    async (t) => {
      const folder = {
        id: "d-" + "1".repeat(32),
        name: "Audio",
        parent: "root",
        revision: 2,
      };
      const file = new File([new Uint8Array(16 * 1024 * 1024 + 1)], "clip.wav");
      const review = "c".repeat(32);
      const reply = deferred(),
        auth = deferred();
      let queue = false,
        reads = 0,
        writes = 0,
        digest = "",
        elsewhere = false;
      const released: string[] = [];
      const item = () => ({
        id: "f-" + "3".repeat(32),
        revision: 1,
        name: file.name,
        bytes: file.size,
        sha256: digest,
        trashed: false,
      });
      const json = (value: unknown, status = 200) => {
        const text = JSON.stringify(value);
        return new Response(text, {
          status,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(text.length),
          },
        });
      };
      const h = setup(
        t,
        (path, body, init) => {
          if (path === "/api/files/folders?parent=root")
            return {
              version: 3,
              generation: 4,
              current: { id: "root", name: "root", parent: "", revision: 2 },
              children: [folder],
            };
          if (path === "/api/files/folders?parent=" + folder.id) {
            reads++;
            const published = elsewhere ? 1 : writes;
            return Response.json(
              {
                version: 3 + published,
                generation: 4 + 2 * published,
                current: { ...folder, revision: 2 + published },
                children: [],
                items: published ? [item()] : [],
                mountedMedia: "mounted-media-v1",
              },
              {
                headers: {
                  "X-Happy-Folder-Observation": (mode === "lost rotated" &&
                  published
                    ? "8"
                    : "9"
                  ).repeat(64),
                },
              },
            );
          }
          if (path === "/api/files/folders/media-intake/preview") {
            digest = body.sha256;
            return json({
              id: review,
              expires: new Date(Date.now() + 75000).toISOString(),
              destination: folder,
              proposal: body,
            });
          }
          if (path === "/api/files/folders/media-intake/cancel") {
            released.push(
              new Headers(init.headers).get("X-Happy-Media-Review")!,
            );
            return json({ cancelled: true });
          }
          if (path === "/api/files/folders/media-intake/write") {
            writes++;
            assert.equal(body, file);
            return reply.promise;
          }
        },
        ["./OwnedFoldersPane.vue", "./OwnedMountedMediaIntake.vue"],
        () => (queue ? auth.promise : undefined),
      );
      await flush();
      await click(h.id("nav-files"));
      await click(h.id("owned-folders-toggle"));
      await click(h.button("Audio"));
      h.id("owned-media-file").props.onChange({
        target: { files: [file], value: "" },
      });
      await flush();
      await click(h.id("owned-media-preview"));
      assert.equal(digest.length, 64);
      const controls = () => [
        h.button("刷新目录"),
        h.button("上一级"),
        h.id("owned-folders-toggle"),
      ];
      const prior = controls();
      queue = mode.startsWith("queued");
      if (mode.startsWith("sync")) {
        const send = globalThis.fetch;
        globalThis.fetch = (input, init) => {
          if (String(input).endsWith("/media-intake/write"))
            throw new TypeError("not started");
          return send(input, init);
        };
      }
      const done = click(h.id("owned-media-confirm"));
      await flush();
      if (
        ["queued stop", "sync reject", "queued role", "queued target"].includes(
          mode,
        )
      ) {
        if (queue) await click(h.id("owned-media-stop"));
        queue = false;
        auth.resolve();
        await done;
        await flush();
        assert.equal(writes, 0);
        assert.equal(reads, 1);
        assert.deepEqual(released, []);
        assert.ok(
          !h
            .nodes()
            .some(
              (n) =>
                n.text === "上传结果未确认。请先刷新目录，不要直接重试。" ||
                n.text === "无法确认上传结果。请先刷新并检查此目录。" ||
                n.props.id === "owned-media-confirm" ||
                n.text === file.name,
            ),
        );
        const cancel = h.id("owned-media-cancel");
        if (mode === "queued role" || mode === "queued target") {
          if (mode === "queued role") {
            h.current.canWrite = false;
            await h.refresh();
          } else await click(h.button("上一级"));
          await cancel.props.onClick();
          await flush();
          assert.deepEqual(released, []);
          assert.equal(writes, 0);
          return;
        }
        await click(cancel);
        assert.deepEqual(released, [review]);
        // Another page can legitimately add the very same bytes. A read
        // cannot be a follow-up for a write that never left this page.
        elsewhere = true;
        await click(h.button("刷新目录"));
        await flush();
        assert.equal(reads, 2);
        assert.ok(h.id("owned-folder-download-" + item().id));
        assert.ok(
          !h.nodes().some((n) => n.props.id === "owned-media-readback"),
        );
        assert.equal(writes, 0);
        return;
      }
      if (mode === "queued" || mode === "sync") {
        assert.equal(writes, 0);
        assert.ok(controls().every((c) => !c.props.disabled));
        await click(h.id("owned-folders-toggle"));
        queue = false;
        auth.resolve();
        await done;
        assert.equal(writes, 0);
        return;
      }
      assert.equal(writes, 1);
      const signal = h.calls.find((c) =>
        c.path.endsWith("/media-intake/write"),
      ).signal;
      if (mode === "owner") {
        h.current.ownerStamp = "d".repeat(64);
        await h.refresh();
        assert.equal(signal.aborted, true);
        reply.resolve(json(item(), 201));
        await done;
        assert.equal(reads, 1);
        assert.equal(
          h
            .nodes()
            .some(
              (n) =>
                n.props.id === "owned-media-readback" || n.text === file.name,
            ),
          false,
        );
        return;
      }
      for (const c of prior) await click(c);
      assert.equal(reads, 1);
      assert.equal(signal.aborted, false);
      assert.ok(controls().every((c) => c.props.disabled));
      if (mode === "stop") {
        await click(h.id("owned-media-stop"));
        assert.equal(signal.aborted, true);
      }
      if (mode.startsWith("lost")) reply.reject(new Error("reply lost"));
      else reply.resolve(json(item(), 201));
      await done;
      if (mode !== "ack") {
        assert.equal(reads, 1);
        assert.ok(!h.button("刷新目录").props.disabled);
        if (mode === "lost closed") {
          const count = h.calls.length;
          await click(h.id("owned-folders-toggle"));
          assert.equal(h.calls.length, count);
          await click(h.id("owned-folders-toggle"));
          assert.equal(h.calls.length, count + 1);
          assert.equal(
            h.calls.at(-1)?.path,
            "/api/files/folders?parent=" + folder.id,
          );
          assert.deepEqual(released, []);
        } else await click(h.button("刷新目录"));
        if (mode === "lost rotated")
          assert.ok(
            !h.nodes().some((n) => n.props.id === "owned-media-readback"),
          );
        else
          assert.equal(
            h.id("owned-media-readback").props["data-result"],
            "matches",
          );
      } else assert.ok(h.id("owned-folder-download-" + item().id));
      assert.equal(reads, 2);
      assert.equal(writes, 1);
      assert.ok(controls().every((c) => !c.props.disabled));
    },
  );
}

for (const mode of [
  "restore",
  "trash",
  "different",
  "owner",
  "queued",
  "finished",
  "lost",
  "lost trash",
  "lost then unavailable",
  "lost then read only",
  "lost then held",
  "lost then departed",
  "lost then denied",
  "lost then auth changed",
  "lost then unchanged",
  "lost then mismatch",
  "lost then refreshed",
  "lost then replaced",
  "conflict",
]) {
  test("collapsing a folder during a trash operation: " + mode, async (t) => {
    const folder = {
      id: "d-" + "1".repeat(32),
      name: "Audio",
      parent: "root",
      revision: 2,
    };
    const lost = mode.startsWith("lost");
    const restore = mode !== "trash" && mode !== "lost trash";
    const item = {
      id: "f-" + "2".repeat(32),
      name: "file.bin",
      bytes: 5,
      sha256: "b".repeat(64),
      revision: 1,
      trashed: restore,
    };
    const changed = { ...item, revision: 2, trashed: !restore };
    const reply = deferred(),
      auth = deferred();
    const reads: string[] = [];
    const action =
      "/api/files/folders/" + (restore ? "restore-file" : "trash-file");
    let writes = 0,
      queue = false,
      exposeLateCommit = false;
    const stillUnchanged = () =>
      mode === "lost then unchanged" && !exposeLateCommit;
    const h = setup(
      t,
      (path) => {
        if (path === "/api/files/folders?parent=root") {
          reads.push("root");
          return {
            version: 3,
            generation: 4,
            current: { id: "root", name: "root", parent: "", revision: 2 },
            children: [folder],
          };
        }
        if (path === "/api/files/folders?parent=" + folder.id) {
          reads.push(folder.id);
          if (
            writes &&
            reads.length === 3 &&
            [
              "lost then unavailable",
              "lost then read only",
              "lost then denied",
            ].includes(mode)
          ) {
            const code =
              mode === "lost then unavailable"
                ? "files_storage_unavailable"
                : mode === "lost then read only"
                  ? "files_storage_read_only"
                  : "files_forbidden";
            return new Response(JSON.stringify({ code }), {
              status: code === "files_forbidden" ? 403 : 503,
              headers: { "Content-Type": "application/json" },
            });
          }
          const row =
            !writes || stillUnchanged()
              ? item
              : mode === "different" || mode === "lost then mismatch"
                ? { ...changed, sha256: "c".repeat(64) }
                : changed;
          const delta = stillUnchanged() ? 0 : writes;
          return Response.json(
            {
              version: 3 + delta,
              generation: 4 + delta,
              current: { ...folder, revision: 2 + delta },
              children: [],
              ...(row.trashed ? { trash: [row] } : { items: [row] }),
            },
            {
              headers: {
                "X-Happy-Folder-Observation": (writes &&
                mode === "lost then replaced"
                  ? "c"
                  : "a"
                ).repeat(64),
              },
            },
          );
        }
        if (path === action) {
          writes++;
          return reply.promise;
        }
      },
      ["./OwnedFoldersPane.vue"],
      () => (queue ? auth.promise : undefined),
    );
    const shown = (text: string) =>
      h.nodes().some((n) => n.props.role === "status" && n.text === text);
    const unknown = "无法确认操作结果。请刷新目录查看。";
    const toggle = () => click(h.id("owned-folders-toggle"));
    await flush();
    await click(h.id("nav-files"));
    await toggle();
    await click(h.button("Audio"));
    await click(
      h.id(
        (restore ? "owned-folder-restore-file-" : "owned-folder-trash-file-") +
          item.id,
      ),
    );
    queue = mode === "queued";
    const pending = h
      .id("owned-folder-trash-confirm")
      .props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(writes, queue ? 0 : 1);
    if (mode === "finished") {
      reply.resolve(changed);
      await pending;
      await flush();
    }
    if (lost || mode === "conflict") {
      if (lost) reply.reject(Error("lost response after dispatch"));
      else
        reply.resolve(
          new Response('{"code":"files_conflict"}', {
            status: 409,
            headers: { "Content-Type": "application/json" },
          }),
        );
      await pending;
      await flush();
      assert.deepEqual(reads, ["root", folder.id]);
      assert.equal(shown(unknown), lost);
      if (
        [
          "lost then unavailable",
          "lost then read only",
          "lost then denied",
        ].includes(mode)
      ) {
        await click(h.button("刷新目录"));
        await flush();
        assert.deepEqual(reads, ["root", folder.id, folder.id]);
      }
    }
    const before = reads.slice();
    await toggle();
    assert.deepEqual(reads, before);
    if (!queue && mode !== "finished")
      assert.equal(h.calls.find((c) => c.path === action).signal.aborted, true);
    queue = false;
    auth.resolve();
    reply.resolve(changed);
    await pending;
    await flush();
    assert.deepEqual(reads, before);
    const interrupted = ![
      "queued",
      "finished",
      "conflict",
      "lost then denied",
    ].includes(mode);
    assert.equal(shown(unknown), interrupted);
    const departed = [
      "owner",
      "lost then held",
      "lost then departed",
      "lost then auth changed",
    ].includes(mode);
    if (mode === "lost then held") {
      h.current.canWrite = false;
      await h.refresh();
      assert.equal(shown(unknown), false);
      h.current.canWrite = true;
      await h.refresh();
    } else if (mode === "lost then departed") {
      await click(h.id("nav-overview"));
      await click(h.id("nav-files"));
    } else if (mode === "lost then auth changed") {
      h.current.identityVersion++;
      await h.refresh();
      assert.equal(shown(unknown), false);
    } else if (mode === "lost then refreshed") {
      await h.refresh();
      assert.equal(shown(unknown), true);
    } else if (mode === "owner") {
      h.current.ownerStamp = "d".repeat(64);
      await h.refresh();
      assert.equal(shown(unknown), false);
    }
    await toggle();
    await flush();
    const observe = interrupted && !departed;
    const mismatch = mode === "different" || mode === "lost then mismatch";
    const unchanged = stillUnchanged();
    const found = restore
      ? "已核对目录记录：原文件现位于此目录。"
      : "已核对目录记录：原文件现位于回收站。";
    assert.deepEqual(reads, [...before, observe ? folder.id : "root"]);
    assert.equal(
      shown(found),
      observe && !mismatch && !unchanged && mode !== "lost then replaced",
    );
    assert.equal(
      shown("当前目录记录与预期不符，无法确认原操作。未重复提交。"),
      mismatch,
    );
    assert.equal(writes, mode === "queued" ? 0 : 1);
    if (unchanged) {
      assert.equal(shown(unknown), true);
      const restoreControl = h.id("owned-folder-restore-file-" + item.id);
      assert.equal(restoreControl.props.disabled, true);
      await restoreControl.props.onClick();
      await flush();
      assert.equal(
        h.nodes().some((n) => n.props.id === "owned-folder-trash-confirm"),
        false,
      );
      assert.deepEqual(reads, [...before, folder.id]);
      assert.equal(writes, 1);

      exposeLateCommit = true;
      await click(h.button("刷新目录"));
      await flush();
      assert.deepEqual(reads, [...before, folder.id, folder.id]);
      assert.equal(shown(unknown), false);
      assert.equal(shown(found), true);
      assert.equal(writes, 1);
    }
  });
}

for (const mode of [
  "original",
  "changed",
  "owner",
  "unsubmitted",
  "sync throw",
  "outstanding",
  "catalog",
]) {
  test("DAV inspection after a native folder operation: " + mode, async (t) => {
    const sources = ["a", "b"].map((c) => ({
      id: "dav-" + c.repeat(32),
      collection: "https://" + c + ".example/",
      caSha256: c.repeat(64),
      privateLan: false,
    }));
    const ref = "1".repeat(64);
    const requests: string[] = [];
    const native = deferred(),
      late = deferred();
    let revision = 1;
    const json = (data: unknown, status = 200) => {
      const body = JSON.stringify(data);
      return new Response(body, {
        status,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(body)),
        },
      });
    };
    let issued = 0;
    const h = setup(
      t,
      (path, body) => {
        if (path === "/api/files/folders?parent=root")
          return {
            version: 2,
            generation: 2,
            current: { id: "root", name: "root", parent: "", revision: 2 },
            children: [],
          };
        if (path === "/api/files/folders/create") return native.promise;
        if (!path.startsWith("/api/files/dav-source/")) return;
        const route = path.slice("/api/files/dav-source/".length);
        requests.push(route);
        if (route === "sync") return json({ ready: true });
        if (route === "registry/catalog")
          return json({
            active: sources[0]!.id,
            editable: true,
            revision,
            sources,
          });
        if (route === "sync/preview")
          return json({
            id: String(++issued).repeat(48),
            observation: ref,
            plan: {
              digest: "c".repeat(64),
              subdirectories: 0,
              occupied: [],
              missing: [
                { name: "invoice.txt", directory: false, etag: '"q4"' },
              ],
            },
          });
        if (route === "sync/apply")
          return mode === "outstanding"
            ? late.promise
            : Promise.reject(Error("lost original"));
        assert.equal(route, "sync/inspect");
        assert.deepEqual(body, { observation: ref });
        if (mode === "changed") return json({}, 412);
        return json({
          observation: ref,
          checks: [
            {
              name: "invoice.txt",
              toSource: false,
              bytes: 3,
              sha256: "c".repeat(64),
              state: "bytesMatch",
            },
          ],
        });
      },
      [
        "./FileBrowserDAVPane.vue",
        "./DAVSyncPanel.vue",
        "./OwnedFoldersPane.vue",
      ],
    );
    const node = (id: string) =>
      h.nodes().find((n) => n.props["data-testid"] === "dav-sync-" + id);
    const rendered = () =>
      h
        .nodes()
        .map((n) => n.text ?? "")
        .join(" ");
    await flush();
    await click(h.id("nav-files"));
    await click(h.id("owned-folders-toggle"));
    await click(node("open")!);
    node("source-folder")!.props["onUpdate:modelValue"]("archive/Q4");
    await flush();
    await click(node("preview")!);
    let old = node("apply")!.props.onClick;
    let sent: Promise<unknown> | undefined;
    if (mode === "sync throw") {
      const current = globalThis.fetch;
      globalThis.fetch = (url, init) => {
        if (String(url).endsWith("/sync/apply")) throw Error("before send");
        return current(url, init);
      };
      await click(node("apply")!);
      globalThis.fetch = current;
    } else if (mode === "outstanding") {
      sent = click(node("apply")!);
      await flush();
      assert.equal(requests.at(-1), "sync/apply");
    } else if (mode !== "unsubmitted") {
      await click(node("apply")!);
      assert.ok(node("inspect"));
      node("source-folder")!.props["onUpdate:modelValue"]("next");
      await flush();
      await click(node("preview")!);
      old = node("apply")!.props.onClick;
    }
    const before = requests.slice();
    await set(h.id("owned-folder-name"), "Invoices");
    const waiting = h
      .id("owned-folder-form")
      .props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(h.componentView("DAVSyncPanel.vue").props.blocked, true);
    assert.equal(node("inspect"), undefined);
    assert.doesNotMatch(rendered(), /archive\/Q4/);
    native.resolve(
      json(
        {
          id: "d-" + "2".repeat(32),
          parent: "root",
          name: "Invoices",
          revision: 1,
        },
        201,
      ),
    );
    await waiting;
    await flush();
    if (mode === "owner") {
      h.current.ownerStamp = "d".repeat(64);
      await h.refresh();
    }
    if (sent) {
      late.reject(Error("retired wait"));
      await sent;
      await flush();
    }
    await old();
    await flush();
    assert.deepEqual(requests, before);
    assert.equal(node("apply"), undefined);
    if (mode === "owner" || mode === "unsubmitted" || mode === "sync throw") {
      assert.equal(node("inspect"), undefined);
      return;
    }
    assert.ok(node("inspect"), "original readback remains available");
    assert.match(rendered(), /archive\/Q4/);
    if (mode === "catalog") {
      revision++;
      await click(node("open")!);
      assert.equal(node("inspect"), undefined);
      assert.deepEqual(requests, [...before, "sync", "registry/catalog"]);
      return;
    }
    await click(node("inspect")!);
    assert.deepEqual(requests, [...before, "sync/inspect"]);
    assert.equal(/与原复制内容一致/.test(rendered()), mode !== "changed");
    assert.match(rendered(), /结果未完全确认/);
  });
}

for (const mode of [
  "queued",
  "sync",
  "refused",
  "busy",
  "conflict",
  "gateway",
  "invalid",
  "uncertain",
  "lost",
  "same name",
  "owner",
  "ack",
]) {
  test("trash refresh requires dispatch: " + mode, async (t) => {
    const restore = ["sync", "refused", "gateway", "same name"].includes(mode);
    const item = {
      id: "f-" + "1".repeat(32),
      name: "report.txt",
      bytes: 3,
      sha256: "b".repeat(64),
      revision: 2,
      trashed: restore,
    };
    const changed = { ...item, revision: 3, trashed: !restore };
    const action =
      "/api/files/folders/" + (restore ? "restore-file" : "trash-file");
    let reads = 0,
      writes = 0,
      queued = false;
    const h = setup(
      t,
      (path) => {
        if (path === "/api/files/folders?parent=root") {
          // Another page can make exactly the same change after a refusal.
          const delta = reads++ ? 1 : 0;
          const row = !delta
            ? item
            : mode === "same name"
              ? { ...changed, id: "f-" + "4".repeat(32) }
              : changed;
          return Response.json(
            {
              version: 3 + delta,
              generation: 4 + delta,
              current: {
                id: "root",
                name: "root",
                parent: "",
                revision: 2 + delta,
              },
              children: [],
              ...(row.trashed ? { trash: [row] } : { items: [row] }),
            },
            { headers: { "X-Happy-Folder-Observation": "a".repeat(64) } },
          );
        }
        if (path === action) {
          writes++;
          if (mode === "ack") return changed;
          if (mode === "invalid") return { ...changed, revision: 1 };
          if (["lost", "owner", "same name"].includes(mode))
            return Promise.reject(Error("lost"));
          const code =
            mode === "conflict"
              ? "files_conflict"
              : mode === "busy"
                ? "files_busy"
                : mode === "uncertain"
                  ? "files_storage_uncertain"
                  : "files_forbidden";
          return new Response(JSON.stringify({ code }), {
            status:
              mode === "refused"
                ? 403
                : mode === "conflict"
                  ? 409
                  : mode === "busy"
                    ? 429
                    : mode === "uncertain"
                      ? 503
                      : 502,
            headers: { "Content-Type": "application/json" },
          });
        }
      },
      ["./OwnedFoldersPane.vue"],
      () => (queued ? Promise.reject(Error("queue closed")) : undefined),
    );
    const shown = (text: string) =>
      h.nodes().some((n) => n.props.role === "status" && n.text === text);
    await flush();
    await click(h.id("nav-files"));
    await click(h.id("owned-folders-toggle"));
    await click(
      h.id(
        (restore ? "owned-folder-restore-file-" : "owned-folder-trash-file-") +
          item.id,
      ),
    );
    queued = mode === "queued";
    if (mode === "sync") {
      const send = globalThis.fetch;
      globalThis.fetch = (url, init) => {
        if (String(url) === action) throw new TypeError("not started");
        return send(url, init);
      };
    }
    const confirm = h.id("owned-folder-trash-confirm").props.onSubmit;
    await confirm({ preventDefault() {} });
    await flush();
    queued = false;
    const expected = mode === "queued" || mode === "sync" ? 0 : 1;
    assert.equal(writes, expected);
    assert.equal(reads, mode === "ack" ? 2 : 1);
    const refused = expected === 0 || mode === "refused" || mode === "busy";
    const stopped = shown("本次更改未执行。请刷新目录后重新核对。");
    if (mode === "owner") {
      h.current.ownerStamp = "e".repeat(64);
      await h.refresh();
      await click(h.id("owned-folders-toggle"));
    } else if (mode !== "ack") await click(h.button("刷新目录"));
    await flush();
    assert.equal(reads, 2);
    assert.equal(
      shown(
        restore
          ? "已核对目录记录：原文件现位于此目录。"
          : "已核对目录记录：原文件现位于回收站。",
      ),
      ["gateway", "invalid", "uncertain", "lost"].includes(mode),
    );
    assert.equal(
      shown("当前目录记录与预期不符，无法确认原操作。未重复提交。"),
      mode === "same name",
    );
    assert.equal(stopped, refused);
    if (mode === "ack") assert.ok(shown("文件已移入回收站。"));
    await confirm({ preventDefault() {} });
    await flush();
    assert.equal(writes, expected);
    assert.equal(reads, 2);
  });
}

for (const mode of [
  "initial",
  "range",
  "forbidden",
  "409",
  "403",
  "not-json",
  "redirect",
  "other-origin",
  "cacheable",
  "wrong path",
  "malformed",
  "network",
  "old visit",
  "changed owner",
]) {
  test(
    "owner folder download retires only the exact expired session: " + mode,
    async (t) => {
      const origin = "https://management.test";
      const prior = Object.getOwnPropertyDescriptor(globalThis, "location");
      Object.defineProperty(globalThis, "location", {
        value: new URL(origin),
        configurable: true,
      });
      t.after(() => {
        if (prior) Object.defineProperty(globalThis, "location", prior);
        else Reflect.deleteProperty(globalThis, "location");
      });
      const item = {
        id: "f-" + "a".repeat(32),
        name: "original.bin",
        bytes: 3,
        sha256: "b".repeat(64),
        revision: 1,
        trashed: false,
      };
      const url = "/api/files/folders/download";
      const requests: string[] = [];
      const delayed = deferred<void>();
      const late = mode === "old visit" || mode === "changed owner";
      const h = setup(
        t,
        (path, _body, init) => {
          if (path === "/api/files/folders?parent=root")
            return {
              version: 4,
              generation: 5,
              children: [],
              items: [item],
              current: { id: "root", name: "root", parent: "", revision: 3 },
            };
          if (path !== url && path !== url + "-range") return;
          requests.push(path);
          assert.equal(init.mode, "same-origin");
          assert.equal(init.redirect, "error");
          if (mode === "range" && path === url)
            return new Response(new Uint8Array([1]), {
              headers: {
                "Content-Type": "application/octet-stream",
                "Content-Length": "3",
                "Content-Disposition": "attachment",
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "X-Happy-Folder-Validator": '"' + "a".repeat(64) + '"',
              },
            });
          if (mode === "network")
            throw Object.assign(new TypeError("unauthorized"), {
              code: "unauthorized",
              status: 401,
            });
          const raw =
            mode === "malformed"
              ? '{"code":"unauthorized","code":"unauthorized"}'
              : JSON.stringify({
                  code:
                    mode === "forbidden" ? "files_forbidden" : "unauthorized",
                });
          const reply = new Response(raw, {
            status:
              mode === "403" || mode === "forbidden"
                ? 403
                : mode === "409"
                  ? 409
                  : 401,
            headers: {
              "Content-Type":
                mode === "not-json" ? "text/plain" : "application/json",
              "Content-Length": String(raw.length),
              "Cache-Control": mode === "cacheable" ? "public" : "no-store",
              "X-Content-Type-Options": "nosniff",
              "Referrer-Policy": "no-referrer",
              "Content-Security-Policy": "default-src 'none'; sandbox",
            },
          });
          Object.defineProperties(reply, {
            url: {
              value:
                (mode === "other-origin" ? "https://else.test" : origin) +
                (mode === "wrong path" ? url + "-range" : path),
            },
            type: { value: "basic" },
            redirected: { value: mode === "redirect" },
          });
          return late ? delayed.promise.then(() => reply) : reply;
        },
        ["./OwnedFoldersPane.vue"],
      );
      await flush();
      await click(h.id("nav-files"));
      await click(h.id("owned-folders-toggle"));
      const start = "owned-folder-download-" + item.id;
      const pending = click(h.id(start));
      await flush();
      if (late) {
        assert.deepEqual(requests, [url]);
        if (mode === "old visit") {
          await click(h.id("nav-overview"));
          await click(h.id("nav-files"));
        } else {
          h.current.ownerStamp = "e".repeat(64);
          await h.refresh();
        }
        await click(h.id("owned-folders-toggle"));
        delayed.resolve();
      }
      await pending;
      await flush();
      assert.deepEqual(
        requests,
        mode === "range" ? [url, url + "-range"] : [url],
      );
      const active = mode !== "initial" && mode !== "range";
      const has = (id: string) => h.nodes().some((n) => n.props.id === id);
      assert.equal(has("owned-folder-save"), false);
      assert.equal(has(start), active);
      assert.equal(has("owned-folders-toggle"), active);
      assert.equal(has("login-username"), !active);
    },
  );
}

for (const mode of [
  "exact",
  "large",
  "expired",
  "changed owner",
  "new session",
  "reopened",
  "version",
  "generation",
  "destination",
  "profile",
  "revision",
  "namesake",
  "different hash",
  "large different hash",
  "lost",
  "invalid",
  "denied",
]) {
  test(
    "confirmed original move after a failed destination read: " + mode,
    async (t) => {
      const from = "d-" + "1".repeat(32),
        to = "d-" + "2".repeat(32);
      const file = {
        id: "f-" + "a".repeat(32),
        name: "record.wav",
        revision: 1,
        bytes: mode.startsWith("large") ? 16777220 : 1,
        sha256: "a".repeat(64),
        trashed: false,
      };
      const moved = { ...file, revision: 2 };
      let writes = 0,
        reads = 0;
      const h = setup(
        t,
        (path, _, init) => {
          const source = {
            id: from,
            name: "Source",
            revision: 2 + writes,
            parent: "root",
          };
          const destination = {
            id: to,
            name: "Target",
            revision: 1 + writes + (writes && mode === "destination" ? 1 : 0),
            parent: "root",
          };
          const state = {
            version: 4 + writes + (writes && mode === "version" ? 1 : 0),
            generation: 5 + writes + (writes && mode === "generation" ? 1 : 0),
            children: [],
          };
          if (path === "/api/files/folders?parent=root")
            return observedMoveListing(
              {
                ...state,
                current: { id: "root", name: "root", parent: "", revision: 3 },
                children: [source, destination],
              },
              init,
            );
          if (path === "/api/files/folders?parent=" + from)
            return observedMoveListing(
              {
                ...state,
                current: source,
                mountedMedia: "mounted-media-v1",
                items: writes ? [] : [file],
              },
              init,
            );
          if (path === "/api/files/folders/move-file") {
            assert.equal(init.method, "POST");
            writes++;
            if (mode === "lost") throw new TypeError("no response");
            return mode === "invalid" ? file : moved;
          }
          if (path === "/api/files/folders?parent=" + to) {
            if (
              writes &&
              ++reads === 1 &&
              mode !== "lost" &&
              mode !== "invalid"
            ) {
              const denied = mode === "denied";
              return new Response(
                JSON.stringify({
                  code: denied
                    ? "files_forbidden"
                    : "files_storage_unavailable",
                }),
                {
                  status: denied ? 403 : 503,
                  headers: {
                    "Content-Type": "application/json",
                    "Cache-Control": "no-store",
                  },
                },
              );
            }
            return observedMoveListing(
              {
                ...state,
                current: destination,
                ...(writes && mode === "profile"
                  ? {}
                  : { mountedMedia: "mounted-media-v1" }),
                items: writes
                  ? [
                      {
                        ...moved,
                        ...(mode === "namesake"
                          ? { id: "f-" + "d".repeat(32) }
                          : {}),
                        ...(mode === "revision" ? { revision: 3 } : {}),
                        ...(mode.endsWith("different hash")
                          ? { sha256: "c".repeat(64) }
                          : {}),
                      },
                    ]
                  : [],
              },
              init,
            );
          }
        },
        ["./OwnedFoldersPane.vue"],
      );
      const receipt = () =>
        h.nodes().some((n) => n.text === "已收到原文件移动的成功回执。");
      const open = async () => {
        await click(h.id("owned-folders-toggle"));
        await click(h.button("Target"));
      };
      await flush();
      await click(h.id("nav-files"));
      await click(h.id("owned-folders-toggle"));
      await click(h.button("Source"));
      await click(h.id("owned-folder-move-file-" + file.id));
      await click(h.button("上一级"));
      await click(h.button("Target"));
      await click(h.id("owned-folder-review"));
      await click(h.id("owned-folder-confirm"));
      const before = mode === "lost" || mode === "invalid" ? 0 : 1;
      assert.equal(reads, before);
      assert.equal(writes, 1);
      assert.equal(receipt(), false);
      const now = Date.now;
      try {
        if (mode === "expired") Date.now = () => now() + 61000;
        if (mode === "changed owner") {
          h.current.ownerStamp = "d".repeat(64);
          await h.refresh();
          await open();
        } else if (mode === "new session") {
          await click(h.id("account-expiry"));
          h.current.sessionStamp = "c".repeat(64);
          await h.login();
          await click(h.id("nav-files"));
          await open();
        } else if (mode === "reopened") {
          await click(h.id("owned-folders-toggle"));
          await open();
        } else await click(h.button("刷新目录"));
      } finally {
        Date.now = now;
      }
      assert.equal(reads, before + 1);
      assert.equal(writes, 1);
      assert.equal(receipt(), mode === "exact" || mode === "large");
      const confirmationUncertain = () =>
        h
          .nodes()
          .some(
            (n) =>
              n.text === "无法确认移动结果。请先刷新，核对原目录和目标目录。",
          );
      assert.equal(
        confirmationUncertain(),
        [
          "version",
          "generation",
          "destination",
          "profile",
          "revision",
          "namesake",
          "different hash",
          "large different hash",
        ].includes(mode),
      );
      await click(h.button("刷新目录"));
      assert.equal(receipt(), false);
      assert.equal(writes, 1);
    },
  );
}

for (const delay of [
  "fresh",
  "wall",
  "monotonic",
  "closed",
  "owner",
  "role",
  "lost after dispatch",
]) {
  test("mounted rename rechecks the queued approval: " + delay, async (t) => {
    const id = "d-" + "d".repeat(32);
    const item = {
      id: "f-" + "e".repeat(32),
      name: "field.wav",
      bytes: 16_777_220,
      revision: 1,
      sha256: "a".repeat(64),
      trashed: false,
    };
    const renamed = { ...item, name: "archive.wav", revision: 2 };
    const auth = deferred<void>(),
      reply = deferred<void>();
    let queued = false,
      writes = 0;
    const h = setup(
      t,
      (path, body) => {
        const state = { version: 3 + writes, generation: 4 + writes };
        const folder = {
          id,
          parent: "root",
          name: "Media",
          revision: 2 + writes,
        };
        if (path === "/api/files/folders?parent=root")
          return {
            ...state,
            current: { id: "root", parent: "", name: "root", revision: 2 },
            children: [folder],
          };
        if (path === "/api/files/folders?parent=" + id)
          return {
            ...state,
            current: folder,
            children: [],
            items: [writes ? renamed : item],
            mountedMedia: "mounted-media-v1",
          };
        if (path === "/api/files/folders/rename-file") {
          writes++;
          assert.equal(body.name, renamed.name);
          return delay === "lost after dispatch" ? reply.promise : renamed;
        }
      },
      ["./OwnedFoldersPane.vue"],
      () => (queued ? auth.promise : undefined),
    );
    await flush();
    await click(h.id("nav-files"));
    await click(h.id("owned-folders-toggle"));
    await click(h.button("Media"));
    const prepare = async () => {
      await click(h.id("owned-folder-rename-file-" + item.id));
      await set(h.id("owned-folder-rename-name"), renamed.name);
    };
    const submit = async () => {
      await h
        .id("owned-folder-rename-form")
        .props.onSubmit({ preventDefault() {} });
      await flush();
    };
    await prepare();
    queued = true;
    const pending = submit();
    await flush();
    assert.equal(writes, 0);
    queued = false;
    const now = Date.now,
      mono = performance.now.bind(performance);
    const expired = () =>
      h.nodes().some((n) => n.text === "确认已过期，请重新选择文件。");
    const unknown = () =>
      h
        .nodes()
        .some((n) => n.text === "无法确认重命名结果。请刷新并检查文件后再试。");
    try {
      if (delay === "wall") Date.now = () => now() + 76_000;
      if (delay === "monotonic")
        t.mock.method(performance, "now", () => mono() + 76_000);
      if (delay === "closed") await click(h.id("owned-folders-toggle"));
      if (delay === "role") {
        h.current.canWrite = false;
        await h.refresh();
      }
      if (delay === "owner") {
        h.current.ownerStamp = "d".repeat(64);
        await h.refresh();
      }
      auth.resolve();
      if (delay === "lost after dispatch") {
        await flush();
        assert.equal(writes, 1);
        Date.now = () => now() + 76_000;
        reply.reject(Error("connection lost"));
      }
      await pending;
    } finally {
      Date.now = now;
      t.mock.restoreAll();
    }
    if (delay === "closed" || delay === "owner" || delay === "role") {
      assert.equal(writes, 0);
      return;
    }
    if (delay === "lost after dispatch") {
      assert.equal(writes, 1);
      assert.ok(unknown() && !expired());
      return;
    }
    if (delay !== "fresh") {
      assert.equal(writes, 0, "queued rename must expire before dispatch");
      assert.ok(expired() && !unknown());
      assert.ok(
        !h.nodes().some((n) => n.props.id === "owned-folder-rename-form"),
      );
      await prepare();
      await submit();
    }
    assert.equal(writes, 1);
    assert.ok(h.nodes().some((n) => n.text === "文件已重命名。"));
  });
}

for (const action of ["trash", "restore"]) {
  for (const mode of [
    "fresh",
    "before review read",
    "wall",
    "monotonic",
    "hold clears",
    "owner",
    "close",
    "library changed",
    "rotated lost after dispatch",
    "missing lost after dispatch",
    "rotated ack after dispatch",
    "lost after dispatch",
    "ack after dispatch",
  ]) {
    test(
      "mounted visibility checks at dispatch: " + action + " / " + mode,
      async (t) => {
        const restore = action === "restore";
        const id = "d-" + "7".repeat(32);
        const item = {
          id: "f-" + "8".repeat(32),
          name: "traffic.wav",
          bytes: 16_777_220,
          sha256: "e".repeat(64),
          revision: 2,
          trashed: restore,
        };
        const changed = { ...item, revision: 3, trashed: !restore };
        const auth = deferred<void>(),
          reply = deferred<typeof changed>();
        let queued = false,
          waiting = 0,
          reads = 0,
          writes = 0;
        const h = setup(
          t,
          (path, body) => {
            const state = { version: 4 + writes, generation: 6 + writes };
            const folder = {
              id,
              parent: "root",
              name: "Media",
              revision: 3 + writes,
            };
            if (path === "/api/files/folders?parent=root")
              return {
                ...state,
                current: { id: "root", parent: "", name: "root", revision: 2 },
                children: [folder],
              };
            if (path === "/api/files/folders?parent=" + id) {
              reads++;
              if (reads === 2) queued = true;
              const row = writes ? changed : item;
              return Response.json(
                {
                  ...state,
                  current: folder,
                  children: [],
                  mountedMedia: "mounted-media-v1",
                  ...(row.trashed ? { trash: [row] } : { items: [row] }),
                },
                {
                  headers:
                    reads === 3 && mode.startsWith("missing")
                      ? {}
                      : {
                          "X-Happy-Folder-Observation": ((reads > 1 &&
                            mode === "library changed") ||
                          (reads === 3 && mode.startsWith("rotated"))
                            ? "c"
                            : "b"
                          ).repeat(64),
                        },
                },
              );
            }
            if (path === "/api/files/folders/" + action + "-file") {
              writes++;
              assert.equal(body.fileId, item.id);
              return mode.endsWith("after dispatch") ? reply.promise : changed;
            }
          },
          ["./OwnedFoldersPane.vue"],
          () => {
            if (!queued) return;
            waiting++;
            return auth.promise;
          },
        );
        await flush();
        await click(h.id("nav-files"));
        await click(h.id("owned-folders-toggle"));
        await click(h.button("Media"));
        const select = () =>
          click(h.id("owned-folder-" + action + "-file-" + item.id));
        await select();
        const confirm = h.id("owned-folder-trash-confirm").props.onSubmit;
        const now = Date.now,
          mono = performance.now.bind(performance);
        const shown = (s: string) => h.nodes().some((n) => n.text === s);
        try {
          if (mode === "before review read") Date.now = () => now() + 76_000;
          const pending = confirm({ preventDefault() {} });
          await flush();
          assert.equal(writes, 0);
          queued = false;
          if (mode !== "before review read" && mode !== "library changed")
            assert.equal(waiting, 1);
          if (mode === "wall") Date.now = () => now() + 76_000;
          if (mode === "monotonic")
            t.mock.method(performance, "now", () => mono() + 76_000);
          if (mode === "close") await click(h.id("owned-folders-toggle"));
          if (mode === "owner") {
            h.current.ownerStamp = "e".repeat(64);
            await h.refresh();
          }
          if (mode === "hold clears") {
            for (const pending of [true, false]) {
              h.file().emit("state", {
                pending,
                unknown: false,
                awaiting: false,
                recovery: null,
                dirty: false,
              });
              await flush();
            }
          }
          if (mode.endsWith("after dispatch")) Date.now = () => now() + 74_000;
          auth.resolve();
          if (mode.endsWith("after dispatch")) {
            await flush();
            assert.equal(writes, 1);
            Date.now = () => now() + 76_000;
            if (mode.endsWith("lost after dispatch"))
              reply.reject(Error("lost response"));
            else reply.resolve(changed);
          }
          await pending;
          await flush();
        } finally {
          Date.now = now;
          t.mock.restoreAll();
          auth.resolve();
        }
        const unknown = "无法确认操作结果。请刷新目录查看。";
        if (mode === "fresh" || mode === "ack after dispatch") {
          assert.equal(writes, 1);
          assert.ok(shown(restore ? "文件已恢复。" : "文件已移入回收站。"));
        } else if (mode.startsWith("rotated") || mode.startsWith("missing")) {
          if (mode.endsWith("lost after dispatch"))
            await click(h.button("刷新目录"));
          const found = restore
            ? "已核对目录记录：原文件现位于此目录。"
            : "已核对目录记录：原文件现位于回收站。";
          assert.equal(reads, 3);
          assert.ok(shown(unknown));
          assert.ok(
            !shown(found) &&
              !shown(restore ? "文件已恢复。" : "文件已移入回收站。"),
          );
          // A subsequent GET returns the former grant: the comparison is retired.
          await click(h.button("刷新目录"));
          await confirm({ preventDefault() {} });
          assert.equal(reads, 4);
          assert.equal(writes, 1);
          assert.ok(!shown(found));
        } else if (mode === "lost after dispatch") {
          assert.equal(writes, 1);
          assert.ok(shown(unknown));
          await click(h.button("刷新目录"));
          assert.ok(
            shown(
              restore
                ? "已核对目录记录：原文件现位于此目录。"
                : "已核对目录记录：原文件现位于回收站。",
            ),
          );
          assert.equal(writes, 1);
        } else {
          assert.equal(writes, 0);
          assert.ok(!shown(unknown));
          if (mode === "before review read") assert.equal(reads, 1);
          if (["before review read", "wall", "monotonic"].includes(mode)) {
            assert.ok(shown("确认已过期，请重新选择文件。"));
            await confirm({ preventDefault() {} });
            assert.equal(writes, 0);
          }
          if (mode === "hold clears")
            assert.ok(shown("本次更改未执行。请刷新目录后重新核对。"));
        }
      },
    );
  }
}

for (const mode of [
  "resume",
  "missing",
  "full",
  "zero",
  "lost attach",
  "lost finish",
  "changed owner",
]) {
  test(
    "fresh Files mount resumes only a reselected matching file: " + mode,
    async (t) => {
      const bin = new Uint8Array(524291);
      bin.set([7, 17, 31], 524288);
      const file = new File([bin], "April.bin");
      const sha256 = Buffer.from(
        await crypto.subtle.digest("SHA-256", bin),
      ).toString("hex");
      const id = "6".repeat(32);
      const item = {
        id: "f-" + "a".repeat(32),
        name: file.name,
        revision: 1,
        bytes: file.size,
        sha256,
        trashed: false,
      };
      const actions: string[] = [];
      let stored = false,
        queued = false;
      const auth = deferred<void>();
      const h = setup(
        t,
        (path, body, init) => {
          if (path === "/api/files/folders?parent=root")
            return {
              version: 1 + Number(stored),
              generation: 1 + Number(stored),
              current: {
                id: "root",
                name: "root",
                parent: "",
                revision: 1 + Number(stored),
              },
              children: [],
              items: stored ? [item] : [],
            };
          if (path !== "/api/files/folders/upload-resume") return;
          const encoded = new Headers(init.headers).get(
            "X-Happy-Folder-Resume",
          )!;
          const request = JSON.parse(
            Buffer.from(encoded, "base64url").toString(),
          );
          actions.push(request.action);
          if (request.action === "continue") {
            assert.deepEqual(request, {
              action: "continue",
              id: "",
              offset: 0,
              upload: {
                parent: "root",
                name: file.name,
                parentRevision: 1,
                version: 1,
                generation: 1,
              },
              size: file.size,
              sha256,
            });
            assert.equal(body.size, 0);
            if (mode === "missing")
              return Response.json(
                { code: "files_not_found" },
                { status: 404 },
              );
            if (mode === "lost attach") throw Error("lost");
            return {
              id,
              size: file.size,
              offset:
                mode === "full" ? file.size : mode === "zero" ? 0 : 524288,
            };
          }
          assert.equal(request.id, id);
          if (request.action === "chunk")
            return body.arrayBuffer().then((raw: ArrayBuffer) => {
              assert.equal(request.offset, 524288);
              assert.deepEqual(new Uint8Array(raw), bin.slice(524288));
              return { id, size: file.size, offset: file.size };
            });
          assert.equal(request.action, "finish");
          stored = true;
          if (mode === "lost finish") throw Error("lost");
          return Response.json(
            { id, size: file.size, offset: file.size, item },
            { status: 201 },
          );
        },
        ["./OwnedFoldersPane.vue"],
        () => (queued ? auth.promise : undefined),
      );
      await flush();
      await click(h.id("nav-files"));
      await click(h.id("owned-folders-toggle"));
      await h
        .id("owned-folder-upload-input")
        .props.onChange({ target: { files: [file], value: "fixture" } });
      await flush();
      assert.deepEqual(actions, []);
      queued = mode === "changed owner";
      const pending = click(h.id("owned-folder-continue"));
      if (queued) {
        await flush();
        queued = false;
        h.current.ownerStamp = "d".repeat(64);
        await h.refresh();
        auth.resolve();
      }
      await pending;
      await flush();
      const shown = (x: string) => h.nodes().some((n) => n.text === x);
      if (mode === "changed owner") assert.deepEqual(actions, []);
      else if (mode === "resume" || mode === "lost finish") {
        assert.deepEqual(actions, ["continue", "chunk", "finish"]);
        if (mode === "resume") assert.ok(shown(item.name));
        else {
          assert.ok(shown("无法确认上传结果。请先刷新并检查此目录。"));
          await click(h.button("刷新目录"));
          assert.deepEqual(actions, ["continue", "chunk", "finish"]);
        }
      } else {
        assert.deepEqual(actions, ["continue"]);
        if (mode === "missing")
          assert.ok(shown("未找到匹配的未完成上传。未开始新上传。"));
        else assert.ok(shown("无法确认上传结果。请先刷新并检查此目录。"));
      }
    },
  );
}

for (const mode of [
  "same",
  "digest",
  "replacement",
  "revision",
  "rotated",
  "generation",
  "missing",
  "duplicate",
  "absent",
  "owner",
  "late",
  "oversize",
]) {
  test(
    "mounted media current catalog comparison never uploads: " + mode,
    async (t) => {
      const folder = {
        id: "d-" + "1".repeat(32),
        name: "Audio",
        parent: "root",
        revision: 4,
      };
      const size = 16 * 1024 * 1024 + 1;
      const file = new File([new Uint8Array(size)], "clip.wav");
      const known =
        "1003b1b5dc078189799a1216ce0f9fbcebb94e8b6b83c58c4b03345f07f94ced";
      const wait = deferred(),
        started = deferred();
      let reads = 0,
        hashes = 0;
      const read = file.arrayBuffer.bind(file);
      file.arrayBuffer = async () => {
        hashes++;
        if (mode === "owner") {
          started.resolve();
          await wait.promise;
        }
        return read();
      };
      if (mode === "oversize")
        Object.defineProperty(file, "size", { value: 32 * 1024 * 1024 + 1 });
      const h = setup(
        t,
        (path, body, init) => {
          if (path === "/api/files/folders?parent=root")
            return {
              version: 5,
              generation: 7,
              current: { id: "root", name: "root", parent: "", revision: 2 },
              children: [folder],
            };
          if (path !== "/api/files/folders?parent=" + folder.id) return;
          assert.equal(init.method, "GET");
          assert.equal(body, undefined);
          const fresh = ++reads > 1;
          const row = {
            id: "f-" + (fresh && mode === "replacement" ? "4" : "3").repeat(32),
            revision: fresh && mode === "revision" ? 2 : 1,
            name: file.name,
            bytes: size,
            trashed: false,
            sha256: mode === "digest" ? "6".repeat(64) : known,
          };
          const response = Response.json(
            {
              current: folder,
              children: [],
              version: 5,
              generation: fresh && mode === "generation" ? 8 : 7,
              mountedMedia: "mounted-media-v1",
              items:
                mode === "absent"
                  ? []
                  : mode === "duplicate"
                    ? [row, { ...row, id: "f-" + "7".repeat(32) }]
                    : [row],
            },
            {
              headers:
                fresh && mode === "missing"
                  ? {}
                  : {
                      "X-Happy-Folder-Observation": (fresh && mode === "rotated"
                        ? "8"
                        : "9"
                      ).repeat(64),
                    },
            },
          );
          if (fresh && mode === "late") {
            started.resolve();
            return wait.promise.then(() => response);
          }
          return response;
        },
        ["./OwnedFoldersPane.vue", "./OwnedMountedMediaIntake.vue"],
      );
      await flush();
      await click(h.id("nav-files"));
      await click(h.id("owned-folders-toggle"));
      await click(h.button("Audio"));
      h.id("owned-media-file").props.onChange({
        target: { files: [file], value: "" },
      });
      await flush();
      const check = h.id("owned-media-compare");
      if (mode === "oversize") {
        assert.ok(check.props.disabled);
        await click(check);
        assert.equal(hashes, 0);
        assert.equal(reads, 1);
        return;
      }
      const done = click(check);
      if (mode === "owner" || mode === "late") {
        await started.promise;
        h.current.ownerStamp = "d".repeat(64);
        await h.refresh();
        wait.resolve();
      }
      await done;
      await flush();
      assert.equal(hashes, 1);
      assert.equal(reads, mode === "owner" ? 1 : 2);
      assert.equal(
        h.calls.filter((c) => c.path.includes("media-intake/")).length,
        0,
      );
      assert.ok(!h.nodes().some((n) => n.props.id === "owned-media-confirm"));
      const result = h
        .nodes()
        .find((n) => n.props.id === "owned-media-comparison");
      if (mode === "owner" || mode === "late") assert.equal(result, undefined);
      else {
        assert.equal(
          result?.props["data-result"],
          mode === "same" ? "matches" : "unverified",
        );
        assert.ok(h.id("owned-media-preview").props.disabled);
      }
    },
  );
}

for (const mode of [
  "match",
  "different",
  "rotated",
  "path",
  "revoked",
  "truncated",
  "source",
  "owner",
  "session",
  "leave",
  "alias",
  "reselect",
  "retarget",
  "relogin",
]) {
  test(
    "Files checks a re-entered DAV backup only at its original path: " + mode,
    async (t) => {
      const base = "/api/files/dav-source";
      const source = "dav-" + "3".repeat(32),
        other = "dav-" + "4".repeat(32);
      const record = {
        backupId: "c".repeat(64),
        sourceId: source,
        name: "report.txt",
        folder: ["项目", "原件"],
        etag: '"v1"',
        canRestore: true,
        bytes: 3,
        sha256:
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
      };
      const gate = deferred<void>(),
        started = deferred<void>();
      const calls: string[] = [];
      let reviews = 0;
      let session = "a".repeat(64);
      const json = (value: unknown) => {
        const text = JSON.stringify(value);
        return new Response(text, {
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(Buffer.byteLength(text)),
            "X-Happy-DAV-Source": mode === "source" ? other : source,
          },
        });
      };
      const h = setup(
        t,
        (path, body, init) => {
          if (!path.startsWith(base)) return;
          const headers = new Headers(init.headers);
          assert.equal(headers.get("X-Happy-Session"), session);
          const route = path.slice(base.length);
          calls.push(route);
          if (route === "") {
            assert.equal(init.method, "GET");
            return json([]);
          }
          assert.equal(init.method, "POST");
          if (route === "/write/recovery") {
            assert.equal(headers.get("X-Happy-Owner"), "b".repeat(64));
            assert.deepEqual(body, {
              backupId: record.backupId,
              download: false,
            });
            const fresh = ++reviews === 2;
            if (fresh && mode === "path")
              return json({ ...record, folder: ["别处"] });
            if (fresh && mode === "revoked")
              return json({ ...record, canRestore: false });
            if (fresh && ["owner", "session", "retarget"].includes(mode)) {
              started.resolve();
              return gate.promise.then(() => json(record));
            }
            return json(record);
          }
          assert.equal(route, "/download");
          assert.equal(headers.get("X-Happy-DAV-Source"), source);
          assert.deepEqual(body, { name: record.name, folder: record.folder });
          const data = new Response(
            mode === "different" ? "abd" : mode === "truncated" ? "ab" : "abc",
            {
              headers: {
                "Content-Length": "3",
                "Content-Type": "application/octet-stream",
                "X-Happy-DAV-Source": mode === "rotated" ? other : source,
              },
            },
          );
          if (mode === "leave") {
            started.resolve();
            return gate.promise.then(() => data);
          }
          return data;
        },
        ["./FileBrowserDAVPane.vue", "./DAVRecoveryPanel.vue"],
      );
      const node = (id: string) =>
        h.nodes().find((n) => n.props["data-testid"] === "dav-" + id);
      const check = () => node("restore-verify");
      await flush();
      await click(h.id("nav-files"));
      assert.ok(!node("restore-unknown") && !check());
      if (mode === "relogin") {
        await set(node("recovery-id")!, record.backupId);
        session = h.current.sessionStamp = "e".repeat(64);
        await h.refresh();
        assert.equal(node("recovery-id")?.value, "");
        assert.ok(!node("recovery-reviewed") && !check());
        assert.deepEqual(calls, []);
      }
      await click(node("files-refresh")!);
      await set(node("recovery-id")!, record.backupId);
      await click(node("recovery-preview")!);
      assert.deepEqual(calls, ["", "/write/recovery"]);
      assert.ok(node("recovery-reviewed"));
      if (mode === "source") {
        assert.ok(!check());
        return;
      }
      assert.equal(check()?.props.disabled, true);
      await click(check()!);
      assert.equal(reviews, 1);
      await set(node("restore-ack")!, true);
      await set(node("restore-verify-ack")!, true);
      assert.equal(node("restore-confirm")?.props.disabled, true);
      if (mode === "alias" || mode === "reselect") {
        const old = check()!;
        if (mode === "alias")
          await set(node("restore-copy-name")!, "sibling.txt");
        else await set(node("recovery-id")!, "e".repeat(64));
        assert.ok(!check());
        await click(old);
        assert.equal(reviews, 1);
        assert.equal(calls.length, 2);
        return;
      }
      const run = click(check()!);
      if (mode === "retarget") {
        await started.promise;
        await set(node("restore-copy-name")!, "sibling.txt");
        await set(node("restore-copy-name")!, "");
        gate.resolve();
        await run;
        assert.equal(calls.length, 3);
        assert.equal(check()?.props.disabled, true);
        assert.ok(!node("restore-verify-match"));
        return;
      }
      if (["owner", "session", "leave"].includes(mode)) {
        await started.promise;
        if (mode === "leave") await click(h.id("nav-overview"));
        else {
          if (mode === "owner") h.current.ownerStamp = "d".repeat(64);
          else h.current.sessionStamp = "d".repeat(64);
          await h.refresh();
        }
        gate.resolve();
        await run;
        assert.ok(!node("restore-verify-match") && !node("recovery-reviewed"));
        assert.equal(calls.length, mode === "leave" ? 4 : 3);
        return;
      }
      await run;
      assert.deepEqual(calls, [
        "",
        "/write/recovery",
        "/write/recovery",
        ...(["path", "revoked"].includes(mode) ? [] : ["/download"]),
      ]);
      const result =
        mode === "match" || mode === "relogin"
          ? "match"
          : mode === "different"
            ? "different"
            : "unavailable";
      assert.ok(node("restore-verify-" + result));
      assert.ok(!node("restore-unknown") && !node("restore-done"));
      assert.equal(check()?.props.disabled, true);
      assert.equal(node("restore-confirm")?.props.disabled, true);
      await set(node("restore-copy-name")!, "sibling.txt");
      assert.ok(!node("restore-verify-" + result) && !check());
      assert.ok(!calls.includes("/write/recovery/restore"));
    },
  );
}
