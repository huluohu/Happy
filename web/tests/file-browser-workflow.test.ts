/* eslint-disable @typescript-eslint/no-explicit-any -- Mounted Vue synthetic host and adversarial wire contracts. */
import test from "node:test";
import assert from "node:assert/strict";
import { watch } from "vue";
import { harness, flush } from "./auth-static-harness.ts";
import { FileDownloadInterrupted } from "../src/file-browser-model.ts";
import { fileMessages } from "../src/file-browser-locales.ts";
import { locales } from "../src/preferences.ts";
import corpus from "./fixtures/file-browser-contracts.json" with { type: "json" };
const p = () => ({
  ...structuredClone(corpus.digests[0]!.plan),
  expiresAt: new Date(Date.now() + 90000).toISOString(),
});
const snapshot = () => ({
  schema: 1,
  storeId: p().storeId,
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
function setup(
  override?: (path: string, body: any, signal?: AbortSignal) => any,
  uploadOverride?: (id: string) => Promise<never>,
) {
  const calls: any[] = [];
  const transport = {
    async json(path: string, body: any, signal?: AbortSignal) {
      calls.push({ path, body });
      return override?.(path, body, signal) ?? snapshot();
    },
    async upload(id: string) {
      if (uploadOverride) return uploadOverride(id);
      return {
        id,
        name: p().after.name,
        bytes: 0,
        sha256: p().after.sha256,
        status: "ready",
        expiresAt: p().expiresAt,
      };
    },
    async download() {
      return new Blob([]);
    },
  };
  const props: any = {
    active: true,
    mainVersion: 37,
    locale: "en",
    canManage: true,
    initialized: true,
    externallyBlocked: false,
    sessionStamp: "session",
    identityVersion: 7,
    recovery: null,
    transport,
  };
  const host = harness(async () => ({}));
  const mounted = host.mount("FileBrowserView.vue", props);
  return {
    ...host,
    ...mounted,
    get focused() {
      return host.focused;
    },
    calls,
    props: mounted.props,
    vm: mounted.exposed.value,
    unmount: () => mounted.app.unmount(),
    text: () =>
      host
        .nodes()
        .map((n: any) => n.text ?? " ")
        .join(" "),
  };
}
test("mounted native table/filter/empty/no-results, capability and complete six-locale copy", async () => {
  const h = setup();
  await flush();
  assert.ok(h.text().includes(fileMessages.en.empty));
  assert.ok(h.nodes().some((n: any) => n.type === "table"));
  for (const locale of locales) {
    h.props.locale = locale;
    await flush();
    assert.ok(h.text().includes(fileMessages[locale].title));
    assert.deepEqual(
      Object.keys(fileMessages[locale]),
      Object.keys(fileMessages.en),
    );
  }
  h.props.canManage = false;
  await flush();
  assert.ok(h.text().includes(fileMessages.eo.forbidden));
  h.unmount();
});

test("lost staging upload reply can recover the exact original bytes without revisiting upload or publication", async (t) => {
  const { click } = await import("./auth-static-harness.ts");
  const { fileSHA256 } = await import("../src/file-browser-model.ts");
  const selected = new File(["owned"], p().after.name);
  const stage = {
    id: p().stageId,
    name: selected.name,
    bytes: selected.size,
    sha256: null,
    status: "reserved",
    expiresAt: p().expiresAt,
  };
  const recovered = {
    ...stage,
    status: "ready",
    sha256: await fileSHA256(new TextEncoder().encode("owned")),
  };
  let uploads = 0;
  const h = setup(
    async (path) => {
      if (path === "/api/files/stages") return stage;
      if (path === "/api/files/stages/read") return recovered;
      if (path === "/api/files/preview")
        throw new Error("stop after the explicit review request");
      return snapshot();
    },
    async (id) => {
      assert.equal(id, stage.id);
      uploads++;
      throw new Error("lost upload response");
    },
  );
  t.after(() => h.unmount());
  await flush();
  h.id("file-picker").props.onChange({ target: { files: [selected] } });
  await flush();
  const form = h
    .nodes()
    .find((node) => node.type === "form" && node.contains(h.id("file-upload")));
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(uploads, 1);
  assert.equal(h.vm.c.stageRecord.status, "reserved");
  assert.ok(!h.nodes().some((n) => n.props.id === "file-publish"));
  await click(h.id("file-check-stage"));
  assert.equal(h.vm.c.stageRecord.sha256, recovered.sha256);
  assert.equal(uploads, 1);
  assert.deepEqual(h.calls.slice(1), [
    {
      path: "/api/files/stages",
      body: { name: stage.name, bytes: stage.bytes },
    },
    { path: "/api/files/stages/read", body: { stageId: stage.id } },
  ]);
  await click(h.id("file-publish"));
  assert.deepEqual(h.calls.at(-1), {
    path: "/api/files/preview",
    body: { operation: "publish", version: 0, stageId: stage.id },
  });
  assert.equal(uploads, 1);
});

for (const outcome of [
  "reserved",
  "still-uploading",
  "wrong-id",
  "wrong-name",
  "wrong-size",
  "wrong-expiry",
  "wrong-digest",
  "missing",
  "offline",
  "new-session",
  "new-identity",
  "storage-blocked",
]) {
  test(
    "uncertain staged upload does not renew authority or repeat a write: " +
      outcome,
    async (t) => {
      const { click } = await import("./auth-static-harness.ts");
      const { fileSHA256 } = await import("../src/file-browser-model.ts");
      const local = new File(["owned"], p().after.name);
      const stage = {
        id: p().stageId,
        name: local.name,
        bytes: local.size,
        sha256: null,
        status: "reserved",
        expiresAt: p().expiresAt,
      };
      const ready = {
        ...stage,
        status: "ready",
        sha256: await fileSHA256(new TextEncoder().encode("owned")),
      };
      let finish!: () => void;
      let upload = 0;
      const h = setup(
        async (path) => {
          if (path === "/api/files") return snapshot();
          if (path === "/api/files/stages") return stage;
          assert.equal(path, "/api/files/stages/read");
          switch (outcome) {
            case "reserved":
              return stage;
            case "still-uploading":
              return { ...stage, status: "uploading" };
            case "wrong-id":
              return { ...ready, id: "s-" + "e".repeat(32) };
            case "wrong-name":
              return { ...ready, name: "different.txt" };
            case "wrong-size":
              return { ...ready, bytes: ready.bytes + 1 };
            case "wrong-expiry":
              return {
                ...ready,
                expiresAt: new Date(
                  Date.parse(ready.expiresAt) + 1000,
                ).toISOString(),
              };
            case "wrong-digest":
              return { ...ready, sha256: "a".repeat(64) };
            case "missing":
              throw Object.assign(new Error("files_not_found"), {
                code: "files_not_found",
                status: 404,
              });
            case "offline":
              throw Error("status read failed");
            default:
              return new Promise((resolve) => {
                finish = () => resolve(ready);
              });
          }
        },
        async () => {
          upload++;
          throw Error("upload reply lost");
        },
      );
      t.after(() => h.unmount());
      await flush();
      h.vm.c.select(local, stage.name);
      await h.vm.c.stage();
      await flush();
      const oldCheck = h.id("file-check-stage");
      const checking = click(oldCheck);
      await flush();
      if (finish) {
        h.id("file-request-status");
        assert.ok(
          !h.text().includes(fileMessages.en.uploading),
          "read-only stage check must not present an upload in progress",
        );
      }
      if (outcome === "new-session") h.props.sessionStamp = "another-session";
      if (outcome === "new-identity") h.props.identityVersion++;
      if (outcome === "storage-blocked") h.props.externallyBlocked = true;
      await flush();
      finish?.();
      await checking;
      await flush();
      assert.ok(!h.nodes().some((n) => n.props.id === "file-publish"));
      assert.equal(upload, 1);
      assert.deepEqual(
        h.calls.filter((entry) => entry.path !== "/api/files"),
        [
          {
            path: "/api/files/stages",
            body: { name: stage.name, bytes: stage.bytes },
          },
          { path: "/api/files/stages/read", body: { stageId: stage.id } },
        ],
      );
      if (finish) {
        assert.equal(h.vm.c.stageRecord, null);
        await click(oldCheck);
        assert.equal(
          h.calls.filter((entry) => entry.path.endsWith("/read")).length,
          1,
        );
      } else {
        assert.equal(h.vm.c.stageRecord.status, "reserved");
        assert.equal(h.vm.c.stageRecord.sha256, null);
        assert.ok(h.text().includes(fileMessages.en.stageUnconfirmed));
      }
    },
  );
}

test("mounted locale relabel preserves File/name/search/stage/review/recovery IDs", async () => {
  const h = setup((path) => (path.endsWith("/preview") ? p() : undefined));
  await flush();
  const c = h.vm.c;
  const f = new File([], p().after.name);
  c.select(f, p().after.name);
  h.vm.name = p().after.name;
  h.vm.query = "é";
  c.stageRecord = {
    id: p().stageId,
    name: p().after.name,
    bytes: 0,
    sha256: p().after.sha256,
    status: "ready",
    expiresAt: p().expiresAt,
  };
  await c.previewPublish();
  for (const locale of locales) {
    h.props.locale = locale;
    await flush();
    assert.equal(c.selected, f);
    assert.equal(h.vm.name, p().after.name);
    assert.equal(h.vm.query, "é");
    assert.equal(c.stageRecord.id, p().stageId);
    assert.equal(c.plan.id, p().id);
  }
  h.unmount();
});
test("mounted full synthetic initialize/upload/review/approve/list/download/trash/restore lifecycle", async () => {
  const { filePlanDigest } = await import("../src/file-browser-model.ts");
  const { click, set } = await import("./auth-static-harness.ts");
  const { messages } = await import("../src/locales.ts");
  let version = 0;
  let items: any[] = [];
  let current: any;
  const calls: any[] = [];
  const stage = {
    id: p().stageId,
    name: p().after.name,
    bytes: 0,
    sha256: null,
    status: "reserved",
    expiresAt: new Date(Date.now() + 500000).toISOString(),
  };
  const init = {
    id: "6".repeat(48),
    operation: "files.initialize",
    version: 37,
    identityVersion: 7,
    storeId: p().storeId,
    schemaFloor: 19,
    expiresAt: new Date(Date.now() + 90000).toISOString(),
    digest: "7".repeat(64),
  };
  const h = setup(async (path, body) => {
    calls.push({ path, body });
    if (path === "/api/files/initialize/preview") return init;
    if (path === "/api/files/initialize/execute")
      return {
        id: "8".repeat(48),
        planId: init.id,
        actor: "owner",
        operation: init.operation,
        digest: init.digest,
        version: 37,
        status: "succeeded",
        at: "2026-11-09T20:00:00Z",
      };
    if (path === "/api/files") return { ...snapshot(), version, items };
    if (path === "/api/files/stages") return stage;
    if (path === "/api/files/preview") {
      const before =
        body.operation === "publish" ? null : structuredClone(items[0]);
      const after = before
        ? {
            ...before,
            revision: before.revision + 1,
            trashed: body.operation === "trash",
          }
        : p().after;
      current = {
        ...p(),
        operation: body.operation,
        version,
        before,
        after,
        stageId: body.operation === "publish" ? stage.id : null,
      };
      current.digest = await filePlanDigest(current);
      return current;
    }
    if (path === "/api/files/execute") {
      const r = {
        id: "r-" + String(version + 1).repeat(32),
        planId: current.id,
        operation: current.operation,
        storeId: current.storeId,
        identityVersion: 7,
        stageId: current.stageId,
        planDigest: current.digest,
        fileId: current.after.id,
        baseVersion: version,
        resultVersion: version + 1,
        before: current.before,
        after: current.after,
        status: "committed",
        recordedAt: "2026-11-09T20:00:00Z",
      };
      version++;
      items = [current.after];
      return r;
    }
    throw Error(path);
  });
  h.props.initialized = false;
  await flush();
  await click(h.id("file-initialize"));
  assert.equal(calls.at(-1).body.version, 37);
  const apply = () =>
    h
      .nodes()
      .find((n: any) => n.type === "button" && n.text === messages.en.execute)!;
  // ApprovalReview emits synchronously; its async execute/crypto/readback is
  // not the return value of the button's event handler. Observe real completion.
  const awaitMutationReadback = async (expectedVersion: number) => {
    const deadline = Date.now() + 2000;
    while (
      (h.vm.c.pending ||
        h.vm.c.unknown ||
        h.vm.c.snapshot?.version !== expectedVersion) &&
      Date.now() < deadline
    ) {
      await flush();
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
    assert.equal(h.vm.c.pending, false, "mutation must finish before deadline");
    assert.equal(h.vm.c.unknown, false, "mutation must have a verified result");
    assert.equal(
      h.vm.c.snapshot?.version,
      expectedVersion,
      "exact committed readback",
    );
  };
  await click(apply());
  assert.equal(h.vm.c.initialized, false);
  h.props.initialized = true;
  await flush();
  h.props.transport.upload = async () => ({
    ...stage,
    status: "ready",
    sha256: p().after.sha256,
  });
  const selected = new File([], stage.name, { type: "text/html" });
  await h.id("file-picker").props.onChange({ target: { files: [selected] } });
  await set(h.id("file-name"), stage.name);
  await h
    .nodes()
    .find((n: any) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(h.vm.c.stageRecord.status, "ready");
  await click(h.id("file-publish"));
  assert.ok(h.nodes().some((n: any) => n.props.id === "file-review"));
  await click(apply());
  await awaitMutationReadback(1);
  assert.equal(version, 1);
  assert.equal(h.vm.c.snapshot.items[0].sha256, p().after.sha256);
  let downloaded = 0;
  const oldDoc = globalThis.document,
    create = URL.createObjectURL,
    revoke = URL.revokeObjectURL;
  globalThis.document = {
    createElement: () => ({
      click() {
        downloaded++;
      },
    }),
  } as any;
  URL.createObjectURL = () => "blob:synthetic";
  URL.revokeObjectURL = () => {};
  try {
    await click(
      h
        .nodes()
        .find(
          (n: any) =>
            n.type === "button" && n.text === fileMessages.en.download,
        )!,
    );
    assert.equal(downloaded, 1);
  } finally {
    globalThis.document = oldDoc;
    URL.createObjectURL = create;
    URL.revokeObjectURL = revoke;
  }
  await click(h.id("file-action-" + items[0].id));
  assert.ok(h.text().includes(fileMessages.en.retained));
  await click(apply());
  await awaitMutationReadback(2);
  assert.equal(items[0].trashed, true);
  await set(h.id("file-filter"), "trash");
  await click(h.id("file-action-" + items[0].id));
  await click(apply());
  await awaitMutationReadback(3);
  assert.equal(items[0].trashed, false);
  assert.equal(version, 3);
  assert.ok(!JSON.stringify(h.vm.c.recovery).includes("name"));
  assert.deepEqual(h.storage, []);
  h.unmount();
});
test("mounted main-version invalidation, name-only dirty, IME guard and uninitialized cancel control", async () => {
  let resolve!: (v: any) => void;
  const h = setup((path) =>
    path.endsWith("initialize/preview")
      ? new Promise((r) => (resolve = r))
      : undefined,
  );
  h.props.initialized = false;
  await flush();
  const loading = h.vm.c.initializePreview(37);
  await flush();
  assert.ok(
    h.nodes().some((n: any) => n.props.id === "file-cancel"),
    "cancel stays reachable during init preview",
  );
  h.props.mainVersion = 39;
  resolve({
    id: "6".repeat(48),
    operation: "files.initialize",
    version: 37,
    identityVersion: 7,
    storeId: p().storeId,
    schemaFloor: 19,
    expiresAt: new Date(Date.now() + 90000).toISOString(),
    digest: "7".repeat(64),
  });
  await loading;
  assert.equal(h.vm.c.initPlan, null);
  h.props.initialized = true;
  await flush();
  h.vm.name = "unselected-draft";
  await flush();
  assert.equal(h.vm.c.dirty, true);
  h.unmount();
});
test("mounted coherent owner/session/recovery switch clears prior IDs and ignores delayed response", async () => {
  let resolve!: (v: any) => void;
  let delayed = false;
  const h = setup((path) =>
    delayed && path === "/api/files"
      ? new Promise((r) => (resolve = r))
      : snapshot(),
  );
  await flush();
  const originalRecovery = {
    kind: "mutation",
    storeId: p().storeId,
    planId: p().id,
    operation: "publish",
    planDigest: p().digest,
    fileId: p().after.id,
    baseVersion: 0,
    expectedRevision: 1,
    bytes: 0,
    sha256: p().after.sha256,
  };
  h.props.recovery = originalRecovery;
  await flush();
  assert.equal(h.vm.c.unknown, true);
  delayed = true;
  const loading = h.vm.c.load();
  await Promise.resolve();
  h.props.sessionStamp = "different-owner-session";
  h.props.identityVersion = 8;
  h.props.recovery = null;
  await flush();
  assert.equal(h.vm.c.recovery, null);
  assert.equal(h.vm.c.unknown, false);
  assert.equal(h.vm.c.snapshot, null);
  assert.equal(h.vm.c.selected, null);
  assert.equal(h.vm.name, "");
  resolve({ ...snapshot(), items: [p().after] });
  await loading;
  assert.equal(h.vm.c.snapshot, null);
  assert.ok(!h.text().includes(p().after.name));
  h.unmount();
});
test("mounted no-results, history-full, offline, blocked and search IME/clear preserve draft", async () => {
  const { set, click } = await import("./auth-static-harness.ts");
  let result: any = { ...snapshot(), items: [p().after] };
  const h = setup(() => {
    if (result instanceof Error) throw result;
    return result;
  });
  await flush();
  await set(h.id("file-search"), "no-match");
  assert.ok(h.text().includes(fileMessages.en.noMatches));
  await click(h.id("file-search-clear"));
  assert.equal(h.vm.query, "");
  assert.equal(h.focused, "file-search");
  h.vm.name = "draft.txt";
  await flush();
  result = Object.assign(Error("full"), { code: "files_capacity" });
  await h.vm.c.load();
  await flush();
  assert.ok(h.text().includes(fileMessages.en.files_capacity));
  assert.equal(h.vm.name, "draft.txt");
  result = Error("offline");
  await h.vm.c.load();
  await flush();
  assert.ok(h.text().includes(fileMessages.en.offline));
  result = { ...snapshot(), blocked: true, observation: "last_verified" };
  await h.vm.c.load();
  await flush();
  assert.ok(h.text().includes(fileMessages.en.lastVerified));
  assert.equal(h.vm.c.locked, true);
  h.unmount();
});
test("24 locale/theme attribute combinations preserve pending original receipt evidence only", async () => {
  const { themes } = await import("../src/preferences.ts");
  const h = setup((path) =>
    path.endsWith("preview")
      ? p()
      : path.endsWith("execute")
        ? Promise.reject(Error("lost"))
        : undefined,
  );
  await flush();
  const c = h.vm.c;
  const selected = new File([], p().after.name);
  c.select(selected, selected.name);
  h.vm.name = selected.name;
  h.vm.query = "é";
  c.stageRecord = {
    id: p().stageId,
    name: p().after.name,
    bytes: 0,
    sha256: p().after.sha256,
    status: "ready",
    expiresAt: new Date(Date.now() + 500000).toISOString(),
  };
  await c.previewPublish();
  await c.approve();
  const recovery = JSON.stringify(c.recovery);
  const count = h.calls.length;
  let combinations = 0;
  for (const locale of locales)
    for (const theme of themes) {
      h.props.locale = locale;
      h.props["data-theme"] = theme;
      await flush();
      const root = h
        .nodes()
        .find((n: any) => n.props["aria-labelledby"] === "file-title")!;
      assert.equal(root.props.lang, locale);
      assert.equal(root.props["data-theme"], theme);
      assert.equal(c.selected, selected);
      assert.equal(h.vm.name, selected.name);
      assert.equal(h.vm.query, "é");
      assert.equal(JSON.stringify(c.recovery), recovery);
      assert.equal(c.plan, null);
      assert.equal(c.unknown, true);
      combinations++;
    }
  assert.equal(combinations, 24);
  assert.equal(h.calls.length, count);
  h.unmount();
});
test("mounted composition holds local search/upload; invalid name focuses field and cancel review restores enabled fallback", async () => {
  const { set, click } = await import("./auth-static-harness.ts");
  const { messages } = await import("../src/locales.ts");
  const h = setup((path) =>
    path.endsWith("preview")
      ? p()
      : path.endsWith("cancel")
        ? { cancelled: true }
        : { ...snapshot(), items: [p().after] },
  );
  await flush();
  const search = h.id("file-search");
  search.props.onCompositionstart();
  await set(search, "no-match");
  assert.ok(!h.text().includes(fileMessages.en.noMatches));
  search.props.onCompositionend();
  await flush();
  assert.ok(h.text().includes(fileMessages.en.noMatches));
  await click(h.id("file-search-clear"));
  const chosen = new File([], "NUL.txt");
  await h.id("file-picker").props.onChange({ target: { files: [chosen] } });
  const form = h.nodes().find((n: any) => n.type === "form")!;
  form.props.onCompositionstart();
  const before = h.calls.length;
  await form.props.onSubmit({ preventDefault() {} });
  assert.equal(h.calls.length, before);
  form.props.onCompositionend();
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(h.focused, "file-name");
  await set(h.id("file-name"), p().after.name);
  h.vm.c.stageRecord = {
    id: p().stageId,
    name: p().after.name,
    bytes: 0,
    sha256: p().after.sha256,
    status: "ready",
    expiresAt: new Date(Date.now() + 500000).toISOString(),
  };
  await flush();
  await click(h.id("file-publish"));
  h.id("file-review").focus();
  await click(
    h
      .nodes()
      .find((n: any) => n.type === "button" && n.text === messages.en.cancel)!,
  );
  assert.equal(h.focused, "file-upload");
  h.unmount();
});
test("mounted download retry is a visible explicit action and disappears on authority loss", async () => {
  const { click } = await import("./auth-static-harness.ts");
  const h = setup(() => ({ ...snapshot(), items: [p().after] }));
  let attempts = 0;
  let resume: (() => void) | undefined;
  let pending: Promise<void> | undefined;
  h.props.transport.download = async () => {
    attempts++;
    if (attempts > 1)
      await new Promise<void>((resolve) => {
        resume = resolve;
      });
    throw new FileDownloadInterrupted();
  };
  const retry = () =>
    h.nodes().find((n: any) => n.props.id === "file-retry-download");
  try {
    await flush();
    assert.equal(retry(), undefined);
    await click(
      h
        .nodes()
        .find(
          (n: any) =>
            n.type === "button" && n.text === fileMessages.en.download,
        )!,
    );
    assert.equal(attempts, 1);
    assert.ok(retry(), "retry button after download interruption");
    assert.equal(retry()?.text, fileMessages.en.retryDownload);
    assert.equal(
      h.nodes().find((n: any) => n.props.id === "file-retry-download-name")
        ?.text,
      p().after.name,
    );
    retry()!.focus();
    pending = click(retry()!);
    await flush();
    assert.equal(h.focused, "file-request-status");
    resume!();
    await pending;
    assert.equal(h.focused, "file-retry-download");
    assert.equal(attempts, 2);
    assert.ok(retry(), "retry button after download interruption");
    assert.equal(retry()?.text, fileMessages.en.retryDownload);
    pending = click(retry()!);
    await flush();
    h.nodes()
      .find((n: any) => n.props.id === "file-search")!
      .focus();
    resume!();
    await pending;
    assert.equal(h.focused, "file-search", "does not steal newer focus");
    pending = click(retry()!);
    await flush();
    h.props.canManage = false;
    await flush();
    resume!();
    await pending;
    assert.equal(retry(), undefined);
    assert.equal(attempts, 4);
  } finally {
    resume?.();
    await pending;
    h.unmount();
  }
});
test("mounted repeated download clicks report bounded handoff refusal without replacing either earlier URL", async () => {
  const { click } = await import("./auth-static-harness.ts");
  const h = setup(() => ({ ...snapshot(), items: [p().after] }));
  await flush();
  const create = URL.createObjectURL,
    revoke = URL.revokeObjectURL,
    doc = globalThis.document;
  const live = new Set<string>();
  let sequence = 0,
    allocated = 0,
    handedOff = 0;
  URL.createObjectURL = () => {
    const url = "blob:mounted-" + ++sequence;
    live.add(url);
    return url;
  };
  URL.revokeObjectURL = (url) => {
    live.delete(url);
  };
  globalThis.document = {
    createElement: () => ({
      click() {
        handedOff++;
      },
    }),
  } as any;
  h.props.transport.download = async () => {
    allocated++;
    return new Blob([]);
  };
  try {
    for (let i = 0; i < 5; i++)
      await click(
        h
          .nodes()
          .find(
            (n: any) =>
              n.type === "button" && n.text === fileMessages.en.download,
          )!,
      );
    assert.equal(allocated, 2);
    assert.equal(handedOff, 2);
    assert.equal(live.size, 2);
    assert.ok(h.text().includes(fileMessages.en.files_busy));
    h.unmount();
    assert.equal(live.size, 0);
  } finally {
    h.unmount();
    URL.createObjectURL = create;
    URL.revokeObjectURL = revoke;
    globalThis.document = doc;
  }
});
test("mounted invalid initializer mapping keeps original recovery and later genuine receipt remains checkable", async () => {
  const { click } = await import("./auth-static-harness.ts");
  const { messages } = await import("../src/locales.ts");
  const init = {
    id: "6".repeat(48),
    operation: "files.initialize",
    version: 37,
    identityVersion: 7,
    storeId: p().storeId,
    schemaFloor: 19,
    expiresAt: new Date(Date.now() + 90000).toISOString(),
    digest: "7".repeat(64),
  };
  const genuine = {
    id: "8".repeat(48),
    planId: init.id,
    actor: "owner",
    operation: init.operation,
    digest: init.digest,
    version: 37,
    status: "succeeded",
    at: "2026-11-09T20:00:00Z",
  };
  let response: any = {
    ...genuine,
    id: "9".repeat(48),
    at: "2026-11-09T20:00:01Z",
    status: "failed",
    code: "arbitrary",
  };
  const h = setup((path) =>
    path.endsWith("initialize/preview")
      ? init
      : path.endsWith("initialize/execute") ||
          path.endsWith("initialize/receipt")
        ? response
        : snapshot(),
  );
  await flush();
  h.props.initialized = false;
  await flush();
  try {
    await click(h.id("file-initialize"));
    await click(
      h
        .nodes()
        .find(
          (n: any) => n.type === "button" && n.text === messages.en.execute,
        )!,
    );
    assert.equal(h.vm.c.unknown, true);
    assert.equal(h.vm.c.recovery.jobId, null);
    assert.ok(h.text().includes(fileMessages.en.files_invalid));
    assert.ok(h.text().includes(fileMessages.en.unknown));
    response = genuine;
    h.props.mainVersion = 39;
    await flush();
    await click(h.id("file-check"));
    assert.equal(h.vm.c.unknown, false);
    assert.equal(h.vm.c.recovery, null);
    assert.equal(h.vm.c.initPlan, null);
    assert.equal(h.vm.c.initialized, false);
    assert.ok(h.text().includes(fileMessages.en.initAwaitCapability));
  } finally {
    h.unmount();
  }
});

test("mounted cancel404 releases picker and local discard without leaving route", async () => {
  const { click } = await import("./auth-static-harness.ts");
  const h = setup((path) => {
    if (path.endsWith("/cancel")) throw Error("files_not_found");
  });
  await flush();
  const c = h.vm.c;
  c.select(new File([], p().after.name), p().after.name);
  c.stageRecord = {
    id: p().stageId,
    name: p().after.name,
    bytes: 0,
    sha256: p().after.sha256,
    status: "ready",
    expiresAt: p().expiresAt,
  };
  await flush();
  assert.equal(h.id("file-picker").parent!.parent!.props.disabled, true);
  await click(h.id("file-cancel"));
  await flush();
  assert.equal(h.id("file-picker").parent!.parent!.props.disabled, false);
  assert.ok(h.id("file-discard"));
  assert.equal(c.stageRecord, null);
  assert.equal(c.unknown, false);
  h.unmount();
});
function historySnapshot() {
  const receipt = {
    id: "r-" + "5".repeat(32),
    planId: p().id,
    operation: p().operation,
    storeId: p().storeId,
    identityVersion: 7,
    stageId: p().stageId,
    planDigest: p().digest,
    fileId: p().after.id,
    baseVersion: 0,
    resultVersion: 1,
    before: null,
    after: p().after,
    status: "committed",
    recordedAt: "2026-11-09T20:00:00Z",
  };
  return {
    ...snapshot(),
    version: 1,
    items: [p().after],
    receipts: [receipt],
  };
}
// Mount starts load() without returning its promise. Observe that same request,
// including native receipt verification, rather than issuing a second read.
async function awaitHistoryLoad(
  h: ReturnType<typeof setup>,
  expected: ReturnType<typeof historySnapshot>,
  timeoutMs = 2000,
) {
  let stop = () => {};
  let watchdog: ReturnType<typeof setTimeout> | undefined;
  try {
    if (h.vm.c.pending) {
      await new Promise<void>((resolve, reject) => {
        stop = watch(
          () => h.vm.c.pending,
          (pending) => {
            if (!pending) resolve();
          },
          { flush: "sync" },
        );
        watchdog = setTimeout(
          () => reject(Error("history load must finish before deadline")),
          timeoutMs,
        );
      });
    }
    assert.equal(h.vm.c.pending, false, "history load must finish");
    assert.equal(h.vm.c.error, "", "history load must be verified");
    assert.deepEqual(
      h.vm.c.snapshot,
      expected,
      "exact verified history snapshot",
    );
  } finally {
    clearTimeout(watchdog);
    stop();
  }
}
test(
  "mounted history exposes localized operation time original identity and approval digest only",
  { concurrency: false },
  async () => {
    const { formatLocale } = await import("../src/preferences.ts");
    const expected = historySnapshot();
    const receipt = expected.receipts[0]!;
    const release = Promise.withResolvers<void>();
    const subtle = crypto.subtle;
    const ownDigest = Object.getOwnPropertyDescriptor(subtle, "digest");
    const nativeDigest = subtle.digest;
    let digestCalls = 0;
    let h: ReturnType<typeof setup> | undefined;
    Object.defineProperty(subtle, "digest", {
      configurable: true,
      writable: true,
      value: async (...args: Parameters<SubtleCrypto["digest"]>) => {
        digestCalls++;
        const bytes = await nativeDigest.apply(subtle, args);
        // Keep native SHA-256 bytes; delay only delivery to receipt validation.
        await release.promise;
        return bytes;
      },
    });
    try {
      h = setup(() => expected);
      const ready = awaitHistoryLoad(h, expected);
      let readiness = "pending";
      void ready.then(
        () => {
          readiness = "fulfilled";
        },
        () => {
          readiness = "rejected";
        },
      );
      // These are the original two flushes before the first locale assertions.
      await flush();
      h.props.locale = locales[0];
      await flush();
      assert.equal(digestCalls, 1, "one real SHA-256 verification is held");
      assert.equal(h.vm.c.pending, true);
      assert.equal(h.vm.c.snapshot, null);
      assert.equal(
        readiness,
        "pending",
        "readiness must await native verification",
      );
      assert.ok(h.text().includes(fileMessages[locales[0]].historyOperation));
      assert.equal(
        h.text().includes(fileMessages[locales[0]].operationPublish),
        false,
      );
      release.resolve();
      await ready;
      // Also accept an already-complete verified load without reading again.
      await awaitHistoryLoad(h, expected);
      for (const locale of locales) {
        h.props.locale = locale;
        await flush();
        const copy: any = fileMessages[locale];
        assert.ok(
          h.text().includes(copy.historyOperation),
          "localized operation heading",
        );
        assert.ok(
          h.text().includes(copy.operationPublish),
          "localized publish operation",
        );
        assert.ok(
          h.text().includes(copy.planDigest),
          "unambiguous approval digest label",
        );
        assert.ok(
          h.text().includes(
            new Intl.DateTimeFormat(formatLocale(locale), {
              dateStyle: "short",
              timeStyle: "medium",
            }).format(new Date(receipt.recordedAt)),
          ),
          "localized recorded time",
        );
        assert.ok(h.text().includes(receipt.id));
        assert.ok(h.text().includes(receipt.planId));
        assert.equal(h.vm.c.plan, null);
        assert.equal(h.vm.c.recovery, null);
      }
      assert.equal(digestCalls, 1, "no duplicate receipt verification");
      assert.deepEqual(h.calls, [{ path: "/api/files", body: undefined }]);
    } finally {
      release.resolve();
      h?.unmount();
      if (ownDigest) Object.defineProperty(subtle, "digest", ownDigest);
      else Reflect.deleteProperty(subtle, "digest");
    }
  },
);

test("mounted history readiness rejects failed real receipt verification", async () => {
  const expected = historySnapshot();
  const invalid = structuredClone(expected);
  invalid.receipts[0]!.planDigest = "0".repeat(64);
  const h = setup(() => invalid);
  try {
    await assert.rejects(
      awaitHistoryLoad(h, expected),
      /history load must be verified/,
    );
    assert.equal(h.vm.c.pending, false);
    assert.equal(h.vm.c.error, "files_invalid");
    assert.equal(h.vm.c.snapshot, null);
    assert.deepEqual(h.calls, [{ path: "/api/files", body: undefined }]);
  } finally {
    h.unmount();
  }
  assert.equal(h.nodes().length, 1, "failed verification unmounts the view");
});

test("mounted history readiness times out and unmount aborts its original read", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const read = Promise.withResolvers<ReturnType<typeof snapshot>>();
  let signal: AbortSignal | undefined;
  const h = setup((_path, _body, readSignal) => {
    signal = readSignal;
    return read.promise;
  });
  try {
    const rejected = assert.rejects(
      awaitHistoryLoad(h, historySnapshot(), 25),
      /history load must finish before deadline/,
    );
    t.mock.timers.tick(25);
    await rejected;
    assert.equal(h.vm.c.pending, true, "timeout does not fake read completion");
    assert.equal(h.vm.c.snapshot, null);
    assert.deepEqual(h.calls, [{ path: "/api/files", body: undefined }]);
  } finally {
    h.unmount();
    read.resolve(snapshot());
    t.mock.timers.reset();
  }
  await flush();
  assert.equal(signal?.aborted, true, "unmount aborts the held original read");
  assert.equal(h.nodes().length, 1, "timed-out view is unmounted");
  assert.equal(h.vm.c.pending, false);
  assert.equal(h.vm.c.snapshot, null, "late read cannot install a snapshot");
});

// These mounted cases catch UI entry/label/focus/IME and mutation-owner drift.
// Only the transport is synthetic; the actual SFC, controller and review mount.
const renameSource = () => ({
  id: "f-" + "1".repeat(32),
  name: "Original.txt",
  bytes: 1,
  sha256: "a".repeat(64),
  revision: 1,
  trashed: false,
});
const renameCatalog = () => ({
  ...snapshot(),
  schema: 2,
  version: 3,
  items: [renameSource()],
});
async function renameFixture(name = "Renamed.txt") {
  const { createHash } = await import("node:crypto");
  const value = {
    ...p(),
    id: "p-" + "3".repeat(32),
    operation: "rename",
    version: 3,
    before: renameSource(),
    after: { ...renameSource(), name, revision: 2 },
    stageId: null,
  };
  const raw = JSON.stringify({
    operation: value.operation,
    storeId: value.storeId,
    identityVersion: value.identityVersion,
    version: value.version,
    before: value.before,
    after: value.after,
    stageId: value.stageId,
  }).replace(
    /[<>&\u2028\u2029]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
  value.digest = createHash("sha256").update(raw).digest("hex");
  return value;
}
function renameReceipt(plan: any, status = "committed") {
  return {
    id: "r-" + "4".repeat(32),
    planId: plan.id,
    operation: "rename",
    storeId: plan.storeId,
    identityVersion: 7,
    stageId: null,
    planDigest: plan.digest,
    fileId: plan.after.id,
    baseVersion: 3,
    resultVersion:
      status === "committed" ? 4 : status === "not_applied" ? 3 : null,
    before: plan.before,
    after: plan.after,
    status,
    recordedAt: "2026-11-13T00:00:00Z",
  };
}
function renameSetup(override?: (path: string, body: any) => any) {
  return setup((path, body) => {
    const value = override?.(path, body);
    if (value !== undefined) return value;
    if (path === "/api/files") return renameCatalog();
    if (path === "/api/files/preview") return renameFixture(body.name);
    if (path === "/api/files/cancel") return { cancelled: true };
    throw Error("unexpected " + path);
  });
}
const renamedAction = () => "file-rename-" + renameSource().id;
const submitRename = async (h: ReturnType<typeof setup>, event = {}) => {
  const form = h.nodes().find((n: any) => n.props.id === "file-rename-form");
  assert.ok(form, "the labelled native rename form mounts");
  await form.props.onSubmit({ preventDefault() {}, ...event });
  await flush();
};
const reviewButton = async (
  h: ReturnType<typeof setup>,
  kind: "cancel" | "execute",
) => {
  const { messages } = await import("../src/locales.ts");
  const review = h.id("file-review");
  const button = h
    .nodes()
    .find(
      (n: any) =>
        review.contains(n) &&
        n.type === "button" &&
        n.text === messages[h.props.locale as keyof typeof messages][kind],
    );
  assert.ok(button, "actual ApprovalReview " + kind);
  return button;
};
async function until(check: () => boolean) {
  const deadline = Date.now() + 2000;
  while (!check() && Date.now() < deadline) await flush();
  assert.ok(check(), "mounted async flow settles before deadline");
}

test("rename launcher is active-only, schema2-only, and opens a separate exact local draft", async (t) => {
  const { click } = await import("./auth-static-harness.ts");
  const h = renameSetup();
  t.after(h.unmount);
  await flush();
  assert.equal(
    h.nodes().filter((n: any) => n.props.id === renamedAction()).length,
    1,
    "one native rename action for the active row",
  );
  h.id(renamedAction()).focus();
  const count = h.calls.length;
  await click(h.id(renamedAction()));
  assert.equal(h.calls.length, count, "entry never sends a request");
  assert.equal(h.focused, "file-rename-name");
  assert.equal(h.id("file-rename-name").value, "Original.txt");
  assert.ok(
    h
      .nodes()
      .some(
        (n: any) => n.type === "label" && n.props.for === "file-rename-name",
      ),
  );
  assert.equal(h.vm.name, "");
  assert.equal(h.vm.c.name, "");
  assert.equal(h.vm.c.selected, null);
  assert.ok(h.vm.c.dirty);
  await click(h.id("file-rename-cancel"));
  assert.equal(h.focused, renamedAction());
  assert.equal(h.vm.c.renameDraft, null);
  h.vm.c.snapshot.schema = 1;
  await flush();
  assert.ok(
    !h
      .nodes()
      .some((n: any) => n.props.id === renamedAction() && !n.props.disabled),
  );
  h.vm.c.snapshot.schema = 2;
  h.vm.c.snapshot.items[0].trashed = true;
  await (
    await import("./auth-static-harness.ts")
  ).set(h.id("file-filter"), "trash");
  assert.ok(!h.nodes().some((n: any) => n.props.id === renamedAction()));
});

test("rename Preview renders exact before-after evidence and Cancel returns to its editor", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  const h = renameSetup();
  t.after(h.unmount);
  await flush();
  h.id(renamedAction()).focus();
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "Été 文件.txt");
  h.id("file-rename-preview").focus();
  await submitRename(h);
  assert.equal(h.focused, "file-review");
  assert.deepEqual(h.calls.at(-1).body, {
    operation: "rename",
    version: 3,
    fileId: renameSource().id,
    revision: 1,
    name: "Été 文件.txt",
  });
  const review = h.id("file-review");
  const visible = h
    .nodes()
    .filter((n: any) => review.contains(n))
    .map((n: any) => n.text ?? "")
    .join(" ");
  assert.ok(visible.includes("Original.txt"));
  assert.ok(visible.includes("Été 文件.txt"));
  assert.ok(visible.includes("Preview rename"));
  assert.ok(visible.includes("Original bytes"));
  assert.ok(visible.includes("Older file-browser releases"));
  assert.ok(!visible.includes("Review restore"));
  assert.equal(h.vm.c.plan.before.sha256, "a".repeat(64));
  assert.equal(h.vm.c.plan.after.sha256, "a".repeat(64));
  await click(await reviewButton(h, "cancel"));
  assert.equal(h.focused, "file-rename-name");
  assert.equal(h.id("file-rename-name").value, "Été 文件.txt");
  assert.equal(h.vm.c.plan, null);
  assert.equal(h.vm.c.name, "");
  await click(h.id("file-rename-cancel"));
  assert.equal(h.focused, renamedAction());
});

test("rename IME Enter never previews, invalid submit labels and focuses the first field, Escape cancels", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  const h = renameSetup();
  t.after(h.unmount);
  await flush();
  await click(h.id(renamedAction()));
  const form = h.id("file-rename-form");
  form.props.onCompositionstart();
  await set(h.id("file-rename-name"), "入力.txt");
  const before = h.calls.length;
  await submitRename(h);
  assert.equal(h.calls.length, before);
  assert.ok(h.id("file-rename-preview").props.disabled);
  let prevented = false;
  await h.id("file-rename-name").props.onKeydown({
    key: "Enter",
    isComposing: true,
    preventDefault() {
      prevented = true;
    },
  });
  assert.ok(prevented);
  form.props.onCompositionend();
  await set(h.id("file-rename-name"), "NUL.txt");
  await submitRename(h);
  assert.equal(h.calls.length, before);
  assert.equal(h.focused, "file-rename-name");
  assert.equal(h.id("file-rename-name").props["aria-invalid"], true);
  const ids = h.id("file-rename-name").props["aria-describedby"].split(" ");
  assert.ok(ids.includes("file-rename-error"));
  ids.forEach((id: string) => h.id(id));
  await set(h.id("file-rename-name"), "Original.txt");
  await submitRename(h);
  assert.ok(h.text().includes("Choose a different name"));
  assert.equal(h.calls.length, before);
  await h
    .id("file-rename-name")
    .props.onKeydown({ key: "Escape", preventDefault() {} });
  await flush();
  assert.equal(h.vm.c.renameDraft, null);
  assert.equal(h.focused, renamedAction());
});

test("rename owns mutation entry points without overwriting the independent upload draft", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  const h = renameSetup();
  t.after(h.unmount);
  await flush();
  await h
    .id("file-picker")
    .props.onChange({ target: { files: [new File([], "Upload.txt")] } });
  await flush();
  assert.ok(h.id(renamedAction()).props.disabled);
  await click(h.id(renamedAction()));
  assert.equal(h.vm.c.renameDraft, null);
  assert.equal(h.vm.name, "Upload.txt");
  await click(h.id("file-discard"));
  await click(h.id("file-discard-confirm"));
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "Rename.txt");
  const before = h.calls.length;
  assert.ok(h.id("file-action-" + renameSource().id).props.disabled);
  const picker = h.id("file-picker");
  assert.ok(
    picker.parent!.props.disabled || picker.parent!.parent!.props.disabled,
  );
  await picker.props.onChange({
    target: { files: [new File([], "Overwrite.txt")] },
  });
  const uploadForm = h
    .nodes()
    .find((n: any) => n.type === "form" && n.props.id !== "file-rename-form")!;
  await uploadForm.props.onSubmit({ preventDefault() {} });
  assert.equal(h.calls.length, before);
  assert.equal(h.vm.c.renameDraft.name, "Rename.txt");
  assert.equal(h.vm.name, "");
  await click(h.id("file-action-" + renameSource().id));
  assert.equal(h.calls.length, before);
});

test("rename stale-source refresh never rebases the draft or submits an obsolete revision", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  let catalog = renameCatalog();
  const h = renameSetup((path) =>
    path === "/api/files" ? catalog : undefined,
  );
  t.after(h.unmount);
  await flush();
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "Draft.txt");
  catalog = {
    ...catalog,
    version: 4,
    items: [{ ...renameSource(), name: "Server.txt", revision: 2 }],
  };
  await click(h.id("file-refresh"));
  assert.equal(h.vm.c.renameDraft.item.name, "Original.txt");
  assert.equal(h.id("file-rename-name").value, "Draft.txt");
  assert.ok(h.id("file-rename-preview").props.disabled);
  assert.ok(h.text().includes("The source record changed"));
  const count = h.calls.length;
  await submitRename(h);
  assert.equal(h.calls.length, count);
  await click(h.id("file-rename-cancel"));
  await click(h.id(renamedAction()));
  assert.equal(h.id("file-rename-name").value, "Server.txt");
});

test("rename pending and unknown results block fresh work and only check the original receipt", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  let resolve!: (v: any) => void;
  const pending = new Promise((r) => {
    resolve = r;
  });
  const plan = await renameFixture();
  let catalog = renameCatalog();
  const h = renameSetup((path) => {
    if (path === "/api/files") return catalog;
    if (path === "/api/files/preview") return pending;
    if (path === "/api/files/execute") throw Error("offline");
    if (path === "/api/files/receipt") {
      catalog = { ...catalog, version: 4, items: [plan.after] };
      return renameReceipt(plan);
    }
  });
  t.after(h.unmount);
  await flush();
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "Renamed.txt");
  const submitting = submitRename(h);
  await flush();
  assert.ok(h.id("file-rename-preview").props.disabled);
  assert.ok(h.id("file-rename-form").props["aria-busy"]);
  assert.ok(h.id("file-rename-cancel").props.disabled);
  const count = h.calls.length;
  await click(h.id("file-rename-cancel"));
  assert.equal(h.vm.c.renameDraft?.name, "Renamed.txt");
  assert.equal(h.calls.length, count);
  await h.id("file-rename-form").props.onSubmit({ preventDefault() {} });
  assert.equal(h.calls.length, count);
  resolve(plan);
  await submitting;
  await click(await reviewButton(h, "execute"));
  await until(() => h.vm.c.unknown && !h.vm.c.pending);
  assert.equal(h.vm.c.renameDraft, null);
  assert.equal(h.vm.c.recovery.operation, "rename");
  assert.ok(!JSON.stringify(h.vm.c.recovery).includes("Renamed.txt"));
  assert.ok(h.id(renamedAction()).props.disabled);
  assert.equal(h.calls.filter((x) => x.path.endsWith("/execute")).length, 1);
  await click(h.id("file-check"));
  assert.equal(h.vm.c.unknown, false);
  assert.equal(h.vm.c.snapshot.items[0].name, "Renamed.txt");
  assert.deepEqual(
    h.calls.filter((x) => x.path === "/api/files/receipt").at(-1).body,
    { planId: plan.id },
  );
  assert.equal(h.calls.filter((x) => x.path.endsWith("/execute")).length, 1);
});

test("rename authoritative success keeps the search and focuses Refresh when the renamed row disappears", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  const plan = await renameFixture();
  let catalog = renameCatalog();
  const h = renameSetup((path) => {
    if (path === "/api/files") return catalog;
    if (path === "/api/files/execute") {
      catalog = {
        ...catalog,
        version: 4,
        items: [plan.after],
        receipts: [renameReceipt(plan)],
      };
      return renameReceipt(plan);
    }
  });
  t.after(h.unmount);
  await flush();
  await set(h.id("file-search"), "Original");
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "Renamed.txt");
  h.id("file-rename-preview").focus();
  await submitRename(h);
  h.id("file-review").focus();
  await click(await reviewButton(h, "execute"));
  await until(
    () => h.vm.c.snapshot.version === 4 && h.focused === "file-refresh",
  );
  assert.equal(h.vm.query, "Original");
  assert.ok(h.text().includes(fileMessages.en.noMatches));
  assert.ok(h.text().includes("Rename"));
  assert.ok(!h.text().includes("Restore"));
  assert.equal(h.vm.c.snapshot.items[0].name, "Renamed.txt");
});

for (const transition of [
  "focus",
  "identity",
  "route",
  "route-return",
] as const) {
  test(`late rename Preview cannot overwrite newer ${transition} focus`, async (t) => {
    const { click, set } = await import("./auth-static-harness.ts");
    let resolve!: (v: any) => void;
    const pending = new Promise((r) => {
      resolve = r;
    });
    const h = renameSetup((path) =>
      path === "/api/files/preview" ? pending : undefined,
    );
    t.after(h.unmount);
    await flush();
    await click(h.id(renamedAction()));
    await set(h.id("file-rename-name"), "Renamed.txt");
    h.id("file-rename-preview").focus();
    const submitting = submitRename(h);
    await flush();
    if (transition === "identity") h.props.identityVersion++;
    if (transition.startsWith("route")) h.props.active = false;
    await flush();
    if (transition === "route-return") {
      h.props.active = true;
      await flush();
    }
    h.id("file-search").focus();
    resolve(await renameFixture());
    await submitting;
    assert.equal(h.focused, "file-search");
  });
}

test("all six locales and four themes relabel rename draft/review without requests or name/digest changes", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  const { themes } = await import("../src/preferences.ts");
  const h = renameSetup();
  t.after(h.unmount);
  await flush();
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "Été 文件.txt");
  let count = h.calls.length;
  for (const locale of locales)
    for (const theme of themes) {
      h.props.locale = locale;
      h.props["data-theme"] = theme;
      await flush();
      assert.equal(h.id("file-rename-name").value, "Été 文件.txt");
      assert.equal(h.calls.length, count);
      assert.ok(
        h
          .nodes()
          .some(
            (n: any) =>
              n.type === "label" &&
              n.props.for === "file-rename-name" &&
              n.children.some(
                (child: any) =>
                  child.text?.trim() === fileMessages[locale].renameName,
              ),
          ),
      );
    }
  h.props.locale = "en";
  await flush();
  await submitRename(h);
  const digest = h.vm.c.plan.digest;
  count = h.calls.length;
  for (const locale of locales)
    for (const theme of themes) {
      h.props.locale = locale;
      h.props["data-theme"] = theme;
      await flush();
      assert.equal(h.vm.c.plan.digest, digest);
      assert.equal(h.vm.c.plan.after.name, "Été 文件.txt");
      assert.equal(h.vm.c.renameDraft.name, "Été 文件.txt");
      assert.equal(h.calls.length, count);
      assert.ok(
        h.text().includes(fileMessages[locale].operationRename) ||
          h.text().includes(fileMessages[locale].renamePreview),
      );
    }
});

test("reviewed stale rename cannot execute and restores the editable source-bound draft", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  let catalog = renameCatalog();
  const h = renameSetup((path) =>
    path === "/api/files" ? catalog : undefined,
  );
  t.after(h.unmount);
  await flush();
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "Renamed.txt");
  h.id("file-rename-preview").focus();
  await submitRename(h);
  catalog = {
    ...catalog,
    version: 4,
    items: [{ ...renameSource(), revision: 2, name: "Other.txt" }],
  };
  await click(h.id("file-refresh"));
  assert.ok(h.text().includes("The source record changed"));
  h.id("file-review").focus();
  await click(await reviewButton(h, "execute"));
  await until(() => h.vm.c.plan === null && !h.vm.c.pending);
  assert.equal(h.calls.filter((x) => x.path.endsWith("/execute")).length, 0);
  assert.equal(h.focused, "file-rename-name");
  assert.equal(h.id("file-rename-name").value, "Renamed.txt");
  assert.equal(h.vm.c.renameDraft.item.revision, 1);
});

test("server rename name conflict is associated with the editable field and clears on edit", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  const h = renameSetup((path) => {
    if (path.endsWith("/preview")) throw Error("files_name_conflict");
  });
  t.after(h.unmount);
  await flush();
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "Taken.txt");
  await submitRename(h);
  assert.equal(h.id("file-rename-name").value, "Taken.txt");
  assert.equal(h.id("file-rename-name").props["aria-invalid"], true);
  assert.ok(
    h
      .id("file-rename-name")
      .props["aria-describedby"].includes("file-rename-error"),
  );
  assert.ok(h.id("file-rename-error").text?.includes("Choose another name"));
  await set(h.id("file-rename-name"), "Available.txt");
  assert.equal(h.id("file-rename-name").props["aria-invalid"], false);
});

test("composition on the shared rename review cannot approve or consume the plan", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  const h = renameSetup();
  t.after(h.unmount);
  await flush();
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "Renamed.txt");
  await submitRename(h);
  const plan = h.vm.c.plan;
  h.id("file-review").props.onCompositionstart();
  const count = h.calls.length;
  await click(await reviewButton(h, "execute"));
  assert.equal(h.calls.length, count);
  assert.equal(h.vm.c.plan, plan);
  h.id("file-review").props.onCompositionend();
});

for (const transition of ["focus", "identity", "route-return"] as const) {
  test(`delayed rename review Cancel preserves newer ${transition} destination`, async (t) => {
    const { click, set } = await import("./auth-static-harness.ts");
    let resolve!: (v: any) => void;
    const response = new Promise((r) => {
      resolve = r;
    });
    const h = renameSetup((path) =>
      path.endsWith("/cancel") ? response : undefined,
    );
    t.after(h.unmount);
    await flush();
    await click(h.id(renamedAction()));
    await set(h.id("file-rename-name"), "Renamed.txt");
    await submitRename(h);
    h.id("file-review").focus();
    await click(await reviewButton(h, "cancel"));
    if (transition === "identity") h.props.identityVersion++;
    if (transition === "route-return") {
      h.props.active = false;
      await flush();
      h.props.active = true;
    }
    await flush();
    h.id("file-search").focus();
    resolve({ cancelled: true });
    await flush();
    await flush();
    assert.equal(h.focused, "file-search");
  });
}

test("rename committed receipt does not rewrite a row before readback or steal newer focus", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  const plan = await renameFixture();
  let committed = false,
    resolve!: (v: any) => void;
  const readback = new Promise((r) => {
    resolve = r;
  });
  const h = renameSetup((path) => {
    if (path === "/api/files" && committed) return readback;
    if (path.endsWith("/execute")) {
      committed = true;
      return renameReceipt(plan);
    }
  });
  t.after(h.unmount);
  await flush();
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "Renamed.txt");
  await submitRename(h);
  h.id("file-review").focus();
  await click(await reviewButton(h, "execute"));
  await until(() => h.vm.c.phase === "loading");
  assert.equal(h.vm.c.snapshot.items[0].name, "Original.txt");
  assert.equal(h.vm.c.snapshot.version, 3);
  h.id("file-search").focus();
  resolve({
    ...renameCatalog(),
    version: 4,
    items: [plan.after],
    receipts: [renameReceipt(plan)],
  });
  await until(() => !h.vm.c.pending);
  await flush();
  assert.equal(h.vm.c.snapshot.items[0].name, "Renamed.txt");
  assert.equal(h.focused, "file-search");
});

test("rename invalid-submit and local discard restoration cannot steal a newer focus target", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  let failing = false;
  const h = renameSetup((path) => {
    if (path === "/api/files" && failing) throw Error("offline");
    if (path === "/api/files/stages") throw Error("files_capacity");
  });
  t.after(h.unmount);
  await flush();
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "NUL.txt");
  h.id("file-rename-preview").focus();
  const validating = h
    .id("file-rename-form")
    .props.onSubmit({ preventDefault() {} });
  h.id("file-search").focus();
  await validating;
  await flush();
  assert.equal(h.focused, "file-search");
  await click(h.id("file-discard"));
  h.id("file-discard-confirm").focus();
  const discarding = h.id("file-discard-confirm").props.onClick();
  h.id("file-search").focus();
  await discarding;
  await flush();
  assert.equal(h.focused, "file-search");
  assert.equal(h.vm.c.renameDraft, null);
  failing = true;
  await click(h.id("file-refresh"));
  assert.equal(h.vm.c.error, "offline");
  assert.ok(
    h.text().includes(fileMessages.en.offline),
    "discarded validation must not hide later unrelated feedback",
  );
  assert.ok(
    !h.nodes().some((node: any) => node.props.id === "file-rename-error"),
  );
  await h
    .id("file-picker")
    .props.onChange({ target: { files: [new File([], "Fresh upload.txt")] } });
  await flush();
  const upload = h.nodes().find((node: any) => node.type === "form")!;
  await upload.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(h.vm.c.error, "files_capacity");
  assert.ok(
    h.text().includes(fileMessages.en.files_capacity),
    "later upload failure remains visible too",
  );
});

test("a requested rename departure never overwrites a newer focus choice", async (t) => {
  const { click } = await import("./auth-static-harness.ts");
  const h = renameSetup();
  t.after(h.unmount);
  await flush();
  await click(h.id(renamedAction()));
  h.id("file-rename-name").focus();
  assert.equal(h.vm.requestDiscard(47), true);
  h.id("file-search").focus();
  await flush();
  assert.equal(h.focused, "file-search");
});

for (const blocked of ["storage", "external", "last-verified"] as const) {
  test(`rename ${blocked} state offers no new mutation`, async (t) => {
    const { click } = await import("./auth-static-harness.ts");
    const h = renameSetup((path) =>
      path === "/api/files"
        ? {
            ...renameCatalog(),
            blocked: blocked !== "external",
            observation:
              blocked === "last-verified" ? "last_verified" : "current",
          }
        : undefined,
    );
    t.after(h.unmount);
    await flush();
    if (blocked === "external") {
      h.props.externallyBlocked = true;
      await flush();
    }
    const count = h.calls.length;
    assert.ok(h.id(renamedAction()).props.disabled);
    await click(h.id(renamedAction()));
    assert.equal(h.vm.c.renameDraft, null);
    assert.equal(h.calls.length, count);
  });
}

test("blocked refresh preserves the rename draft but keeps local Cancel usable", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  let catalog = renameCatalog();
  const h = renameSetup((path) =>
    path === "/api/files" ? catalog : undefined,
  );
  t.after(h.unmount);
  await flush();
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "Unsaved.txt");
  catalog = { ...catalog, blocked: true, observation: "last_verified" };
  await click(h.id("file-refresh"));
  assert.equal(h.vm.c.renameDraft.name, "Unsaved.txt");
  assert.equal(h.vm.c.locked, true);
  assert.ok(h.id("file-rename-preview").props.disabled);
  const cancel = h.id("file-rename-cancel");
  assert.equal(cancel.props.disabled, false, "local Cancel remains enabled");
  for (let node = cancel.parent; node; node = node.parent)
    assert.ok(
      node.type !== "fieldset" || !node.props.disabled,
      "Cancel must not inherit the storage-blocked fieldset",
    );
  const calls = h.calls.length;
  await click(cancel);
  assert.equal(h.vm.c.renameDraft, null);
  assert.equal(h.vm.c.dirty, false);
  assert.equal(h.vm.c.snapshot.items[0].name, "Original.txt");
  assert.equal(h.calls.length, calls);
});

test("unrelated refresh errors remain visible beside an invalid local rename field", async (t) => {
  const { click, set } = await import("./auth-static-harness.ts");
  let failing = false;
  const h = renameSetup((path) => {
    if (path === "/api/files" && failing) throw Error("offline");
  });
  t.after(h.unmount);
  await flush();
  await click(h.id(renamedAction()));
  await set(h.id("file-rename-name"), "NUL.txt");
  await submitRename(h);
  h.id("file-rename-error");
  failing = true;
  await click(h.id("file-refresh"));
  assert.equal(h.vm.c.error, "offline");
  assert.ok(h.text().includes(fileMessages.en.offline));
  assert.equal(h.id("file-rename-name").value, "NUL.txt");
});

test("native sorting reorders only visible rows, keeps stable ties, and exposes sort direction", async (t) => {
  const { set } = await import("./auth-static-harness.ts");
  const item = (n: number, name: string, bytes: number, trashed = false) => ({
    ...p().after,
    id: "f-" + String(n).repeat(32),
    name,
    bytes,
    trashed,
  });
  const items = [
    item(1, "Report 10", 8),
    item(2, "Report 2", 8),
    item(3, "Report 1", 1),
    item(4, "Report deleted", 99, true),
    item(5, "Notes", 4),
  ];
  const h = setup(() => ({ ...snapshot(), items }));
  t.after(h.unmount);
  const names = () =>
    h
      .nodes()
      .filter((n: any) => n.type === "th" && n.props.scope === "row")
      .map((n: any) => n.text);
  const sortedColumn = () =>
    h.nodes().find((n: any) => n.type === "th" && n.props["aria-sort"]);
  await flush();
  assert.deepEqual(names(), ["Report 10", "Report 2", "Report 1", "Notes"]);
  const reads = h.calls.length;
  await set(h.id("file-sort"), "name");
  assert.deepEqual(names(), ["Notes", "Report 1", "Report 2", "Report 10"]);
  assert.equal(sortedColumn()?.text, fileMessages.en.name);
  assert.equal(sortedColumn()?.props["aria-sort"], "ascending");
  await set(h.id("file-search"), "Report");
  await set(h.id("file-sort"), "largest");
  assert.deepEqual(names(), ["Report 10", "Report 2", "Report 1"]);
  assert.equal(sortedColumn()?.text, fileMessages.en.size);
  assert.equal(sortedColumn()?.props["aria-sort"], "descending");
  const report2 = h
    .nodes()
    .find((n: any) => n.type === "th" && n.text === "Report 2");
  assert.ok(report2?.parent?.contains(h.id("file-action-" + items[1]!.id)));
  await set(h.id("file-sort"), "smallest");
  assert.deepEqual(names(), ["Report 1", "Report 10", "Report 2"]);
  assert.equal(sortedColumn()?.props["aria-sort"], "ascending");
  h.props.locale = "fr";
  await flush();
  assert.ok(h.text().includes(fileMessages.fr.sort));
  assert.deepEqual(names(), ["Report 1", "Report 10", "Report 2"]);
  assert.equal(h.vm.query, "Report");
  await set(h.id("file-filter"), "trash");
  assert.deepEqual(names(), ["Report deleted"]);
  assert.equal(h.calls.length, reads);
});

test("local copy verification binds size and SHA-256 to one current file without sending the local file", async () => {
  const item = {
    id: "f-" + "9".repeat(32),
    name: "managed.bin",
    bytes: 3,
    revision: 1,
    trashed: false,
    sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  };
  const h = setup(() => ({
    ...snapshot(),
    schema: 2,
    version: 1,
    items: [item],
  }));
  try {
    await flush();
    const choose = async (file: File) => {
      const input = h.id("file-local-copy");
      input.value = "DEVICE-PRIVATE-NAME";
      (input as any).files = [file];
      const pending = input.props.onChange({ target: input });
      await pending;
      await flush();
      assert.equal(input.value, "");
    };
    const open = async () => {
      await h.id("file-verify-copy-" + item.id).props.onClick();
      await flush();
    };
    await open();
    await choose(new File(["abc"], "DEVICE-PRIVATE-NAME"));
    assert.ok(h.text().includes(fileMessages.en.localCopyMatch));
    assert.ok(!h.text().includes("DEVICE-PRIVATE-NAME"));
    await choose(new File(["abd"], "DEVICE-PRIVATE-NAME"));
    assert.ok(h.text().includes(fileMessages.en.localCopyMismatch));
    let readMismatch = 0;
    await choose({
      size: 4,
      arrayBuffer() {
        readMismatch++;
        throw Error();
      },
    } as unknown as File);
    assert.equal(readMismatch, 0);
    assert.ok(h.text().includes(fileMessages.en.localCopyMismatch));
    let release!: (bytes: ArrayBuffer) => void;
    const delayed = new Promise<ArrayBuffer>((r) => {
      release = r;
    });
    const pending = choose({
      size: 3,
      arrayBuffer: () => delayed,
    } as unknown as File);
    await flush();
    h.vm.c.snapshot.items[0].revision = 2;
    await flush();
    release(new TextEncoder().encode("abc").buffer);
    await pending;
    assert.ok(!h.nodes().some((n) => n.props.id === "file-local-copy"));
    assert.ok(!h.text().includes(fileMessages.en.localCopyMatch));
    assert.deepEqual(
      h.calls.map((r) => r.path),
      ["/api/files"],
    );
  } finally {
    h.unmount();
  }
});
test("oversized local selection immediately marks the picker, never stages, and accepts explicit reselection", async (t) => {
  const h = setup();
  t.after(h.unmount);
  await flush();
  const candidate = new File([], "unread.txt");
  Object.defineProperty(candidate, "size", { value: 16_777_217 });
  await h.id("file-picker").props.onChange({ target: { files: [candidate] } });
  await flush();
  const picker = h.id("file-picker");
  assert.equal(picker.props["aria-invalid"], true);
  assert.equal(h.id("file-name").props["aria-invalid"], false);
  assert.equal(h.id("file-local-size-error").props.role, "alert");
  assert.equal(h.vm.c.selected, candidate);
  const form = h.nodes().find((n: any) => n.type === "form");
  assert.ok(form);
  h.id("file-upload").focus();
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(h.focused, "file-picker");
  assert.deepEqual(
    h.calls.map((x) => x.path),
    ["/api/files"],
  );
  const replacement = new File([], "admissible.txt");
  Object.defineProperty(replacement, "size", { value: 16_777_216 });
  await picker.props.onChange({ target: { files: [replacement] } });
  await flush();
  assert.equal(picker.props["aria-invalid"], false);
  assert.equal(
    h.nodes().some((n: any) => n.props.id === "file-local-size-error"),
    false,
  );
  assert.equal(h.vm.c.selected, replacement);
  assert.deepEqual(
    h.calls.map((x) => x.path),
    ["/api/files"],
  );
});

test("mounted download progress distinguishes actual bytes, verification, manual retry and stale authority", async () => {
  const { click } = await import("./auth-static-harness.ts");
  const item = { ...p().after, bytes: 6 };
  const h = setup(() => ({ ...snapshot(), items: [item] }));
  const hold: { report: (value: any) => void; stop: () => void }[] = [];
  h.props.transport.download = async (
    _item: any,
    _signal: any,
    report: (value: any) => void,
  ) => {
    await new Promise<void>((stop) => hold.push({ report, stop }));
    throw new FileDownloadInterrupted();
  };
  const node = (id: string) => h.nodes().find((n: any) => n.props.id === id);
  let pending: Promise<void> | undefined;
  try {
    await flush();
    pending = click(
      h
        .nodes()
        .find(
          (n: any) =>
            n.type === "button" && n.text === fileMessages.en.download,
        )!,
    );
    await flush();
    assert.equal(
      node("file-request-status")?.text,
      fileMessages.en.downloadWaiting,
    );
    assert.equal(node("file-download-bytes")?.props.value, undefined);
    hold[0]!.report({ stage: "receiving", received: 2 });
    await flush();
    assert.equal(node("file-download-bytes")?.props.value, 2);
    assert.equal(node("file-download-bytes")?.props.max, 6);
    assert.equal(
      node("file-request-status")?.text,
      fileMessages.en.downloadReceiving,
    );
    hold[0]!.report({ stage: "verifying", received: 6 });
    await flush();
    assert.equal(node("file-download-bytes")?.props.value, 6);
    assert.equal(
      node("file-request-status")?.text,
      fileMessages.en.downloadVerifying,
    );
    assert.ok(!h.text().includes(fileMessages.en.handedOff));
    hold[0]!.stop();
    await pending;
    assert.equal(node("file-download-bytes"), undefined);
    assert.equal(hold.length, 1, "no automatic replay");
    pending = click(node("file-retry-download")!);
    await flush();
    assert.equal(hold.length, 2);
    hold[0]!.report({ stage: "receiving", received: 2 });
    await flush();
    assert.equal(node("file-download-bytes")?.props.value, undefined);
    h.props.canManage = false;
    await flush();
    hold[1]!.report({ stage: "receiving", received: 3 });
    await flush();
    assert.equal(node("file-download-bytes"), undefined);
    assert.equal(node("file-request-status"), undefined);
  } finally {
    for (const attempt of hold) attempt.stop();
    await pending;
    h.unmount();
  }
});

test("mounted an empty download shows zero bytes without a zero-length progress bar", async () => {
  const { click } = await import("./auth-static-harness.ts");
  const h = setup(() => ({ ...snapshot(), items: [p().after] }));
  let resume: (() => void) | undefined;
  let pending: Promise<void> | undefined;
  h.props.transport.download = async (
    _item: any,
    _signal: any,
    report: (e: any) => void,
  ) => {
    report({ stage: "verifying", received: 0 });
    await new Promise<void>((resolve) => {
      resume = resolve;
    });
    throw new FileDownloadInterrupted();
  };
  const node = (id: string) => h.nodes().find((n: any) => n.props.id === id);
  try {
    await flush();
    pending = click(
      h
        .nodes()
        .find(
          (n: any) =>
            n.type === "button" && n.text === fileMessages.en.download,
        )!,
    );
    await flush();
    assert.equal(node("file-download-bytes"), undefined);
    assert.match(node("file-download-count")?.text, /Bytes:\s*0\s*\/\s*0/);
    for (const locale of locales) {
      h.props.locale = locale;
      await flush();
      assert.equal(
        node("file-request-status")?.text,
        fileMessages[locale].downloadVerifying,
      );
    }
  } finally {
    resume?.();
    await pending;
    h.unmount();
  }
});

test("a lost staging cancellation can be verified without making another cancel request", async (t) => {
  const { click } = await import("./auth-static-harness.ts");
  const { APIError } = await import("../src/api.ts");
  const file = new File([], "original-cancelled-draft.txt");
  const stage = {
    id: p().stageId,
    name: file.name,
    bytes: file.size,
    sha256: null,
    status: "reserved",
    expiresAt: p().expiresAt,
  };
  const ready = { ...stage, status: "ready", sha256: p().after.sha256 };
  let uploaded = 0;
  const h = setup((path) => {
    if (path === "/api/files/stages") return stage;
    if (path === "/api/files/stages/cancel")
      throw new APIError("connection_unknown");
    if (path === "/api/files/stages/read")
      throw new APIError("files_not_found");
    return { ...snapshot(), schema: 2 };
  });
  h.props.transport.upload = async () => {
    uploaded++;
    return ready;
  };
  t.after(() => h.unmount());
  await flush();
  h.vm.c.select(file, file.name);
  await h.vm.c.stage();
  await click(h.id("file-cancel"));
  assert.equal(h.vm.c.stageRecord.status, "discarding");
  await click(h.id("file-check-stage-cancel"));
  assert.equal(h.vm.c.stageRecord, null);
  assert.equal(h.vm.c.selected, file);
  assert.equal(h.vm.c.notice, "stageAbsent");
  assert.equal(uploaded, 1);
  assert.deepEqual(h.calls, [
    { path: "/api/files", body: undefined },
    {
      path: "/api/files/stages",
      body: { name: stage.name, bytes: stage.bytes },
    },
    { path: "/api/files/stages/cancel", body: { stageId: stage.id } },
    { path: "/api/files/stages/read", body: { stageId: stage.id } },
    { path: "/api/files", body: undefined },
  ]);
});

for (const outcome of [
  "retained",
  "different-stage",
  "wrong-store",
  "last-verified",
  "retained-in-list",
  "denied",
  "untyped-missing",
  "different-session",
  "different-identity",
  "returned-to-page",
]) {
  test(
    "lost upload cancellation cannot use mismatched absence: " + outcome,
    async (t) => {
      const { click } = await import("./auth-static-harness.ts");
      const { APIError } = await import("../src/api.ts");
      const file = new File([], "stage-for-cancel-check.txt");
      const stage = {
        id: p().stageId,
        name: file.name,
        bytes: file.size,
        sha256: null,
        status: "reserved",
        expiresAt: p().expiresAt,
      };
      const waitingStage = { ...stage, status: "discarding" };
      const complete = { ...snapshot(), schema: 2 };
      let hold = true;
      let returnSnapshot: (() => void) | undefined;
      let uploaded = 0;
      let lists = 0;
      const delayed = [
        "different-session",
        "different-identity",
        "returned-to-page",
      ].includes(outcome);
      const h = setup((path) => {
        if (path === "/api/files/stages") return stage;
        if (path === "/api/files/stages/cancel")
          throw new APIError("connection_unknown");
        if (path === "/api/files/stages/read") {
          if (outcome === "retained") return waitingStage;
          if (outcome === "different-stage")
            return { ...waitingStage, id: "s-" + "f".repeat(32) };
          if (outcome === "denied") throw new APIError("files_forbidden");
          if (outcome === "untyped-missing") throw Error("files_not_found");
          throw new APIError("files_not_found");
        }
        assert.equal(path, "/api/files");
        if (++lists === 1) return complete;
        if (outcome === "wrong-store")
          return { ...complete, storeId: "fs-" + "e".repeat(32) };
        if (outcome === "last-verified")
          return { ...complete, observation: "last_verified", blocked: true };
        if (outcome === "retained-in-list")
          return { ...complete, stages: [waitingStage] };
        if (delayed && hold)
          return new Promise((resolve) => {
            returnSnapshot = () => resolve(complete);
          });
        return complete;
      });
      h.props.transport.upload = async () => {
        uploaded++;
        return { ...stage, status: "ready", sha256: p().after.sha256 };
      };
      t.after(() => {
        returnSnapshot?.();
        h.unmount();
      });
      await flush();
      h.vm.c.select(file, file.name);
      await h.vm.c.stage();
      const oldCancel = h.id("file-cancel");
      await click(oldCancel);
      if (outcome === "retained") {
        await click(oldCancel);
        assert.equal(
          h.calls.filter((call) => call.path.endsWith("/cancel")).length,
          1,
          "a detached Cancel cannot resend the original cancellation",
        );
      }
      assert.ok(!h.nodes().some((n) => n.props.id === "file-cancel"));
      const oldCheck = h.id("file-check-stage-cancel");
      const checking = click(oldCheck);
      await flush();
      if (delayed) {
        assert.ok(returnSnapshot);
        hold = false;
        if (outcome === "different-session")
          h.props.sessionStamp = "changed-session";
        if (outcome === "different-identity") h.props.identityVersion++;
        if (outcome === "returned-to-page") {
          h.props.active = false;
          await flush();
          h.props.active = true;
        }
        await flush();
        const newFile = new File([], "untouched-new-draft.txt");
        h.vm.c.select(newFile, newFile.name);
        await flush();
        returnSnapshot();
        await checking;
        await click(oldCheck);
        await click(oldCancel);
        assert.equal(
          h.vm.c.selected,
          newFile,
          "stale absence must not change a later file selection",
        );
        assert.equal(h.vm.c.name, newFile.name);
        assert.ok(
          !h.nodes().some((n) => n.props.id === "file-check-stage-cancel"),
        );
      } else {
        await checking;
        assert.equal(h.vm.c.stageRecord?.id, stage.id);
        assert.equal(h.vm.c.stageRecord?.status, "discarding");
        assert.equal(h.vm.c.selected, file);
        assert.ok(h.id("file-check-stage-cancel"));
      }
      assert.notEqual(h.vm.c.notice, "stageAbsent");
      assert.equal(uploaded, 1);
      assert.deepEqual(
        h.calls.filter((call) => call.path !== "/api/files"),
        [
          {
            path: "/api/files/stages",
            body: { name: stage.name, bytes: stage.bytes },
          },
          { path: "/api/files/stages/cancel", body: { stageId: stage.id } },
          { path: "/api/files/stages/read", body: { stageId: stage.id } },
        ],
      );
    },
  );
}

for (const error of ["connection_unknown", "files_busy"]) {
  test(
    "stage cancel without an original store observation preserves its refusal boundary: " +
      error,
    async (t) => {
      const { click } = await import("./auth-static-harness.ts");
      const { APIError } = await import("../src/api.ts");
      const file = new File([], "staged-without-catalog.txt");
      const stage = {
        id: p().stageId,
        name: file.name,
        bytes: file.size,
        sha256: null,
        status: "reserved",
        expiresAt: p().expiresAt,
      };
      const h = setup((path) => {
        if (path === "/api/files/stages") return stage;
        if (path === "/api/files/stages/cancel") throw new APIError(error);
        throw new APIError("connection_unknown");
      });
      h.props.transport.upload = async () => ({
        ...stage,
        status: "ready",
        sha256: p().after.sha256,
      });
      t.after(() => h.unmount());
      await flush();
      assert.equal(h.vm.c.snapshot, null);
      h.vm.c.select(file, file.name);
      await h.vm.c.stage();
      await flush();
      const oldCancel = h.id("file-cancel");
      await click(oldCancel);
      if (error === "connection_unknown") {
        assert.ok(!h.nodes().some((n) => n.props.id === "file-cancel"));
        const check = h.id("file-check-stage-cancel");
        assert.equal(check.props.disabled, true);
        await click(check);
        await click(oldCancel);
        assert.equal(
          h.calls.filter((call) => call.path.endsWith("/cancel")).length,
          1,
        );
        assert.equal(
          h.calls.filter((call) => call.path.endsWith("/read")).length,
          0,
        );
      } else {
        assert.ok(h.id("file-cancel"));
        assert.ok(
          !h.nodes().some((n) => n.props.id === "file-check-stage-cancel"),
        );
      }
      assert.equal(h.vm.c.stageRecord.status, "discarding");
      assert.equal(h.vm.c.selected, file);
    },
  );
}

test("cancelling a separate upload does not retract a verified browser download", async (t) => {
  const { click } = await import("./auth-static-harness.ts");
  const item = p().after;
  const draft = new File([], "separate-draft.txt");
  const stage = {
    id: p().stageId,
    name: draft.name,
    bytes: draft.size,
    status: "reserved",
    sha256: null,
    expiresAt: p().expiresAt,
  };
  const h = setup((path, body) => {
    if (path === "/api/files/stages") return stage;
    if (path === "/api/files/stages/cancel") {
      assert.deepEqual(body, { stageId: stage.id });
      return { cancelled: true };
    }
    return { ...snapshot(), items: [item] };
  });
  const revoked: string[] = [];
  const handedOff: Array<[string, string]> = [];
  const url = "blob:already-handed-to-browser";
  const originalDocument = globalThis.document;
  let pendingDownload: AbortSignal | undefined;
  let completeDownload: (() => void) | undefined;
  let downloadCount = 0;
  t.after(() => {
    completeDownload?.();
    h.unmount();
    globalThis.document = originalDocument;
  });
  t.mock.method(URL, "createObjectURL", () => url);
  t.mock.method(URL, "revokeObjectURL", (value: string) => revoked.push(value));
  globalThis.document = {
    ...originalDocument,
    createElement: () => {
      const anchor = {
        href: "",
        download: "",
        click() {
          handedOff.push([anchor.href, anchor.download]);
        },
      };
      return anchor;
    },
  } as any;
  h.props.transport.upload = async () => ({
    ...stage,
    status: "ready",
    sha256: item.sha256,
  });
  h.props.transport.download = async (_: unknown, signal: AbortSignal) => {
    if (++downloadCount === 2) {
      pendingDownload = signal;
      await new Promise<void>((resolve) => {
        completeDownload = resolve;
      });
    }
    return new Blob([]);
  };
  await flush();
  await click(h.id("file-download-" + item.id));
  assert.deepEqual(handedOff, [[url, item.name]]);
  h.id("file-picker").props.onChange({ target: { files: [draft] } });
  await flush();
  const form = h
    .nodes()
    .find((node) => node.type === "form" && node.contains(h.id("file-upload")));
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(h.vm.c.stageRecord.status, "ready");
  const pending = click(h.id("file-download-" + item.id));
  await flush();
  assert.equal(pendingDownload?.aborted, false);
  await click(h.id("file-cancel"));
  assert.equal(h.vm.c.stageRecord, null);
  assert.equal(
    pendingDownload?.aborted,
    true,
    "cancelled unfinished download must not survive",
  );
  completeDownload?.();
  await pending;
  assert.deepEqual(
    revoked,
    [],
    "upload cancellation must not retract a separately authorized browser download",
  );
  assert.deepEqual(
    handedOff,
    [[url, item.name]],
    "the download was not handed off again",
  );
  assert.equal(
    h.calls.filter((call) => call.path.endsWith("/cancel")).length,
    1,
  );
  h.props.sessionStamp = "replacement-session";
  await flush();
  assert.deepEqual(
    revoked,
    [url],
    "a real session change still retires the old handoff",
  );
});

test("mounted explicit download cancel settles only its attempt, preserves prior handoff, and allows a fresh manual download", async (t) => {
  const { click } = await import("./auth-static-harness.ts");
  const item = p().after;
  const h = setup(() => ({ ...snapshot(), items: [item] }));
  const created: string[] = [];
  const revoked: string[] = [];
  let handedOff = 0;
  t.mock.method(URL, "createObjectURL", () => {
    const url = "blob:owned-" + (created.length + 1);
    created.push(url);
    return url;
  });
  t.mock.method(URL, "revokeObjectURL", (url: string) => revoked.push(url));
  const doc = globalThis.document;
  let readonlyArrayBufferEntered = false;
  let settle: (() => void) | undefined;
  const attempts: { signal: AbortSignal; report: (event: any) => void }[] = [];
  h.props.transport.download = async (
    _item: any,
    signal: AbortSignal,
    report: (event: any) => void,
  ) => {
    attempts.push({ signal, report });
    const result = new Blob([]);
    if (attempts.length === 2) {
      result.arrayBuffer = async () => {
        readonlyArrayBufferEntered = true;
        await new Promise<void>((resolve) => {
          settle = resolve;
        });
        return new ArrayBuffer(0);
      };
    }
    return result;
  };
  const node = (id: string) => h.nodes().find((n: any) => n.props.id === id);
  const launch = () =>
    h
      .nodes()
      .find(
        (n: any) => n.type === "button" && n.text === fileMessages.en.download,
      )!;
  let pending: Promise<void> | undefined;
  let cancelling: Promise<void> | undefined;
  await flush();
  globalThis.document = {
    createElement: () => ({
      click() {
        handedOff++;
      },
    }),
  } as any;
  const admittedBefore = h.calls.length;
  try {
    assert.equal(node("file-cancel-download"), undefined);
    await click(launch());
    assert.equal(handedOff, 1);
    pending = click(launch());
    await until(() => readonlyArrayBufferEntered);
    assert.equal(
      node("file-request-status")?.text,
      fileMessages.en.downloadVerifying,
    );
    assert.equal(node("file-cancel-download")?.text, "Cancel this download");
    node("file-cancel-download")!.focus();
    cancelling = click(node("file-cancel-download")!);
    await flush();
    assert.ok(attempts[1]!.signal.aborted);
    assert.ok(!attempts[0]!.signal.aborted);
    assert.equal(
      node("file-request-status")?.text,
      fileMessages.en.downloadStopping,
    );
    assert.equal(node("file-download-count"), undefined);
    assert.equal(launch().props.disabled, true);
    assert.equal(created.length, 1);
    assert.deepEqual(revoked, []);
    settle!();
    await pending;
    await cancelling;
    assert.equal(node("file-cancel-download"), undefined);
    assert.equal(node("file-retry-download"), undefined);
    assert.equal(h.focused, "file-download-" + item.id);
    assert.ok(h.text().includes(fileMessages.en.downloadCancelled));
    assert.ok(!h.text().includes(fileMessages.en.handedOff));
    assert.equal(attempts.length, 2);
    assert.equal(
      h.calls.length,
      admittedBefore,
      "no new server request for cancel",
    );
    await click(launch());
    assert.equal(attempts.length, 3);
    assert.ok(!attempts[2]!.signal.aborted);
    assert.equal(handedOff, 2);
    assert.deepEqual(revoked, []);
  } finally {
    settle?.();
    await pending;
    await cancelling;
    h.unmount();
    globalThis.document = doc;
  }
});

test("mounted download cancellation wins interruption and never takes newly moved focus", async () => {
  const { click } = await import("./auth-static-harness.ts");
  const h = setup(() => ({
    ...snapshot(),
    items: [{ ...p().after, bytes: 3 }],
  }));
  let release: (() => void) | undefined;
  let signal: AbortSignal | undefined;
  let pending: Promise<void> | undefined;
  let cancelled: Promise<void> | undefined;
  h.props.transport.download = async (
    _: any,
    current: AbortSignal,
    report: (event: any) => void,
  ) => {
    signal = current;
    report({ stage: "receiving", received: 1 });
    await new Promise<void>((resolve) => {
      release = resolve;
    });
    throw new FileDownloadInterrupted();
  };
  const node = (id: string) => h.nodes().find((n: any) => n.props.id === id);
  try {
    await flush();
    pending = click(node("file-download-" + p().after.id)!);
    await until(() => !!release);
    for (const locale of locales) {
      h.props.locale = locale;
      await flush();
      assert.equal(
        node("file-cancel-download")?.text,
        fileMessages[locale].cancelDownload,
      );
    }
    h.props.locale = "en";
    await flush();
    node("file-cancel-download")!.focus();
    cancelled = click(node("file-cancel-download")!);
    await flush();
    assert.ok(signal?.aborted);
    node("file-search")!.focus();
    release!();
    await pending;
    await cancelled;
    assert.equal(h.focused, "file-search");
    assert.equal(node("file-retry-download"), undefined);
    assert.equal(node("file-workflow-error"), undefined);
    assert.ok(h.text().includes(fileMessages.en.downloadCancelled));
  } finally {
    release?.();
    await pending;
    await cancelled;
    h.unmount();
  }
});

test("loss of local file management retires the prior catalog until the same store is read again", async (t) => {
  const previous = historySnapshot();
  let reply: () => unknown = () => previous;
  const h = setup(() => reply());
  t.after(h.unmount);
  await awaitHistoryLoad(h, previous);
  await flush();
  const row = () =>
    h.nodes().find((n) => n.props.id === "file-download-" + p().after.id);
  const history = () =>
    h.nodes().find((n) => n.props.id === "file-history-filter");
  const old = row();
  assert.ok(old && history());
  const draft = new File(["x"], "draft.txt");
  h.vm.c.select(draft, draft.name);
  h.props.canManage = false;
  await flush();
  assert.ok(h.text().includes(fileMessages.en.forbidden));
  assert.ok(!row() && !history());
  assert.ok(!h.text().includes(p().after.name));
  assert.ok(!h.text().includes(fileMessages.en.empty));
  assert.equal(h.vm.c.selected, draft);
  reply = () => {
    throw Error("offline");
  };
  h.props.canManage = true;
  await flush();
  assert.ok(!row() && !history());
  assert.ok(h.text().includes(fileMessages.en.offline));
  let downloads = 0;
  h.props.transport.download = async () => {
    downloads++;
    throw Error("offline");
  };
  await old.props.onClick();
  assert.equal(downloads, 0);
  assert.ok(h.id("file-picker").parent!.parent!.props.disabled);
  await h.vm.c.stage();
  const other = { ...snapshot(), storeId: "fs-" + "9".repeat(32) };
  assert.notEqual(other.storeId, previous.storeId);
  reply = () => other;
  await h.id("file-refresh").props.onClick();
  await flush();
  assert.equal(h.vm.c.error, "files_conflict");
  assert.ok(!row() && !history());
  reply = () => previous;
  await h.id("file-refresh").props.onClick();
  await awaitHistoryLoad(h, previous);
  await flush();
  assert.ok(row() && history());
  assert.equal(h.vm.c.selected, draft);
  assert.deepEqual(
    h.calls.map((c) => c.path),
    Array(4).fill("/api/files"),
  );
});

test("withdrawn local file access keeps the original unknown publication for explicit readback", async (t) => {
  const verified = historySnapshot();
  let connected = true;
  let checked = false;
  const h = setup((path) => {
    if (path === "/api/files/preview") return p();
    if (path === "/api/files/execute") throw Error("lost");
    if (path === "/api/files/receipt") {
      checked = true;
      return verified.receipts[0];
    }
    if (!connected) throw Error("offline");
    return checked ? verified : snapshot();
  });
  t.after(h.unmount);
  await flush();
  const c = h.vm.c;
  c.select(new File([], p().after.name), p().after.name);
  c.stageRecord = {
    id: p().stageId,
    name: p().after.name,
    bytes: 0,
    sha256: p().after.sha256,
    status: "ready",
    expiresAt: p().expiresAt,
  };
  await c.previewPublish();
  await c.approve();
  assert.ok(c.unknown && c.recovery);
  const evidence = JSON.stringify(c.recovery);
  h.props.canManage = false;
  await flush();
  assert.equal(c.snapshot, null);
  assert.ok(h.id("file-check").props.disabled);
  connected = false;
  h.props.canManage = true;
  await flush();
  assert.equal(JSON.stringify(c.recovery), evidence);
  assert.ok(c.unknown);
  assert.ok(!h.id("file-check").props.disabled);
  connected = true;
  await h.id("file-check").props.onClick();
  await awaitHistoryLoad(h, verified);
  assert.equal(c.recovery, null);
  assert.equal(c.unknown, false);
  assert.deepEqual(
    h.calls.map((call) => call.path),
    [
      "/api/files",
      "/api/files/preview",
      "/api/files/execute",
      "/api/files",
      "/api/files/receipt",
      "/api/files",
    ],
  );
});

for (const mode of ["review", "late", "unchanged", "sent", "lost"]) {
  test("first Files setup, unchanged core version: " + mode, async (t) => {
    const plan = {
      id: "6".repeat(48),
      operation: "files.initialize",
      version: 37,
      identityVersion: 7,
      storeId: "fs-" + "7".repeat(32),
      schemaFloor: 19,
      expiresAt: new Date(Date.now() + 90000).toISOString(),
      digest: "7".repeat(64),
    };
    const receipt = {
      id: "8".repeat(48),
      planId: plan.id,
      operation: plan.operation,
      actor: "owner",
      digest: plan.digest,
      version: 37,
      status: "succeeded",
      at: new Date().toISOString(),
    };
    let release!: () => void;
    const pause = new Promise<void>((resolve) => {
      release = resolve;
    });
    const h = setup(async (path) => {
      if (path.endsWith("initialize/preview")) {
        if (mode === "late") await pause;
        return plan;
      }
      if (path.endsWith("initialize/execute")) {
        if (mode === "sent") await pause;
        if (mode === "lost") throw Error("lost");
        return receipt;
      }
      if (path.endsWith("initialize/receipt")) return receipt;
      if (path.endsWith("initialize/cancel")) return { cancelled: true };
      return snapshot();
    });
    t.after(() => h.unmount());
    h.props.initialized = false;
    await flush();
    h.calls.length = 0;
    const c = h.vm.c;
    const preview = c.initializePreview(h.props.mainVersion);
    if (mode !== "late") {
      await preview;
      assert.equal(c.initPlan?.id, plan.id);
    }
    if (mode === "unchanged") {
      h.props.locale = "zh-Hans";
      await flush();
      assert.equal(c.initPlan?.id, plan.id);
      await c.initializeApprove();
      assert.equal(c.notice, "initialized");
      assert.equal(
        h.calls.filter((x) => x.path.endsWith("initialize/execute")).length,
        1,
      );
      return;
    }
    if (mode === "sent" || mode === "lost") {
      const execute = c.initializeApprove();
      if (mode === "lost") await execute;
      h.props.initialized = true;
      await flush();
      assert.equal(c.recovery?.planId, plan.id);
      assert.equal(c.unknown, true);
      assert.notEqual(c.notice, "initialized");
      assert.equal(
        h.calls.some((x) => x.path.endsWith("initialize/receipt")),
        false,
      );
      release();
      await execute;
      if (mode === "lost") await c.initializeCheckReceipt();
      assert.equal(c.unknown, false);
      assert.equal(c.notice, "initialized");
      assert.equal(
        h.calls.filter((x) => x.path.endsWith("initialize/execute")).length,
        1,
      );
      return;
    }
    // Another tab completed setup. Gateway publishes ready without incrementing version.
    h.props.initialized = true;
    await flush();
    release();
    await preview;
    await flush();
    await c.initializeApprove();
    assert.equal(
      h.calls.some((x) => x.path.endsWith("initialize/execute")),
      false,
    );
    assert.equal(c.initPlan, null);
    assert.equal(c.awaiting, false);
    assert.equal(c.unknown, false);
    assert.equal(c.snapshot?.storeId, snapshot().storeId);
    assert.deepEqual(
      h.calls.map((x) => x.path),
      ["/api/files/initialize/preview", "/api/files"],
    );
  });
}

for (const operation of ["trash", "restore"] as const) {
  test(
    "committed catalog barrier after " +
      operation +
      " preserves review without stale actions",
    async (t) => {
      const { click, set } = await import("./auth-static-harness.ts");
      const { filePlanDigest } = await import("../src/file-browser-model.ts");
      const before = { ...renameSource(), trashed: operation === "restore" };
      const after = { ...before, revision: 2, trashed: !before.trashed };
      const plan = { ...(await renameFixture()), operation, before, after };
      plan.digest = await filePlanDigest(plan, 2);
      const receipt = { ...renameReceipt(plan), operation };
      const old = { ...renameCatalog(), items: [before] };
      const fresh = {
        ...renameCatalog(),
        version: 4,
        items: [after],
        receipts: [receipt],
      };
      let current: any = old,
        downloads = 0;
      const h = setup((path) => {
        if (path === "/api/files") {
          if (!current) throw Error("offline");
          return current;
        }
        if (path.endsWith("/preview")) return plan;
        if (path.endsWith("/execute")) {
          current = null;
          if (operation === "restore") throw Error("lost");
          return receipt;
        }
        if (path.endsWith("/receipt")) return receipt;
        throw Error("unexpected " + path);
      });
      t.after(h.unmount);
      h.props.transport.download = async () => {
        downloads++;
        throw Error("unexpected");
      };
      await until(() => !!h.vm.c.snapshot && !h.vm.c.pending);
      if (before.trashed) await set(h.id("file-filter"), "trash");
      const action = "file-action-" + before.id;
      const stale = h.id(action).props.onClick;
      await click(h.id(action));
      await until(() => !!h.vm.c.plan && !h.vm.c.pending);
      await click(await reviewButton(h, "execute"));
      await until(() => !h.vm.c.pending);
      if (operation === "restore") {
        assert.equal(h.vm.c.unknown, true);
        await click(h.id("file-check"));
      }
      await until(() => !h.vm.c.pending && h.vm.c.notice === "committed");
      const checkLocked = async () => {
        assert.equal(h.vm.c.unknown, false);
        assert.equal(h.vm.c.recovery, null);
        assert.equal(h.vm.c.notice, "committed");
        assert.equal(h.vm.c.snapshot.version, 3);
        assert.equal(
          h.id(action).props.disabled,
          true,
          "old file cannot be approved twice",
        );
        if (!before.trashed) {
          assert.ok(h.id("file-download-" + before.id).props.disabled);
          assert.ok(h.id(renamedAction()).props.disabled);
          assert.ok(
            !h
              .nodes()
              .some((n: any) => n.props.id === "file-verify-copy-" + before.id),
          );
        }
        assert.ok(h.id("file-catalog-pending"));
        assert.ok(!h.id("file-refresh").props.disabled);
        const count = h.calls.length;
        await stale();
        await h.vm.c.download(before);
        assert.equal(downloads, 0);
        assert.equal(h.calls.length, count);
      };
      await checkLocked();
      for (const bad of [
        old,
        { ...old, version: 4 },
        { ...fresh, storeId: "fs-" + "b".repeat(32), receipts: [] },
      ]) {
        current = bad;
        await click(h.id("file-refresh"));
        await until(() => !h.vm.c.pending);
        await checkLocked();
      }
      h.props.canManage = false;
      await flush();
      assert.equal(h.vm.c.snapshot, null);
      assert.ok(
        !h.nodes().some((n: any) => n.props.id === "file-catalog-pending"),
      );
      current = old;
      h.props.canManage = true;
      await flush();
      await until(() => !h.vm.c.pending);
      assert.equal(h.vm.c.snapshot, null);
      assert.equal(h.vm.c.locked, true);
      assert.equal(h.vm.c.notice, "committed");
      current = fresh;
      await click(h.id("file-refresh"));
      await until(() => !h.vm.c.pending);
      await set(h.id("file-filter"), after.trashed ? "trash" : "active");
      assert.equal(h.vm.c.snapshot.version, 4);
      assert.ok(!h.id(action).props.disabled);
      current = old;
      await click(h.id("file-refresh"));
      await until(() => !h.vm.c.pending);
      assert.equal(h.vm.c.snapshot.version, 4);
      assert.ok(h.id(action).props.disabled);
      current = { ...fresh, version: 6 };
      await click(h.id("file-refresh"));
      await until(() => !h.vm.c.pending);
      assert.equal(h.vm.c.snapshot.version, 6);
      assert.ok(!h.id(action).props.disabled);
      current = fresh;
      await click(h.id("file-refresh"));
      await until(() => !h.vm.c.pending);
      assert.equal(h.vm.c.snapshot.version, 6);
      assert.ok(h.id(action).props.disabled);
      if (operation === "restore") h.props.identityVersion = 8;
      else h.props.sessionStamp = "fresh session";
      await flush();
      assert.equal(h.vm.c.snapshot, null);
      assert.equal(h.vm.c.notice, "");
      assert.ok(
        !h.nodes().some((n: any) => n.props.id === "file-catalog-pending"),
      );
      current = { ...old, storeId: "fs-" + "c".repeat(32) };
      await click(h.id("file-refresh"));
      await until(() => !h.vm.c.pending);
      assert.equal(h.vm.c.snapshot.storeId, current.storeId);
      assert.equal(h.vm.c.locked, false);
      assert.equal(
        h.calls.filter((x) => x.path.endsWith("/execute")).length,
        1,
      );
      assert.equal(
        h.calls.filter((x) => x.path.endsWith("/preview")).length,
        1,
      );
    },
  );
}
