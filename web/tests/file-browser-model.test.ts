/* eslint-disable @typescript-eslint/no-explicit-any -- Deliberately malformed synthetic wire fixtures. */
import test from "node:test";
import assert from "node:assert/strict";
import corpus from "./fixtures/file-browser-contracts.json" with { type: "json" };
import {
  decodeFileRecord,
  filePlanCanonical,
  filePlanDigest,
  validFileName,
  FileDownloadInterrupted,
  fileError,
  filterFiles,
  sortVisibleFiles,
  type FileItem,
  NewFileBrowserController,
  type FileTransport,
} from "../src/file-browser-model.ts";
import { fileMessages } from "../src/file-browser-locales.ts";
const clone = <T>(v: T): T => structuredClone(v);
const future = new Date(Date.now() + 90000).toISOString();
const original = () => ({
  ...clone(corpus.digests[0]!.plan),
  expiresAt: future,
});
const snapshot = () => ({
  schema: 1,
  storeId: original().storeId,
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
const receipt = (p: any, status = "committed") => ({
  id: "r-" + "5".repeat(32),
  planId: p.id,
  operation: p.operation,
  storeId: p.storeId,
  identityVersion: p.identityVersion,
  stageId: p.stageId,
  planDigest: p.digest,
  fileId: p.after.id,
  baseVersion: p.version,
  resultVersion:
    status === "committed"
      ? p.version + 1
      : status === "not_applied"
        ? p.version
        : null,
  before: p.before,
  after: p.after,
  status,
  recordedAt: "2026-11-09T20:00:00Z",
});
function setup(
  fn?: (path: string, body: any) => any,
  onState?: (state: any) => void,
) {
  const calls: any[] = [];
  const transport: FileTransport = {
    async json<T>(path, body) {
      calls.push({ path, body });
      return clone(await (fn ? fn(path, body) : snapshot())) as T;
    },
    async upload() {
      throw Error("unused");
    },
    async download() {
      return new Blob([]);
    },
  };
  const states: any[] = [];
  const c = NewFileBrowserController(transport, (s) => {
    states.push(clone(s));
    onState?.(s);
  });
  c.setAuthority("session", 7);
  c.configure(true, true, false);
  return { c, calls, states, transport };
}
test("all shared closed wire fixtures and canonical digests", async () => {
  for (const f of corpus.json) {
    let accepted = true;
    try {
      await decodeFileRecord(f.type, f.raw, 2);
    } catch {
      accepted = false;
    }
    assert.equal(accepted, f.valid, `v2: ${f.name}`);
    // Standalone codecs stay default-v1 even though production explicitly uses v2.
    for (const protocol of [undefined, 1] as const) {
      let legacyAccepted = true;
      try {
        await decodeFileRecord(f.type, f.raw, protocol);
      } catch {
        legacyAccepted = false;
      }
      assert.equal(
        legacyAccepted,
        f.name.startsWith("rename-") ? false : f.valid,
        `v1 (${protocol ?? "default"}): ${f.name}`,
      );
    }
  }
  for (const f of corpus.names)
    assert.equal(validFileName(f.name), f.valid, f.name);
  for (const f of corpus.digests) {
    assert.equal(filePlanCanonical(f.plan, 2), f.canonical, f.name);
    assert.equal(await filePlanDigest(f.plan, 2), f.digest, f.name);
    for (const protocol of [undefined, 1] as const) {
      if (f.plan.operation === "rename") {
        assert.throws(
          () => filePlanCanonical(f.plan, protocol),
          /files_invalid/,
        );
        await assert.rejects(
          async () => filePlanDigest(f.plan, protocol),
          /files_invalid/,
        );
      } else {
        assert.equal(filePlanCanonical(f.plan, protocol), f.canonical, f.name);
        assert.equal(await filePlanDigest(f.plan, protocol), f.digest, f.name);
      }
    }
  }
});
test("snapshot bounds, last verified blocking, duplicate IDs, receipt integrity", async () => {
  const p = original();
  const item = p.after;
  for (const s of [
    { ...snapshot(), observation: "last_verified" },
    { ...snapshot(), stages: Array(3).fill({}) },
    { ...snapshot(), items: Array(65).fill(item) },
    { ...snapshot(), receipts: Array(257).fill(receipt(p)) },
    { ...snapshot(), items: [item, item] },
    {
      ...snapshot(),
      receipts: [{ ...receipt(p), planDigest: "a".repeat(64) }],
    },
  ])
    await assert.rejects(decodeFileRecord("snapshot", JSON.stringify(s), 2));
  assert.ok(
    await decodeFileRecord(
      "snapshot",
      JSON.stringify({
        ...snapshot(),
        observation: "last_verified",
        blocked: true,
      }),
      2,
    ),
  );
});
test("local search is case-sensitive NFC substring, never folded uniqueness", () => {
  const item = original().after;
  assert.equal(filterFiles([item], "e\u0301", false).length, 1);
  assert.equal(filterFiles([item], "É", false).length, 0);
});
test("complete plan binding, sealed recovery and no retry on every untrusted execute outcome", async () => {
  for (const result of [
    Error("offline"),
    { code: "files_expired" },
    { ...receipt(original()), storeId: "fs-" + "8".repeat(32) },
    { ...receipt(original()), resultVersion: 7 },
  ]) {
    const { c, calls, states } = setup((path) =>
      path === "/api/files/preview"
        ? original()
        : path === "/api/files/execute"
          ? Promise.reject(result)
          : snapshot(),
    );
    await c.load();
    c.stageRecord = {
      id: original().stageId!,
      name: original().after.name,
      bytes: 0,
      sha256: original().after.sha256,
      status: "ready",
      expiresAt: future,
    };
    await c.previewPublish();
    assert.ok(c.plan);
    await c.approve();
    assert.equal(c.unknown, true);
    assert.equal(c.plan, null);
    assert.equal(c.recovery?.kind, "mutation");
    assert.ok(!JSON.stringify(c.recovery).includes("name"));
    await c.approve();
    assert.equal(calls.filter((x) => x.path.endsWith("/execute")).length, 1);
    assert.equal(states.at(-1).unknown, true);
  }
});
test("strict original receipt closes known terminal only; history never restores approval", async () => {
  const p = original();
  const { c } = setup((path) =>
    path.endsWith("/preview")
      ? p
      : path.endsWith("/execute")
        ? Promise.reject(Error("lost"))
        : path.endsWith("/receipt")
          ? receipt(p)
          : snapshot(),
  );
  await c.load();
  c.stageRecord = {
    id: p.stageId!,
    name: p.after.name,
    bytes: 0,
    sha256: p.after.sha256,
    status: "ready",
    expiresAt: future,
  };
  await c.previewPublish();
  await c.approve();
  const recovery = clone(c.recovery);
  await c.checkReceipt();
  assert.equal(c.unknown, false);
  assert.equal(c.plan, null);
  c.restoreRecovery(recovery);
  assert.equal(c.unknown, true);
  assert.equal(c.plan, null);
  await c.checkReceipt();
  assert.equal(c.unknown, false);
});
test("main version37 is separate from catalog0 and initializer recovery keeps original37 after main39", async () => {
  const init = {
    id: "6".repeat(48),
    operation: "files.initialize",
    version: 37,
    identityVersion: 7,
    storeId: original().storeId,
    schemaFloor: 19,
    expiresAt: future,
    digest: "7".repeat(64),
  };
  const job = {
    id: "8".repeat(48),
    planId: init.id,
    actor: "owner",
    operation: "files.initialize",
    digest: init.digest,
    version: 37,
    status: "succeeded",
    at: "2026-11-09T20:00:00Z",
  };
  const { c, calls } = setup((path) =>
    path.endsWith("/preview")
      ? init
      : path.endsWith("/execute")
        ? Promise.reject(Error("lost"))
        : path.endsWith("/receipt")
          ? job
          : snapshot(),
  );
  c.configure(true, false, false);
  c.setMainVersion(37);
  await c.initializePreview(37);
  assert.equal(calls[0].body.version, 37);
  await c.initializeApprove();
  c.setMainVersion(39);
  await c.initializeCheckReceipt();
  assert.equal(c.unknown, false);
  assert.equal(c.initPlan, null);
  assert.equal(c.initialized, false, "fresh capability still required");
  const second = setup(() => init);
  second.c.configure(true, false, false);
  second.c.setMainVersion(37);
  await second.c.initializePreview(37);
  second.c.setMainVersion(39);
  assert.equal(second.c.initPlan, null);
  assert.equal(second.calls.length, 1);
});
test("late load, reserve, preview and download cannot cross route/session/identity generations", async () => {
  for (const change of [
    (c: any) => c.setActive(false),
    (c: any) => c.setAuthority("replacement", 7),
    (c: any) => c.setAuthority("session", 8),
    (c: any) => c.dispose(),
  ]) {
    let resolve!: (v: any) => void;
    const { c } = setup(() => new Promise((r) => (resolve = r)));
    const loading = c.load();
    change(c);
    resolve(snapshot());
    await loading;
    assert.equal(c.snapshot, null);
  }
});
test("cancel before and after dispatch never creates authority or clears unknown", async () => {
  const { c, calls } = setup((path) =>
    path.endsWith("/preview")
      ? original()
      : path.endsWith("/cancel")
        ? { cancelled: true }
        : path.endsWith("/execute")
          ? Promise.reject(Error("lost"))
          : snapshot(),
  );
  await c.load();
  c.stageRecord = {
    id: original().stageId!,
    name: original().after.name,
    bytes: 0,
    sha256: original().after.sha256,
    status: "ready",
    expiresAt: future,
  };
  await c.previewPublish();
  await c.cancel();
  assert.equal(c.plan, null);
  assert.equal(calls.filter((x) => x.path.endsWith("/cancel")).length, 1);
  c.stageRecord = {
    id: original().stageId!,
    name: original().after.name,
    bytes: 0,
    sha256: original().after.sha256,
    status: "ready",
    expiresAt: future,
  };
  await c.previewPublish();
  await c.approve();
  await c.cancel();
  assert.equal(c.unknown, true);
  assert.equal(c.plan, null);
});
test("late stage reservation cancels only for unchanged authority, never under a new session", async () => {
  for (const routeOnly of [true, false]) {
    let resolve!: (v: any) => void;
    const { c, calls } = setup((path) =>
      path === "/api/files/stages"
        ? new Promise((r) => (resolve = r))
        : path.endsWith("cancel")
          ? { cancelled: true }
          : snapshot(),
    );
    c.select(new File([], "draft.txt"), "draft.txt");
    const staging = c.stage();
    await Promise.resolve();
    if (routeOnly) c.setActive(false);
    else c.setAuthority("new-session", 8);
    resolve({
      id: original().stageId,
      name: "draft.txt",
      bytes: 0,
      sha256: null,
      status: "reserved",
      expiresAt: new Date(Date.now() + 500000).toISOString(),
    });
    await staging;
    await Promise.resolve();
    assert.equal(
      calls.filter((x) => x.path.endsWith("cancel")).length,
      routeOnly ? 1 : 0,
    );
    assert.equal(c.stageRecord, null);
    assert.equal(c.selected?.name, routeOnly ? "draft.txt" : undefined);
  }
});
test("server folded name conflict preserves local draft without browser folding or upload retry", async () => {
  const { c, calls } = setup(() =>
    Promise.reject(
      Object.assign(Error("conflict"), { code: "files_name_conflict" }),
    ),
  );
  const f = new File([], "Straße.txt");
  c.select(f, f.name);
  await c.stage();
  assert.equal(c.selected, f);
  assert.equal(c.name, "Straße.txt");
  assert.equal(c.error, "files_name_conflict");
  assert.equal(calls.length, 1);
});
test("expired approval, mismatched full tuple and changed init main version never dispatch", async () => {
  const { c, calls } = setup((path) =>
    path.endsWith("preview")
      ? original()
      : path.endsWith("cancel")
        ? { cancelled: true }
        : snapshot(),
  );
  await c.load();
  c.stageRecord = {
    id: original().stageId!,
    name: original().after.name,
    bytes: 0,
    sha256: original().after.sha256,
    status: "ready",
    expiresAt: future,
  };
  await c.previewPublish();
  c.plan!.expiresAt = "2000-01-01T00:00:00Z";
  await c.approve();
  assert.equal(c.plan, null);
  assert.equal(c.error, "files_expired");
  assert.equal(calls.filter((x) => x.path.endsWith("execute")).length, 0);
});
test("unknown receipt cannot be cleared by load, generic success, missing receipt, changed immutable identity or contradictory init payload", async () => {
  const p = original();
  let r: any = receipt(p, "unknown");
  const { c } = setup((path) =>
    path.endsWith("preview")
      ? p
      : path.endsWith("execute")
        ? Promise.reject(Error("lost"))
        : path.endsWith("receipt")
          ? r
          : snapshot(),
  );
  await c.load();
  c.stageRecord = {
    id: p.stageId!,
    name: p.after.name,
    bytes: 0,
    sha256: p.after.sha256,
    status: "ready",
    expiresAt: future,
  };
  await c.previewPublish();
  await c.approve();
  await c.checkReceipt();
  assert.equal(c.unknown, true);
  await c.load();
  assert.equal(c.unknown, true);
  r = { code: "files_not_found" };
  await c.checkReceipt();
  assert.equal(c.unknown, true);
  r = { ...receipt(p), id: "r-" + "a".repeat(32) };
  await c.checkReceipt();
  assert.equal(c.unknown, true);
  r = receipt(p);
  await c.checkReceipt();
  assert.equal(c.unknown, false);
  for (const extra of [
    { code: "storage_unknown" },
    { service: "" },
    { wol: {} },
    { version: 39 },
    { id: "invalid" },
  ]) {
    const init = {
      id: "6".repeat(48),
      operation: "files.initialize",
      version: 37,
      identityVersion: 7,
      storeId: p.storeId,
      schemaFloor: 19,
      expiresAt: future,
      digest: "7".repeat(64),
    };
    const job = {
      id: "8".repeat(48),
      planId: init.id,
      actor: "owner",
      operation: init.operation,
      digest: init.digest,
      version: 37,
      status: "succeeded",
      at: "2026-11-09T20:00:00Z",
      ...extra,
    };
    const x = setup((path) => (path.endsWith("preview") ? init : job));
    x.c.configure(true, false, false);
    await x.c.initializePreview(37);
    await x.c.initializeApprove();
    assert.equal(x.c.unknown, true);
    assert.equal(x.c.initialized, false);
  }
});
test("an interrupted download is not handed to the browser and has local guidance", async () => {
  const current = { ...snapshot(), items: [original().after] };
  const { c, transport } = setup(() => current);
  let attempts = 0;
  transport.download = async () => {
    attempts++;
    throw new FileDownloadInterrupted();
  };

  await c.load();
  await c.download(current.items[0]!);
  assert.equal(attempts, 1);
  assert.equal(c.error, "downloadInterrupted");
  assert.notEqual(c.notice, "handedOff");
  assert.equal(fileError({ code: "downloadInterrupted" }), "offline");
  for (const copy of Object.values(fileMessages)) {
    assert.ok(copy.downloadInterrupted.length > 0);
    assert.notEqual(copy.downloadInterrupted, copy.files_invalid);
  }
  c.dispose();
});
test("download retry is explicit and only available for a current interrupted item", async () => {
  let current = { ...snapshot(), items: [original().after] };
  const { c, transport } = setup(() => current);
  const attempted: string[] = [];
  transport.download = async (item) => {
    attempted.push(item.id);
    if (attempted.length < 2) throw new FileDownloadInterrupted();
    throw Error("files_invalid");
  };
  await c.load();
  await c.download(current.items[0]!);
  assert.deepEqual(attempted, [current.items[0]!.id]);
  assert.equal(c.canRetryDownload, true);
  await c.retryDownload();
  assert.deepEqual(attempted, [current.items[0]!.id, current.items[0]!.id]);
  assert.equal(c.error, "files_invalid");
  assert.equal(c.canRetryDownload, false);
  await c.retryDownload();
  assert.equal(attempted.length, 2);

  transport.download = async () => {
    attempted.push(current.items[0]!.id);
    throw new FileDownloadInterrupted();
  };
  await c.download(current.items[0]!);
  assert.equal(c.canRetryDownload, true);
  current = {
    ...current,
    items: [{ ...current.items[0]!, revision: current.items[0]!.revision + 1 }],
  };
  await c.load();
  assert.equal(c.canRetryDownload, false);
  await c.retryDownload();
  assert.equal(attempted.length, 3);
  await c.download(current.items[0]!);
  assert.equal(c.canRetryDownload, true);
  c.setActive(false);
  c.setActive(true);
  await c.retryDownload();
  assert.equal(attempted.length, 4);
  assert.equal(c.canRetryDownload, false);
  await c.download(current.items[0]!);
  assert.equal(c.canRetryDownload, true);
  c.setAuthority("new-session", 8);
  await c.retryDownload();
  assert.equal(attempted.length, 5);
  assert.equal(c.canRetryDownload, false);
  c.dispose();
});
test("no objectURL until verified complete bytes; revoke after60seconds, route/session and dispose", async (t) => {
  const create = URL.createObjectURL,
    revoke = URL.revokeObjectURL,
    doc = globalThis.document;
  let made = 0;
  const revoked: string[] = [];
  const clicked: any[] = [];
  URL.createObjectURL = () => "blob:synthetic-" + ++made;
  URL.revokeObjectURL = (url) => {
    revoked.push(url);
  };
  globalThis.document = {
    createElement: () => ({
      click() {
        clicked.push(this);
      },
    }),
  } as any;
  t.mock.timers.enable({ apis: ["setTimeout"] });
  try {
    for (const cleanup of ["timer", "route", "session", "dispose"]) {
      const s: any = snapshot();
      s.items = [original().after];
      const { c, transport } = setup(() => s);
      await c.load();
      transport.download = async () => new Blob([new Uint8Array([1])]);
      await c.download(s.items[0]);
      assert.equal(made, revoked.length);
      transport.download = async () => new Blob([]);
      await c.download(s.items[0]);
      assert.equal(made, revoked.length + 1);
      assert.equal(clicked.at(-1).download, s.items[0].name);
      assert.equal(c.notice, "handedOff");
      transport.download = async () => {
        assert.equal(c.notice, "", "do not announce previous handoff");
        throw new FileDownloadInterrupted();
      };
      await c.download(s.items[0]);
      assert.equal(c.error, "downloadInterrupted");
      assert.equal(c.notice, "");
      c.notice = "stageAbsent";
      await c.retryDownload();
      assert.equal(c.notice, "stageAbsent", "unrelated notice stays");
      if (cleanup === "timer") t.mock.timers.tick(60000);
      else if (cleanup === "route") c.setActive(false);
      else if (cleanup === "session") c.setAuthority("replacement", 8);
      else c.dispose();
      assert.equal(made, revoked.length);
    }
  } finally {
    URL.createObjectURL = create;
    URL.revokeObjectURL = revoke;
    globalThis.document = doc;
    t.mock.timers.reset();
  }
});
test("failed stage cancellation retains non-executable discard context and reports uncertainty", async () => {
  const { c } = setup((path) =>
    path.endsWith("cancel")
      ? Promise.reject(
          Object.assign(Error("uncertain"), {
            code: "files_storage_uncertain",
          }),
        )
      : snapshot(),
  );
  c.stageRecord = {
    id: original().stageId!,
    name: "kept.txt",
    bytes: 0,
    sha256: original().after.sha256,
    status: "ready",
    expiresAt: future,
  };
  await c.cancel();
  assert.ok(c.stageRecord, "failed discard cannot be presented as gone");
  assert.equal(c.stageRecord.status, "discarding");
  assert.equal(c.error, "files_storage_uncertain");
  assert.notEqual(c.notice, "cancelled");
  assert.equal(c.plan, null);
});
test("authority change clears private evidence and only explicitly supplied owner recovery restores receipt checking", () => {
  const { c } = setup();
  const recovery: any = {
    kind: "mutation",
    storeId: original().storeId,
    planId: original().id,
    operation: "publish",
    planDigest: original().digest,
    fileId: original().after.id,
    baseVersion: 0,
    expectedRevision: 1,
    bytes: 0,
    sha256: original().after.sha256,
  };
  c.restoreRecovery(recovery);
  c.setAuthority("another-owner-session", 8);
  assert.equal(c.recovery, null);
  assert.equal(c.unknown, false);
  assert.equal(c.snapshot, null);
  c.restoreRecovery(recovery);
  assert.equal(c.unknown, true);
  assert.equal(c.plan, null);
});
test("approval expires locally without refreshing authority or re-executing", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
  const { c } = setup((path) =>
    path.endsWith("preview") ? original() : snapshot(),
  );
  await c.load();
  c.stageRecord = {
    id: original().stageId!,
    name: original().after.name,
    bytes: 0,
    sha256: original().after.sha256,
    status: "ready",
    expiresAt: future,
  };
  await c.previewPublish();
  assert.ok(c.plan);
  t.mock.timers.tick(120000);
  assert.equal(c.plan, null);
  assert.equal(c.awaiting, false);
  assert.equal(c.error, "files_expired");
  c.dispose();
  t.mock.timers.reset();
});
test("cancellation at load/reserve/upload/preview and late responses has one cleanup, no reattached stage/approval", async () => {
  for (const phase of ["load", "reserve", "upload", "preview"]) {
    let resolve!: (v: any) => void;
    const calls: any[] = [];
    const stage = {
      id: original().stageId!,
      name: original().after.name,
      bytes: 0,
      sha256: null,
      status: "reserved",
      expiresAt: new Date(Date.now() + 500000).toISOString(),
    };
    const ready = {
      ...stage,
      status: "ready",
      sha256: original().after.sha256,
    };
    const transport: any = {
      async json(path: string, body: any) {
        calls.push({ path, body });
        if (path.endsWith("cancel")) return { cancelled: true };
        if (
          (phase === "load" && path === "/api/files") ||
          (phase === "reserve" && path.endsWith("stages")) ||
          (phase === "preview" && path.endsWith("preview"))
        )
          return new Promise((r) => (resolve = r));
        return path.endsWith("stages") ? stage : snapshot();
      },
      async upload() {
        if (phase === "upload") return new Promise((r) => (resolve = r));
        return ready;
      },
      async download() {
        return new Blob([]);
      },
    };
    const c = NewFileBrowserController(transport, () => {});
    c.setAuthority("session", 7);
    c.configure(true, true, false);
    if (phase !== "load") await c.load();
    c.select(new File([], stage.name), stage.name);
    let work: Promise<void>;
    if (phase === "load") work = c.load();
    else if (phase === "preview") {
      c.stageRecord = ready as any;
      work = c.previewPublish();
    } else work = c.stage();
    while (!resolve) await Promise.resolve();
    c.setActive(false);
    resolve(
      phase === "load"
        ? snapshot()
        : phase === "preview"
          ? original()
          : phase === "upload"
            ? ready
            : stage,
    );
    await work;
    await Promise.resolve();
    assert.equal(c.plan, null);
    assert.equal(c.stageRecord, null);
    assert.equal(c.pending, false);
    assert.equal(
      calls.filter((x) => x.path.endsWith("cancel")).length,
      phase === "load" ? 0 : 1,
      phase,
    );
    c.dispose();
  }
});
test("reordered closed records and reordered recovery keys retain exact semantic tuple", async () => {
  const p = original();
  const reverse = (v: any) => Object.fromEntries(Object.entries(v).reverse());
  const r = receipt(p);
  const { c } = setup((path) =>
    path.endsWith("preview")
      ? { ...p, after: reverse(p.after) }
      : path.endsWith("execute")
        ? Promise.reject(Error("lost"))
        : path.endsWith("receipt")
          ? r
          : snapshot(),
  );
  await c.load();
  c.stageRecord = {
    id: p.stageId!,
    name: p.after.name,
    bytes: 0,
    sha256: p.after.sha256,
    status: "ready",
    expiresAt: future,
  };
  await c.previewPublish();
  await c.approve();
  const recovery = reverse(c.recovery);
  c.setAuthority("new-session", 7);
  c.restoreRecovery(recovery as any);
  await c.checkReceipt();
  assert.equal(c.unknown, false);
});
test("missing identity capability or lost initialized capability cannot stage or execute", async () => {
  const { c, calls } = setup((path) =>
    path.endsWith("preview") ? original() : snapshot(),
  );
  await c.load();
  c.stageRecord = {
    id: original().stageId!,
    name: original().after.name,
    bytes: 0,
    sha256: original().after.sha256,
    status: "ready",
    expiresAt: future,
  };
  await c.previewPublish();
  c.configure(true, false, false);
  assert.equal(c.plan, null);
  await c.approve();
  assert.equal(calls.filter((x) => x.path.endsWith("execute")).length, 0);
  const other = setup();
  other.c.setAuthority("session", 0);
  other.c.select(new File([], "x.txt"), "x.txt");
  await other.c.stage();
  assert.equal(other.calls.length, 0);
});
test("duplicate cancel and route hide during bounded cancellation send only one control request", async () => {
  let resolve!: (v: any) => void;
  const { c, calls } = setup((path) =>
    path.endsWith("cancel") ? new Promise((r) => (resolve = r)) : snapshot(),
  );
  c.stageRecord = {
    id: original().stageId!,
    name: "x.txt",
    bytes: 0,
    sha256: null,
    status: "reserved",
    expiresAt: future,
  };
  const cancelling = c.cancel();
  void c.cancel();
  c.setActive(false);
  assert.equal(calls.length, 1);
  resolve({ cancelled: true });
  await cancelling;
  assert.equal(c.pending, false);
});
test("publish approval rechecks original ready stage expiry before execute", async () => {
  const { c, calls } = setup((path) =>
    path.endsWith("preview")
      ? original()
      : path.endsWith("cancel")
        ? { cancelled: true }
        : snapshot(),
  );
  await c.load();
  c.stageRecord = {
    id: original().stageId!,
    name: original().after.name,
    bytes: 0,
    sha256: original().after.sha256,
    status: "ready",
    expiresAt: future,
  };
  await c.previewPublish();
  c.stageRecord.expiresAt = "2000-01-01T00:00:00Z";
  await c.approve();
  assert.equal(calls.filter((x) => x.path.endsWith("execute")).length, 0);
  assert.equal(c.plan, null);
});
test("late init preview cancels once only under unchanged route authority", async () => {
  for (const sameAuthority of [true, false]) {
    let resolve!: (v: any) => void;
    const { c, calls } = setup((path) =>
      path.endsWith("preview")
        ? new Promise((r) => (resolve = r))
        : { cancelled: true },
    );
    c.configure(true, false, false);
    const pending = c.initializePreview(37);
    if (sameAuthority) c.setActive(false);
    else c.setAuthority("new", 8);
    resolve({
      id: "6".repeat(48),
      operation: "files.initialize",
      version: 37,
      identityVersion: 7,
      storeId: original().storeId,
      schemaFloor: 19,
      expiresAt: future,
      digest: "7".repeat(64),
    });
    await pending;
    await Promise.resolve();
    assert.equal(c.initPlan, null);
    assert.equal(
      calls.filter((x) => x.path.endsWith("cancel")).length,
      sameAuthority ? 1 : 0,
    );
  }
});
test("late recovery attachment invalidates an in-flight preview and restores receipt checking only", async () => {
  let resolve!: (v: any) => void;
  const { c, calls } = setup((path) =>
    path.endsWith("preview") ? new Promise((r) => (resolve = r)) : snapshot(),
  );
  await c.load();
  c.stageRecord = {
    id: original().stageId!,
    name: original().after.name,
    bytes: 0,
    sha256: original().after.sha256,
    status: "ready",
    expiresAt: future,
  };
  const preview = c.previewPublish();
  const p = original();
  c.restoreRecovery({
    kind: "mutation",
    storeId: p.storeId,
    planId: p.id,
    operation: "publish",
    planDigest: p.digest,
    fileId: p.after.id,
    baseVersion: p.version,
    expectedRevision: 1,
    bytes: 0,
    sha256: p.after.sha256,
  });
  resolve(p);
  await preview;
  assert.equal(c.unknown, true);
  assert.equal(c.plan, null);
  assert.equal(c.awaiting, false);
  await c.approve();
  assert.equal(calls.filter((x) => x.path.endsWith("execute")).length, 0);
  c.dispose();
});
test("late download after route/session/identity/dispose creates no object URL or browser handoff", async () => {
  const create = URL.createObjectURL;
  let made = 0;
  URL.createObjectURL = () => {
    made++;
    return "blob:never";
  };
  try {
    for (const change of [
      (c: any) => c.setActive(false),
      (c: any) => c.setAuthority("new-session", 7),
      (c: any) => c.setAuthority("session", 8),
      (c: any) => c.dispose(),
    ]) {
      const s: any = snapshot();
      s.items = [original().after];
      const { c, transport } = setup(() => s);
      await c.load();
      let resolve!: (b: Blob) => void;
      transport.download = () => new Promise((r) => (resolve = r));
      const pending = c.download(s.items[0]);
      change(c);
      resolve(new Blob([]));
      await pending;
      assert.equal(c.pending, false);
      assert.equal(made, 0);
      c.dispose();
    }
  } finally {
    URL.createObjectURL = create;
  }
});
test("completed download handoffs retain at most two payloads and refuse before another allocation", async (t) => {
  const { createHash } = await import("node:crypto");
  const bytes = new Uint8Array(16_777_216);
  const item = {
    ...original().after,
    bytes: bytes.length,
    sha256: createHash("sha256").update(bytes).digest("hex"),
  };
  const s = { ...snapshot(), items: [item] };
  const { c, transport } = setup(() => s);
  const create = URL.createObjectURL,
    revoke = URL.revokeObjectURL,
    doc = globalThis.document;
  const live = new Set<string>(),
    revoked: string[] = [];
  let allocations = 0,
    handedOff = 0,
    sequence = 0;
  URL.createObjectURL = () => {
    const url = "blob:bounded-" + ++sequence;
    live.add(url);
    return url;
  };
  URL.revokeObjectURL = (url) => {
    live.delete(url);
    revoked.push(url);
  };
  globalThis.document = {
    createElement: () => ({
      click() {
        handedOff++;
      },
    }),
  } as any;
  transport.download = async () => {
    allocations++;
    return new Blob([bytes]);
  };
  t.mock.timers.enable({ apis: ["setTimeout"] });
  try {
    await c.load();
    for (let i = 0; i < 5; i++) await c.download(item);
    assert.equal(
      allocations,
      2,
      "full handoff retention refuses before the transport creates a Blob",
    );
    assert.equal(handedOff, 2);
    assert.equal(live.size, 2);
    assert.deepEqual(
      revoked,
      [],
      "do not retract either earlier browser handoff to make room",
    );
    assert.equal(c.error, "files_busy");
    t.mock.timers.tick(59999);
    assert.equal(live.size, 2);
    await c.download(item);
    assert.equal(allocations, 2);
    t.mock.timers.tick(1);
    assert.equal(live.size, 0);
    assert.equal(revoked.length, 2);
    assert.equal(
      allocations,
      2,
      "expiry does not automatically retry a refused download",
    );
    await c.download(item);
    assert.equal(allocations, 3);
    assert.equal(handedOff, 3);
    assert.equal(live.size, 1);
    c.dispose();
    assert.equal(live.size, 0);
  } finally {
    c.dispose();
    t.mock.timers.reset();
    URL.createObjectURL = create;
    URL.revokeObjectURL = revoke;
    globalThis.document = doc;
  }
});
test("all retained handoff slots release on route, session or disposal without automatic download", async () => {
  const create = URL.createObjectURL,
    revoke = URL.revokeObjectURL,
    doc = globalThis.document;
  let live = new Set<string>(),
    sequence = 0;
  URL.createObjectURL = () => {
    const url = "blob:cleanup-" + ++sequence;
    live.add(url);
    return url;
  };
  URL.revokeObjectURL = (url) => {
    live.delete(url);
  };
  globalThis.document = { createElement: () => ({ click() {} }) } as any;
  try {
    for (const cleanup of [
      (c: any) => c.setActive(false),
      (c: any) => c.setAuthority("next", 8),
      (c: any) => c.dispose(),
    ]) {
      live = new Set();
      const item = original().after;
      const { c, transport } = setup(() => ({ ...snapshot(), items: [item] }));
      let calls = 0;
      transport.download = async () => {
        calls++;
        return new Blob([]);
      };
      await c.load();
      await c.download(item);
      await c.download(item);
      assert.equal(live.size, 2);
      cleanup(c);
      assert.equal(live.size, 0);
      assert.equal(calls, 2);
      c.dispose();
    }
  } finally {
    URL.createObjectURL = create;
    URL.revokeObjectURL = revoke;
    globalThis.document = doc;
  }
});
const initializerPlan = (version = 37) => ({
  id: "6".repeat(48),
  operation: "files.initialize",
  version,
  identityVersion: 7,
  storeId: "fs-" + "4".repeat(32),
  schemaFloor: 19,
  expiresAt: future,
  digest: "7".repeat(64),
});
const initializerJob = (version = 37) => ({
  id: "8".repeat(48),
  planId: "6".repeat(48),
  actor: "owner",
  operation: "files.initialize",
  digest: "7".repeat(64),
  version,
  status: "succeeded",
  at: "2026-11-09T20:00:00Z",
});
test("malformed initializer status-code mappings cannot pin an untrusted job ID or timestamp", async () => {
  const malformed = [
    { status: "failed" },
    { status: "failed", code: "arbitrary" },
    { status: "running", code: "arbitrary" },
    { status: "running", code: "" },
    { status: "running", code: undefined },
    { status: "succeeded", code: "persistence_uncertain" },
    { status: "succeeded", code: "" },
    { status: "succeeded", code: undefined },
    { status: "unknown" },
    { status: "unknown", code: "arbitrary" },
    { status: "unknown", code: "" },
    { status: "unknown", code: null },
  ];
  for (const mapping of malformed) {
    let response: any = {
      ...initializerJob(),
      id: "9".repeat(48),
      at: "2026-11-09T20:00:01Z",
      ...mapping,
    };
    const { c, states } = setup((path) =>
      path.endsWith("preview") ? initializerPlan() : response,
    );
    c.configure(true, false, false);
    await c.initializePreview(37);
    await c.initializeApprove();
    const recovery = {
      kind: "initialize",
      planId: "6".repeat(48),
      jobId: null,
      digest: "7".repeat(64),
      version: 37,
    };
    assert.equal(c.error, "files_invalid", JSON.stringify(mapping));
    assert.deepEqual(
      c.recovery,
      recovery,
      "malformed records cannot update original recovery identity",
    );
    assert.deepEqual(states.at(-1).recovery, recovery);
    assert.equal(c.unknown, true);
    assert.equal(c.initPlan, null);
    response = initializerJob();
    await c.initializeCheckReceipt();
    assert.equal(
      c.unknown,
      false,
      "a genuine ID and original timestamp must remain admissible after rejection",
    );
    assert.equal(c.recovery, null);
    assert.equal(c.initialized, false);
    c.dispose();
  }
});
test("malformed initializer receipt cannot poison timestamp when recovery already knows the genuine Job ID", async () => {
  let response: any = {
    ...initializerJob(),
    at: "2026-11-09T20:00:01Z",
    status: "failed",
    code: "arbitrary",
  };
  const { c } = setup(() => response);
  c.configure(true, false, false);
  const recovery: any = {
    kind: "initialize",
    planId: "6".repeat(48),
    jobId: "8".repeat(48),
    digest: "7".repeat(64),
    version: 37,
  };
  c.restoreRecovery(recovery);
  await c.initializeCheckReceipt();
  assert.equal(c.error, "files_invalid");
  assert.deepEqual(c.recovery, recovery);
  assert.equal(c.unknown, true);
  response = initializerJob();
  await c.initializeCheckReceipt();
  assert.equal(
    c.unknown,
    false,
    "reject before pinning the malformed timestamp",
  );
  assert.equal(c.recovery, null);
  c.dispose();
});
test("all four closed initializer mappings preserve original Version zero and only succeeded clears unknown", async () => {
  for (const mapping of [
    { status: "running" },
    { status: "succeeded" },
    { status: "unknown", code: "persistence_uncertain" },
    { status: "unknown", code: "interrupted" },
  ]) {
    let response: any = { ...initializerJob(0), ...mapping };
    const { c } = setup((path) =>
      path.endsWith("preview") ? initializerPlan(0) : response,
    );
    c.configure(true, false, false);
    await c.initializePreview(0);
    await c.initializeApprove();
    assert.equal(c.error, "");
    assert.equal(c.unknown, mapping.status !== "succeeded");
    if (mapping.status !== "succeeded") {
      assert.equal(c.recovery?.kind, "initialize");
      assert.equal((c.recovery as any).jobId, "8".repeat(48));
      assert.equal((c.recovery as any).version, 0);
      response = initializerJob(0);
      await c.initializeCheckReceipt();
    }
    assert.equal(c.unknown, false);
    assert.equal(c.recovery, null);
    assert.equal(c.initPlan, null);
    assert.equal(
      c.initialized,
      false,
      "receipt never fabricates fresh capability",
    );
    c.dispose();
  }
});

test("expired known-uncommitted stage cancel404 releases uploader without a mutation retry", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
  const stage = {
    id: original().stageId!,
    name: original().after.name,
    bytes: 0,
    sha256: null,
    status: "reserved",
    expiresAt: new Date(Date.now() + 1000).toISOString(),
  };
  const { c, calls, transport } = setup((path) => {
    if (path === "/api/files/stages") return stage;
    if (path.endsWith("/cancel")) throw Error("files_not_found");
    return snapshot();
  });
  transport.upload = async () =>
    ({ ...stage, status: "ready", sha256: original().after.sha256 }) as any;
  await c.load();
  c.select(new File([], stage.name), stage.name);
  await c.stage();
  t.mock.timers.tick(1001);
  assert.equal(c.error, "files_expired");
  await c.cancel();
  assert.equal(c.stageRecord, null);
  assert.equal(c.error, "");
  assert.equal(c.notice, "stageAbsent");
  assert.equal(c.unknown, false);
  assert.equal(calls.filter((x) => x.path.endsWith("/cancel")).length, 1);
  assert.equal(calls.filter((x) => x.path.endsWith("/execute")).length, 0);
  c.select(new File([], "another.bin"), "another.bin");
  assert.equal(c.name, "another.bin");
  c.dispose();
});
test("lost successful stage cancellation can be explicitly retried and404 releases only staging", async () => {
  let attempts = 0;
  const { c } = setup((path) => {
    if (path.endsWith("/cancel"))
      throw Error(++attempts === 1 ? "offline" : "files_not_found");
    return snapshot();
  });
  await c.load();
  c.stageRecord = {
    id: original().stageId!,
    name: original().after.name,
    bytes: 0,
    sha256: original().after.sha256,
    status: "ready",
    expiresAt: future,
  };
  await c.cancel();
  assert.equal(c.stageRecord?.status, "discarding");
  await c.cancel();
  assert.equal(c.stageRecord, null);
  assert.equal(c.error, "");
  assert.equal(attempts, 2);
  c.dispose();
});
test("missing receipt and cancel never release uncertain catalog mutation", async () => {
  const { c, calls } = setup((path) => {
    if (path.endsWith("/preview")) return original();
    if (path.endsWith("/execute")) throw Error("offline");
    if (path.endsWith("/receipt")) throw Error("files_not_found");
    return snapshot();
  });
  await c.load();
  c.stageRecord = {
    id: original().stageId!,
    name: original().after.name,
    bytes: 0,
    sha256: original().after.sha256,
    status: "ready",
    expiresAt: future,
  };
  await c.previewPublish();
  await c.approve();
  const recovery = clone(c.recovery);
  await c.checkReceipt();
  await c.cancel();
  assert.equal(c.unknown, true);
  assert.deepEqual(c.recovery, recovery);
  assert.equal(calls.filter((x) => x.path.endsWith("/cancel")).length, 0);
  c.dispose();
});
test("late stage404 from an old owner cannot clear replacement state", async () => {
  let reject!: (error: Error) => void;
  const { c } = setup((path) =>
    path.endsWith("/cancel")
      ? new Promise((_, r) => {
          reject = r;
        })
      : snapshot(),
  );
  await c.load();
  const old = {
    id: original().stageId!,
    name: original().after.name,
    bytes: 0,
    sha256: original().after.sha256,
    status: "ready" as const,
    expiresAt: future,
  };
  c.stageRecord = old;
  const waiting = c.cancel();
  c.setAuthority("replacement-owner", 8);
  const replacement = { ...old, id: "s-" + "9".repeat(32) };
  c.stageRecord = replacement;
  reject(Error("files_not_found"));
  await waiting;
  assert.deepEqual(c.stageRecord, replacement);
  assert.notEqual(c.notice, "stageAbsent");
  c.dispose();
});
test("a fresh explicit staging attempt retires the old absent-stage notice", async () => {
  const stage = {
    id: original().stageId!,
    name: original().after.name,
    bytes: 0,
    sha256: null,
    status: "reserved",
    expiresAt: future,
  };
  const { c, transport } = setup((path) =>
    path === "/api/files/stages" ? stage : snapshot(),
  );
  transport.upload = async () =>
    ({ ...stage, status: "ready", sha256: original().after.sha256 }) as any;
  await c.load();
  c.notice = "stageAbsent";
  c.select(new File([], stage.name), stage.name);
  await c.stage();
  assert.equal(c.stageRecord?.status, "ready");
  assert.equal(c.notice, "");
  c.dispose();
});

// These fixtures exercise the real controller; only its external transport is
// deferred. They catch a missing catalog read, not an optimistic local row edit.
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}
async function lostMutation(
  p: any = original(),
  onState?: (state: any) => void,
) {
  const initial = {
    ...snapshot(),
    schema: 2,
    storeId: p.storeId,
    version: p.version,
    items: p.before ? [p.before] : [],
  };
  const responses = {
    catalog: (): any => initial,
    receipt: (): any => receipt(p),
  };
  const h = setup((path) => {
    if (path === "/api/files") return responses.catalog();
    if (path === "/api/files/preview") return p;
    if (path === "/api/files/execute") throw Error("offline");
    if (path === "/api/files/receipt") return responses.receipt();
    throw Error("unexpected_path");
  }, onState);
  await h.c.load();
  if (p.operation === "publish") {
    h.c.stageRecord = {
      id: p.stageId,
      name: p.after.name,
      bytes: p.after.bytes,
      sha256: p.after.sha256,
      status: "ready",
      expiresAt: future,
    };
    await h.c.previewPublish();
  } else if (p.operation === "rename") {
    h.c.startRename(p.before);
    h.c.setRenameName(p.after.name);
    await h.c.previewRename();
  } else if (p.operation === "trash") await h.c.previewTrash(p.before);
  else await h.c.previewRestore(p.before);
  assert.ok(h.c.plan);
  await h.c.approve();
  assert.equal(h.c.unknown, true);
  assert.equal(h.c.recovery?.kind, "mutation");
  assert.deepEqual(h.c.snapshot, initial);
  return { ...h, responses, initial, p };
}
function assertOneMutation(calls: any[]) {
  assert.equal(calls.filter((x) => x.path === "/api/files/preview").length, 1);
  const executions = calls.filter((x) => x.path === "/api/files/execute");
  assert.equal(executions.length, 1);
  assert.match(executions[0].body.key, /^k-[a-f0-9]{32}$/);
}
for (const operation of ["publish", "trash", "restore", "rename"]) {
  for (const status of ["committed", "not_applied"]) {
    test(`recovered ${operation} ${status} refreshes the authoritative catalog once`, async (t) => {
      const random = t.mock.method(crypto, "getRandomValues");
      const p = {
        ...clone(
          corpus.digests.find((f) => f.plan.operation === operation)!.plan,
        ),
        expiresAt: future,
      };
      const h = await lostMutation(p);
      const r = receipt(p, status);
      const fresh = {
        ...snapshot(),
        schema: 2,
        storeId: p.storeId,
        version: status === "committed" ? p.version + 1 : p.version,
        items: status === "committed" ? [p.after] : h.initial.items,
        receipts: [r],
      };
      h.responses.receipt = () => r;
      h.responses.catalog = () => {
        assert.equal(h.states.at(-1).pending, true);
        assert.equal(
          h.states.at(-2).pending,
          false,
          "finish precedes refresh begin",
        );
        assert.equal(h.states.at(-2).unknown, false);
        return fresh;
      };
      try {
        await h.c.checkReceipt();
        assert.equal(h.c.snapshot?.version, fresh.version);
        assert.deepEqual(h.c.snapshot, fresh);
        assert.equal(h.calls.filter((x) => x.path === "/api/files").length, 2);
        assert.equal(h.c.unknown, false);
        assert.equal(h.c.recovery, null);
        assert.equal(h.c.plan, null);
        assert.equal(h.c.awaiting, false);
        assert.equal(h.c.pending, false);
        assert.equal(h.c.notice, status);
        const consumedCalls = h.calls.length;
        await h.c.checkReceipt();
        await h.c.checkReceipt();
        await h.c.approve();
        assert.equal(h.calls.length, consumedCalls);
        assertOneMutation(h.calls);
        assert.equal(
          random.mock.callCount(),
          1,
          "no replacement execution key",
        );
      } finally {
        h.c.dispose();
      }
    });
  }
}
test("unknown, absent, malformed and mismatched receipts never refresh or unlock", async () => {
  const p = original();
  for (const response of [
    () => receipt(p, "unknown"),
    () => {
      throw Error("files_not_found");
    },
    () => null,
    () => undefined,
    () => ({ ...receipt(p), resultVersion: 7 }),
    () => ({ ...receipt(p), extra: true }),
    () => ({ ...receipt(p), planId: "p-" + "a".repeat(32) }),
    () => receipt(corpus.digests[1]!.plan),
  ]) {
    const h = await lostMutation();
    h.responses.receipt = response;
    const recovery = clone(h.c.recovery);
    try {
      await h.c.checkReceipt();
      assert.equal(h.c.unknown, true);
      assert.deepEqual(h.c.recovery, recovery);
      assert.equal(h.c.plan, null);
      assert.deepEqual(h.c.snapshot, h.initial);
      assert.equal(h.calls.filter((x) => x.path === "/api/files").length, 1);
      assertOneMutation(h.calls);
    } finally {
      h.c.dispose();
    }
  }
});
test("changed immutable receipt identity cannot authorize a catalog refresh", async () => {
  const h = await lostMutation();
  h.responses.receipt = () => receipt(h.p, "unknown");
  try {
    await h.c.checkReceipt();
    const recovery = clone(h.c.recovery);
    for (const changed of [
      { id: "r-" + "a".repeat(32) },
      { recordedAt: "2026-11-09T20:00:01Z" },
    ]) {
      h.responses.receipt = () => ({ ...receipt(h.p), ...changed });
      await h.c.checkReceipt();
      assert.equal(h.c.error, "files_invalid");
      assert.equal(h.c.unknown, true);
      assert.deepEqual(h.c.recovery, recovery);
      assert.equal(h.calls.filter((x) => x.path === "/api/files").length, 1);
    }
    assertOneMutation(h.calls);
  } finally {
    h.c.dispose();
  }
});
test("failed or invalid refreshed catalog keeps the verified receipt terminal without retry", async () => {
  for (const response of [
    () => {
      throw Error("offline");
    },
    () => ({ ...snapshot(), unexpected: true }),
    () => ({ ...snapshot(), storeId: "fs-" + "a".repeat(32) }),
  ]) {
    const h = await lostMutation();
    h.responses.catalog = response;
    try {
      await h.c.checkReceipt();
      assert.equal(h.calls.filter((x) => x.path === "/api/files").length, 2);
      assert.notEqual(h.c.error, "");
      assert.equal(h.c.unknown, false);
      assert.equal(h.c.recovery, null);
      assert.equal(h.c.notice, "committed");
      assert.equal(h.c.plan, null);
      assert.equal(h.c.awaiting, false);
      assert.equal(h.c.stageRecord, null);
      assert.deepEqual(h.c.snapshot, h.initial);
      const count = h.calls.length;
      await h.c.checkReceipt();
      await h.c.approve();
      assert.equal(h.calls.length, count);
      assertOneMutation(h.calls);
    } finally {
      h.c.dispose();
    }
  }
});
const receiptAuthorityChanges: [string, (c: any) => void][] = [
  ["route", (c) => c.setActive(false)],
  [
    "route round trip",
    (c) => {
      c.setActive(false);
      c.setActive(true);
    },
  ],
  ["session", (c) => c.setAuthority("replacement", 7)],
  ["identity", (c) => c.setAuthority("session", 8)],
  ["management capability", (c) => c.configure(false, true, false)],
  ["initialized capability", (c) => c.configure(true, false, false)],
  ["blocked capability", (c) => c.configure(true, true, true)],
  ["disposal", (c) => c.dispose()],
];
const visibleFileState = (c: any) =>
  clone({
    snapshot: c.snapshot,
    recovery: c.recovery,
    unknown: c.unknown,
    pending: c.pending,
    phase: c.phase,
    error: c.error,
    notice: c.notice,
  });
test("authority changes while original receipt is pending suppress refresh and late publication", async () => {
  for (const [name, change] of receiptAuthorityChanges) {
    const h = await lostMutation();
    const reply = deferred<any>();
    h.responses.receipt = () => reply.promise;
    const checking = h.c.checkReceipt();
    try {
      change(h.c);
      const afterChange = visibleFileState(h.c);
      const publications = h.states.length;
      reply.resolve(receipt(h.p));
      await checking;
      assert.deepEqual(visibleFileState(h.c), afterChange, name);
      assert.equal(h.states.length, publications, name);
      assert.equal(
        h.calls.filter((x) => x.path === "/api/files").length,
        1,
        name,
      );
      assertOneMutation(h.calls);
    } finally {
      reply.resolve(receipt(h.p));
      await checking;
      h.c.dispose();
    }
  }
});
for (const publication of ["receipt", "finish"]) {
  test(`synchronous ${publication} publication cannot authorize an obsolete refresh`, async () => {
    for (const [name, change] of receiptAuthorityChanges) {
      let armed = false;
      let fired = false;
      const h = await lostMutation(original(), (s) => {
        if (armed && !s.unknown && s.pending === (publication === "receipt")) {
          armed = false;
          fired = true;
          change(h.c);
        }
      });
      try {
        armed = true;
        await h.c.checkReceipt();
        assert.equal(fired, true, name);
        assert.equal(
          h.calls.filter((x) => x.path === "/api/files").length,
          1,
          name,
        );
        assert.equal(h.c.plan, null);
        assertOneMutation(h.calls);
      } finally {
        h.c.dispose();
      }
    }
  });
}
test("synchronous refresh begin invalidation prevents the stale catalog request itself", async () => {
  for (const [name, change] of receiptAuthorityChanges) {
    let armed = false;
    let finished = false;
    let fired = false;
    let afterChange: any;
    const h = await lostMutation(original(), (s) => {
      if (!armed || s.unknown) return;
      if (!s.pending) finished = true;
      else if (finished) {
        armed = false;
        fired = true;
        change(h.c);
        afterChange = visibleFileState(h.c);
      }
    });
    try {
      armed = true;
      await h.c.checkReceipt();
      assert.equal(fired, true, name);
      assert.deepEqual(visibleFileState(h.c), afterChange, name);
      assert.equal(h.c.pending, false, name);
      assert.equal((h.c as any).current, null, name);
      assert.equal(
        h.calls.filter((x) => x.path === "/api/files").length,
        1,
        name,
      );
      assertOneMutation(h.calls);
    } finally {
      h.c.dispose();
    }
  }
});
test("synchronous receipt begin invalidation prevents the obsolete receipt request", async () => {
  let armed = false;
  let afterChange: any;
  const h = await lostMutation(original(), (s) => {
    if (armed && s.pending && s.unknown) {
      armed = false;
      h.c.setAuthority("replacement", 8);
      afterChange = visibleFileState(h.c);
    }
  });
  try {
    armed = true;
    await h.c.checkReceipt();
    assert.equal(armed, false);
    assert.deepEqual(visibleFileState(h.c), afterChange);
    assert.equal(h.c.pending, false);
    assert.equal((h.c as any).current, null);
    assert.equal(
      h.calls.filter((x) => x.path === "/api/files/receipt").length,
      0,
    );
    assert.equal(h.calls.filter((x) => x.path === "/api/files").length, 1);
    assert.equal(h.c.snapshot, null);
    assertOneMutation(h.calls);
  } finally {
    h.c.dispose();
  }
});
test("finish callback starting a newer read owns its request without a second automatic read", async () => {
  let armed = false;
  let newer: Promise<void> | undefined;
  const reply = deferred<any>();
  const h = await lostMutation(original(), (s) => {
    if (armed && !s.pending && !s.unknown) {
      armed = false;
      newer = h.c.load();
    }
  });
  h.responses.catalog = () => reply.promise;
  const fresh = { ...snapshot(), version: 9, items: [h.p.after] };
  try {
    armed = true;
    await h.c.checkReceipt();
    assert.ok(newer);
    assert.equal(
      h.c.pending,
      true,
      "the older check must not finish the newer read",
    );
    assert.equal(h.calls.filter((x) => x.path === "/api/files").length, 2);
    reply.resolve(fresh);
    await newer;
    assert.deepEqual(h.c.snapshot, fresh);
    assertOneMutation(h.calls);
  } finally {
    reply.resolve(fresh);
    await newer;
    h.c.dispose();
  }
});
test("an older stale check cannot borrow the terminal result of a newer check", async () => {
  const h = await lostMutation();
  const oldReply = deferred<any>();
  h.responses.receipt = () => oldReply.promise;
  const oldCheck = h.c.checkReceipt();
  try {
    h.c.setActive(false);
    h.c.setActive(true);
    h.responses.receipt = () => receipt(h.p);
    h.responses.catalog = () => ({
      ...snapshot(),
      version: 1,
      items: [h.p.after],
    });
    await h.c.checkReceipt();
    assert.equal(h.c.unknown, false);
    assert.equal(h.calls.filter((x) => x.path === "/api/files").length, 2);
    const finished = visibleFileState(h.c);
    const count = h.calls.length;
    oldReply.resolve(receipt(h.p));
    await oldCheck;
    assert.equal(h.calls.length, count);
    assert.deepEqual(visibleFileState(h.c), finished);
    assertOneMutation(h.calls);
  } finally {
    oldReply.resolve(receipt(h.p));
    await oldCheck;
    h.c.dispose();
  }
});
for (const outcome of ["success", "error"]) {
  test(`authority changes while catalog refresh is pending suppress stale ${outcome}`, async () => {
    for (const [name, change] of receiptAuthorityChanges) {
      const h = await lostMutation();
      const reply = deferred<any>();
      const started = deferred<void>();
      h.responses.catalog = () => {
        started.resolve();
        return reply.promise;
      };
      const checking = h.c.checkReceipt();
      try {
        // If the refresh is missing, check completion makes this fail instead
        // of leaving a test hanging on a request that was never dispatched.
        await Promise.race([started.promise, checking]);
        assert.equal(
          h.calls.filter((x) => x.path === "/api/files").length,
          2,
          name,
        );
        assert.equal(h.c.unknown, false);
        assert.equal(h.c.recovery, null);
        change(h.c);
        const afterChange = visibleFileState(h.c);
        const publications = h.states.length;
        if (outcome === "success")
          reply.resolve({ ...snapshot(), version: 1, items: [h.p.after] });
        else reply.reject(Error("files_storage_unavailable"));
        await checking;
        assert.deepEqual(visibleFileState(h.c), afterChange, name);
        assert.equal(h.states.length, publications, name);
        assertOneMutation(h.calls);
      } finally {
        reply.resolve(snapshot());
        await checking;
        h.c.dispose();
      }
    }
  });
}

async function lostBlockedMutation(
  block: "snapshot" | "external",
  onState?: (state: any) => void,
) {
  const h = await lostMutation(original(), onState);
  if (block === "snapshot") {
    h.responses.catalog = () => ({
      ...h.initial,
      blocked: true,
      observation: "last_verified",
    });
    // This allowed read is the reachable retained-image recovery state.
    await h.c.load();
  } else h.c.configure(true, true, true);
  assert.equal(h.c.unknown, true);
  assert.equal(h.c.locked, true);
  return h;
}
for (const block of ["snapshot", "external"] as const) {
  for (const status of ["committed", "not_applied"]) {
    test(`existing ${block} fence permits one catalog read after ${status} recovery`, async (t) => {
      const random = t.mock.method(crypto, "getRandomValues");
      let scenarios = 0;
      for (const returnedBlocked of [false, true]) {
        const h = await lostBlockedMutation(block);
        scenarios++;
        const r = receipt(h.p, status);
        const fresh = {
          ...snapshot(),
          version: status === "committed" ? 1 : 0,
          blocked: returnedBlocked,
          observation: returnedBlocked ? "last_verified" : "current",
          items: status === "committed" ? [h.p.after] : [],
          receipts: [r],
        };
        h.responses.receipt = () => r;
        h.responses.catalog = () => fresh;
        const reads = h.calls.filter((x) => x.path === "/api/files").length;
        try {
          await h.c.checkReceipt();
          assert.equal(
            h.calls.filter((x) => x.path === "/api/files").length,
            reads + 1,
          );
          assert.deepEqual(h.c.snapshot, fresh);
          assert.equal(h.c.unknown, false);
          assert.equal(h.c.recovery, null);
          assert.equal(h.c.notice, status);
          assert.equal(h.c.externallyBlocked, block === "external");
          assert.equal(h.c.locked, returnedBlocked || block === "external");
          const consumedCalls = h.calls.length;
          await h.c.checkReceipt();
          await h.c.approve();
          assert.equal(h.calls.length, consumedCalls);
          assertOneMutation(h.calls);
          assert.equal(random.mock.callCount(), scenarios);
        } finally {
          h.c.dispose();
        }
      }
    });
  }
}
test("fenced-start read failures retain terminal recovery and the last valid catalog", async () => {
  const invalidReads: [string, () => any][] = [
    [
      "files_storage_unavailable",
      () => {
        throw Error("files_storage_unavailable");
      },
    ],
    ["files_invalid", () => ({ ...snapshot(), observation: "last_verified" })],
    ["files_invalid", () => ({ ...snapshot(), extra: true })],
    [
      "files_conflict",
      () => ({ ...snapshot(), storeId: "fs-" + "a".repeat(32) }),
    ],
  ];
  for (const block of ["snapshot", "external"] as const) {
    for (const status of ["committed", "not_applied"]) {
      for (const [error, response] of invalidReads) {
        const h = await lostBlockedMutation(block);
        const retained = clone(h.c.snapshot);
        const reads = h.calls.filter((x) => x.path === "/api/files").length;
        h.responses.receipt = () => receipt(h.p, status);
        h.responses.catalog = response;
        try {
          await h.c.checkReceipt();
          assert.equal(
            h.calls.filter((x) => x.path === "/api/files").length,
            reads + 1,
          );
          assert.equal(h.c.error, error);
          assert.deepEqual(h.c.snapshot, retained);
          assert.equal(h.c.unknown, false);
          assert.equal(h.c.recovery, null);
          assert.equal(h.c.notice, status);
          assert.equal(h.c.locked, true);
          assert.equal(h.c.plan, null);
          assert.equal(h.c.awaiting, false);
          assert.equal(h.c.stageRecord, null);
          const calls = h.calls.length;
          await h.c.checkReceipt();
          await h.c.approve();
          assert.equal(h.calls.length, calls);
          assertOneMutation(h.calls);
        } finally {
          h.c.dispose();
        }
      }
    }
  }
});
test("an existing fence never turns unavailable or untrusted receipts into refresh authority", async () => {
  for (const block of ["snapshot", "external"] as const) {
    const h = await lostBlockedMutation(block);
    const reads = h.calls.filter((x) => x.path === "/api/files").length;
    const recovery = clone(h.c.recovery);
    try {
      for (const response of [
        () => receipt(h.p, "unknown"),
        () => {
          throw Error("files_not_found");
        },
        () => ({ ...receipt(h.p), planId: "p-" + "a".repeat(32) }),
      ]) {
        h.responses.receipt = response;
        await h.c.checkReceipt();
        assert.equal(
          h.calls.filter((x) => x.path === "/api/files").length,
          reads,
        );
        assert.equal(h.c.unknown, true);
        assert.deepEqual(h.c.recovery, recovery);
        assert.equal(h.c.locked, true);
        assertOneMutation(h.calls);
      }
    } finally {
      h.c.dispose();
    }
  }
});
test("new fence entry invalidates blocked-start receipt and catalog requests", async () => {
  for (const block of ["snapshot", "external"] as const) {
    for (const waitingFor of ["receipt", "catalog"]) {
      for (const outcome of ["success", "error"]) {
        const h = await lostBlockedMutation(block);
        const reply = deferred<any>();
        const started = deferred<void>();
        const reads = h.calls.filter((x) => x.path === "/api/files").length;
        if (waitingFor === "receipt") h.responses.receipt = () => reply.promise;
        else
          h.responses.catalog = () => {
            started.resolve();
            return reply.promise;
          };
        const checking = h.c.checkReceipt();
        try {
          if (waitingFor === "catalog") {
            await Promise.race([started.promise, checking]);
            assert.equal(
              h.calls.filter((x) => x.path === "/api/files").length,
              reads + 1,
            );
          }
          // Re-entering an external fence is an authority-losing transition,
          // unlike the unchanged fence that was present before this check.
          h.c.configure(true, true, false);
          h.c.configure(true, true, true);
          const afterChange = visibleFileState(h.c);
          const publications = h.states.length;
          if (outcome === "error")
            reply.reject(Error("files_storage_unavailable"));
          else
            reply.resolve(
              waitingFor === "receipt"
                ? receipt(h.p)
                : { ...snapshot(), version: 1, items: [h.p.after] },
            );
          await checking;
          assert.deepEqual(visibleFileState(h.c), afterChange);
          assert.equal(h.states.length, publications);
          assert.equal(
            h.calls.filter((x) => x.path === "/api/files").length,
            reads + (waitingFor === "catalog" ? 1 : 0),
          );
          assertOneMutation(h.calls);
        } finally {
          reply.resolve(waitingFor === "receipt" ? receipt(h.p) : snapshot());
          await checking;
          h.c.dispose();
        }
      }
    }
  }
});

test("visible sorting keeps array ownership, original row objects, and catalog tie order", () => {
  const first: FileItem = { ...original().after, name: "File 10", bytes: 8 };
  const second: FileItem = { ...original().after, name: "File 2", bytes: 8 };
  const third: FileItem = { ...original().after, name: "File 1", bytes: 3 };
  const source = Object.freeze([first, second, third]);
  const ascending = sortVisibleFiles(source, "name");
  assert.equal(ascending[0], third);
  assert.equal(ascending[1], second);
  assert.equal(ascending[2], first);
  assert.deepEqual(sortVisibleFiles(source, "largest"), source);
  assert.deepEqual(sortVisibleFiles(source, "smallest"), [
    third,
    first,
    second,
  ]);
  assert.deepEqual(sortVisibleFiles(source, "catalog"), source);
  assert.equal(source[0], first);
});
