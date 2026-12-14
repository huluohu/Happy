import { fileMessages } from "../src/file-browser-locales.ts";
import { setExpectedSession } from "../src/api.ts";
import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";

test("the owner can enter a saved recovery ID and review a copy independently of the source", async () => {
  const backupId = "a".repeat(64);
  const events: string[] = [];
  const handoffs: string[] = [];
  const fakeURL = {
    createObjectURL: () => "blob:owned-fixture",
    revokeObjectURL: () => {},
  };
  let release: ((value: Blob) => void) | undefined;
  const anchor = {
    href: "",
    download: "",
    rel: "",
    click() {
      handoffs.push(this.download);
    },
  };
  const host = harness(
    async () => {
      throw Error("unexpected network");
    },
    undefined,
    {
      globals: { URL: fakeURL, document: { createElement: () => anchor } },
      imports: {
        "./files-dav-recovery-api": {
          validDAVBackupId: (value: string) => value === backupId,
          downloadDAVRecovery: () =>
            new Promise<Blob>((resolve) => {
              release = resolve;
            }),
          previewDAVRecovery: async (_a: unknown, _s: unknown, key: string) => {
            events.push(key);
            return {
              backupId,
              name: "原件.bin",
              folder: ["目录"],
              bytes: 1,
              sha256: "c".repeat(64),
            };
          },
        },
      },
    },
  );
  const m = host.mount("DAVRecoveryPanel.vue", {
    active: true,
    session: "d".repeat(64),
    owner: "e".repeat(64),
    locale: "zh-Hans",
  });
  const node = (id: string) =>
    host.nodes().find((x) => x.props["data-testid"] === id);
  try {
    assert.equal(node("dav-recovery-preview")?.props.disabled, true);
    assert.equal(node("dav-recovery-download"), undefined);
    node("dav-recovery-id")?.props["onUpdate:modelValue"](backupId);
    await flush();
    await node("dav-recovery-preview")?.props.onClick();
    await flush();
    assert.deepEqual(events, [backupId]);
    assert.equal(node("dav-recovery-download")?.props.disabled, false);
    assert.ok(host.nodes().some((x) => x.text === "原件.bin"));
    const first = node("dav-recovery-download")?.props.onClick();
    release?.(new Blob(["x"]));
    await first;
    assert.deepEqual(handoffs, ["原件.bin"]);
    const stale = node("dav-recovery-download")?.props.onClick();
    node("dav-recovery-id")?.props["onUpdate:modelValue"]("b".repeat(64));
    release?.(new Blob(["x"]));
    await stale;
    assert.deepEqual(handoffs, ["原件.bin"]);
    await flush();
    assert.equal(node("dav-recovery-download"), undefined);
  } finally {
    m.app.unmount();
  }
});

test("a new owned backup receipt delivered while the pane is briefly blocked remains available for manual review", async (t) => {
  const id = "a".repeat(64);
  const seen: string[] = [];
  const host = harness(
    async () => {
      throw Error("unexpected network");
    },
    undefined,
    {
      imports: {
        "./files-dav-recovery-api": {
          validDAVBackupId: (value: unknown) => value === id,
          previewDAVRecovery: async (
            _a: unknown,
            _s: unknown,
            value: string,
          ) => {
            seen.push(value);
            return {
              backupId: id,
              name: "report.bin",
              folder: [],
              bytes: 1,
              sha256: "c".repeat(64),
            };
          },
        },
      },
    },
  );
  const m = host.mount("DAVRecoveryPanel.vue", {
    active: true,
    blocked: false,
    session: "d".repeat(64),
    owner: "e".repeat(64),
    locale: "en",
    receipt: undefined as string | undefined,
  });
  t.after(() => m.app.unmount());
  const node = (id: string) =>
    host.nodes().find((row) => row.props["data-testid"] === id);
  m.props.blocked = true;
  await flush();
  m.props.receipt = id;
  await flush();
  assert.equal(node("dav-recovery-id"), undefined);
  assert.deepEqual(seen, []);
  m.props.blocked = false;
  await flush();
  assert.equal(node("dav-recovery-preview")?.props.disabled, false);
  assert.deepEqual(seen, [], "must not auto-preview or auto-restore");
  await node("dav-recovery-preview")?.props.onClick();
  await flush();
  assert.deepEqual(seen, [id]);
});

test("unblocking does not reuse a deferred receipt from a previously active owner context", async (t) => {
  const id = "a".repeat(64);
  const host = harness(
    async () => {
      throw Error("unexpected network");
    },
    undefined,
    {
      imports: {
        "./files-dav-recovery-api": {
          validDAVBackupId: (value: unknown) => value === id,
          previewDAVRecovery: () => {
            throw Error("unexpected preview");
          },
        },
      },
    },
  );
  const m = host.mount("DAVRecoveryPanel.vue", {
    active: true,
    blocked: true,
    session: "d".repeat(64),
    owner: "e".repeat(64),
    locale: "en",
    receipt: undefined as string | undefined,
  });
  t.after(() => m.app.unmount());
  m.props.receipt = id;
  await flush();
  m.props.session = "f".repeat(64);
  await flush();
  m.props.blocked = false;
  await flush();
  const preview = host
    .nodes()
    .find((row) => row.props["data-testid"] === "dav-recovery-preview");
  assert.equal(preview?.props.disabled, true);
});

test("dismissing a pending backup in the same render as unblocking never fills the input", async (t) => {
  const id = "a".repeat(64);
  const host = harness(
    async () => {
      throw Error("unexpected network");
    },
    undefined,
    {
      imports: {
        "./files-dav-recovery-api": {
          validDAVBackupId: (value: unknown) => value === id,
        },
      },
    },
  );
  const m = host.mount("DAVRecoveryPanel.vue", {
    active: true,
    blocked: true,
    session: "d".repeat(64),
    owner: "e".repeat(64),
    locale: "en",
    receipt: undefined as string | undefined,
  });
  t.after(() => m.app.unmount());
  m.props.receipt = id;
  await flush();
  m.props.blocked = false;
  m.props.receipt = undefined;
  await flush();
  const preview = host
    .nodes()
    .find((row) => row.props["data-testid"] === "dav-recovery-preview");
  assert.equal(preview?.props.disabled, true);
});

test("a local WebDAV recovery check uses only the reviewed backup, not a restore or download", async (t) => {
  const session = "a".repeat(64),
    owner = "b".repeat(64),
    id = "c".repeat(64);
  setExpectedSession(session);
  t.after(() => setExpectedSession(""));
  const calls: string[] = [];
  let bytes = 3;
  t.mock.method(
    globalThis,
    "fetch",
    async (path: string, options: RequestInit) => {
      calls.push(path);
      assert.equal(path, "/api/files/dav-source/write/recovery");
      const input = JSON.parse(String(options.body));
      assert.deepEqual(input, { backupId: id, download: false });
      const body = JSON.stringify({
        backupId: id,
        sourceId: "dav-" + "f".repeat(32),
        folder: [],
        name: "report.txt",
        bytes,
        etag: '"r1"',
        sha256:
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        canRestore: true,
      });
      return new Response(body, {
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(body)),
        },
      });
    },
  );
  const h = harness(async () => {
    throw Error("unexpected request");
  });
  const m = h.mount("DAVRecoveryPanel.vue", {
    active: true,
    session,
    owner,
    locale: "en",
    receipt: id,
    blocked: false,
  });
  t.after(() => m.app.unmount());
  const node = (name: string) =>
    h.nodes().find((n) => n.props["data-testid"] === "dav-" + name);
  const review = async () => {
    await node("recovery-preview")!.props.onClick();
    await flush();
  };
  const choose = async (file: unknown) => {
    const picker = node("recovery-local");
    assert.ok(picker);
    Object.assign(picker, { value: "device-private.txt", files: [file] });
    const pending = picker.props.onChange({ target: picker });
    assert.equal(picker.value, "");
    await pending;
    await flush();
  };
  const result = () => node("recovery-local-result")?.text?.trim();
  await review();
  await choose(new File(["abc"], "device-private.txt"));
  assert.equal(result(), fileMessages.en.localCopyMatch);
  assert.ok(!h.nodes().some((n) => n.text?.includes("device-private.txt")));
  assert.equal(node("restore-confirm")?.props.disabled, true);
  await choose(new File(["abd"], "report.txt"));
  assert.equal(result(), fileMessages.en.localCopyMismatch);
  let reads = 0;
  await choose({
    size: 8388609,
    arrayBuffer() {
      reads++;
      throw Error();
    },
  });
  assert.equal(reads, 0);
  assert.equal(result(), fileMessages.en.localCopyMismatch);
  await choose({ size: 3, arrayBuffer: async () => new ArrayBuffer(2) });
  assert.equal(result(), fileMessages.en.localCopyUnavailable);
  assert.equal(calls.length, 1);
  let finish!: (v: ArrayBuffer) => void;
  const delayed = () =>
    choose({
      size: 3,
      arrayBuffer: () =>
        new Promise<ArrayBuffer>((resolve) => {
          finish = resolve;
        }),
    });
  const data = Uint8Array.of(97, 98, 99);
  const old = delayed();
  await flush();
  assert.equal(result(), fileMessages.en.localCopyChecking);
  await review();
  const finishOld = finish;
  assert.equal(node("recovery-local")?.props.disabled, false);
  const newer = delayed();
  await flush();
  finishOld(data.buffer);
  await old;
  assert.equal(node("recovery-local")?.props.disabled, true);
  assert.equal(result(), fileMessages.en.localCopyChecking);
  finish(Uint8Array.of(97, 98, 99).buffer);
  await newer;
  assert.equal(result(), fileMessages.en.localCopyMatch);
  assert.deepEqual([...data], [0, 0, 0]);
  const stale = delayed();
  m.props.owner = "d".repeat(64);
  await flush();
  finish(Uint8Array.of(97, 98, 99).buffer);
  await stale;
  assert.ok(!node("recovery-local"));
  assert.equal(calls.length, 2);
  m.props.owner = owner;
  await flush();
  node("recovery-id")!.props["onUpdate:modelValue"](id);
  await flush();
  bytes = 8388609;
  await review();
  assert.ok(!node("recovery-local"));
  assert.equal(calls.length, 3);
});

test("the owner can reopen a prior delete receipt without replaying a read, deletion, or restore", async (t) => {
  const owner = "1".repeat(64),
    session = "2".repeat(64),
    sourceId = "dav-" + "a".repeat(32);
  const id = (n: number) => n.toString(16).padStart(64, "0");
  const name = (n: number) => "版本" + n + ".txt";
  const sha256 =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
  let deleted = 0,
    mismatch = false,
    writer = sourceId;
  const reads: string[] = [];
  const calls: string[] = [];
  const json = (data: unknown, status = 200) => {
    const body = JSON.stringify(data);
    return new Response(body, {
      status,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(Buffer.byteLength(body)),
        "X-Happy-DAV-Source": sourceId,
      },
    });
  };
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    const headers = new Headers(init.headers);
    assert.equal(headers.get("X-Happy-Session"), session);
    const route = url.slice("/api/files/dav-source".length);
    const payload = init.body ? JSON.parse(String(init.body)) : null;
    calls.push(init.method + " " + route);
    if (route === "") return json([{ name: "项目", directory: true }]);
    if (route === "/browse") {
      assert.deepEqual(payload, { folder: ["项目"] });
      return json([
        { name: name(deleted + 1), directory: false, etag: '"version"' },
      ]);
    }
    if (route === "/download") {
      assert.equal(headers.get("X-Happy-DAV-Source"), sourceId);
      assert.deepEqual(payload, {
        folder: ["项目"],
        name: name(deleted + 1),
        ifMatch: '"version"',
      });
      return new Response("abc", {
        headers: {
          "Content-Type": "application/octet-stream",
          "Content-Length": "3",
          ETag: '"version"',
          "X-Happy-DAV-Source": sourceId,
        },
      });
    }
    assert.equal(headers.get("X-Happy-Owner"), owner);
    if (route === "/write/delete") {
      if (init.method === "GET") return json({ sourceId: writer });
      assert.deepEqual(payload, {
        sourceId,
        folder: ["项目"],
        name: name(deleted + 1),
        ifMatch: '"version"',
        sha256,
        confirm: true,
      });
      deleted++;
      if (deleted === 2)
        return json(
          { backupId: id(deleted), code: "dav_source_write_unconfirmed" },
          503,
        );
      return json({ deleted: true, backupId: id(deleted), sha256 });
    }
    assert.equal(route, "/write/recovery");
    assert.equal(payload.download, false);
    reads.push(payload.backupId);
    return json({
      backupId: payload.backupId,
      sourceId,
      folder: [mismatch ? "别处" : "项目"],
      name: name(parseInt(payload.backupId, 16)),
      etag: '"version"',
      sha256,
      bytes: 3,
      canRestore: true,
    });
  });
  setExpectedSession(session);
  t.after(() => setExpectedSession(""));
  const h = harness(
    async () => {
      throw Error("unexpected transport");
    },
    undefined,
    { components: ["./DAVRecoveryPanel.vue"] },
  );
  const view = h.mount("FileBrowserDAVPane.vue", {
    active: true,
    authorized: true,
    session,
    owner,
    locale: "zh-Hans",
  });
  t.after(() => view.app.unmount());
  const node = (id: string) =>
    h.nodes().find((n) => n.props["data-testid"] === "dav-" + id);
  async function click(id: string) {
    const control = node(id);
    assert.ok(control, id);
    assert.notEqual(control.props.disabled, true);
    await control.props.onClick();
    await flush();
  }
  async function remove() {
    await click("delete-open");
    node("delete-ack")!.props["onUpdate:modelValue"](true);
    await flush();
    await click("delete-confirm");
  }
  await click("files-refresh");
  await click("folder-open");
  await remove();
  await remove();
  assert.ok(node("delete-unconfirmed"));
  assert.equal(node("recovery-id")!.value, id(2));
  const before = calls.length;
  await click("recovery-recent-1");
  assert.equal(node("recovery-id")!.value, id(1));
  assert.equal(calls.length, before);
  assert.equal(node("restore-confirm"), undefined);
  await click("recovery-preview");
  node("restore-ack")!.props["onUpdate:modelValue"](true);
  await flush();
  assert.equal(node("restore-confirm")!.props.disabled, false);
  const stale = node("recovery-recent-0")!.props.onClick;
  await click("recovery-recent-0");
  assert.equal(node("recovery-reviewed"), undefined);
  assert.equal(node("restore-confirm"), undefined);
  assert.deepEqual(reads, [id(1)]);
  mismatch = true;
  await click("recovery-preview");
  assert.equal(node("recovery-reviewed"), undefined);
  mismatch = false;
  await click("recovery-preview");
  assert.equal(node("restore-confirm")!.props.disabled, true);
  await click("files-refresh");
  for (let i = 3; i <= 14; i++) await remove();
  assert.equal(deleted, 14);
  assert.ok(node("recovery-recent-11"));
  assert.equal(node("recovery-recent-12"), undefined);
  await stale();
  await flush();
  assert.equal(node("recovery-id")!.value, id(14));
  writer = "dav-" + "f".repeat(32);
  await click("delete-open");
  assert.equal(node("delete-confirm"), undefined);
  const old = node("recovery-recent-1")!.props.onClick;
  view.props.owner = "3".repeat(64);
  await flush();
  await old();
  await flush();
  assert.equal(node("recovery-recent-1"), undefined);
  assert.equal(node("recovery-id")!.value, "");
  assert.deepEqual(reads, [id(1), id(2), id(2)]);
  assert.deepEqual(h.storage, []);
  assert.ok(!calls.some((call) => call.includes("restore")));
});

for (const boundary of ["backup", "owner", "blocked", "unmount"]) {
  test("local DAV file verification cancels at " + boundary, async (t) => {
    const readers: LocalReader[] = [];
    class LocalReader {
      result: ArrayBuffer | null = null;
      onabort?: () => void;
      onload?: () => void;
      onerror?: () => void;
      aborted = false;
      readAsArrayBuffer() {
        readers.push(this);
      }
      abort() {
        this.aborted = true;
        this.onabort?.();
      }
    }
    const a = "1".repeat(64),
      b = "2".repeat(64);
    let requests = 0;
    const h = harness(
      async () => assert.fail("unexpected request"),
      undefined,
      {
        globals: { FileReader: LocalReader },
        imports: {
          "./files-dav-recovery-api": {
            validDAVBackupId: (id: string) => id === a || id === b,
            previewDAVRecovery: async (
              _: unknown,
              _signal: unknown,
              id: string,
            ) => {
              requests++;
              return {
                backupId: id,
                sourceId: "dav-" + "f".repeat(32),
                name: "report.txt",
                folder: ["team"],
                etag: '"v1"',
                bytes: 3,
                canRestore: true,
                sha256:
                  "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
              };
            },
          },
        },
      },
    );
    const m = h.mount("DAVRecoveryPanel.vue", {
      active: true,
      owner: "a".repeat(64),
      session: "b".repeat(64),
      locale: "en",
      receipt: a,
      blocked: false,
    });
    if (boundary !== "unmount") t.after(() => m.app.unmount());
    const node = (key: string) =>
      h.nodes().find((n) => n.props["data-testid"] === "dav-" + key);
    const review = async () => {
      await node("recovery-preview")!.props.onClick();
      await flush();
    };
    const choose = () => {
      const input = node("recovery-local")!;
      assert.equal(input.props.disabled, false);
      Object.assign(input, { files: [new File(["abc"], "local.txt")] });
      return input.props.onChange({ target: input });
    };
    await review();
    const first = choose();
    await flush();
    assert.equal(readers.length, 1);
    const old = readers[0]!;
    const lateLoad = old.onload!;
    const lateError = old.onerror!;
    const lateAbort = old.onabort!;
    if (boundary === "unmount") m.app.unmount();
    if (boundary === "owner") m.props.owner = "d".repeat(64);
    if (boundary === "backup") m.props.receipt = b;
    if (boundary === "blocked") m.props.blocked = true;
    await flush();
    assert.equal(old.aborted, true);
    if (boundary === "unmount") {
      await first;
      return;
    }
    m.props.blocked = false;
    await flush();
    node("recovery-id")!.props["onUpdate:modelValue"](b);
    await flush();
    await review();
    const second = choose();
    await flush();
    old.result = Uint8Array.of(0, 0, 0).buffer;
    lateLoad();
    lateError();
    lateAbort();
    await first;
    await flush();
    assert.equal(node("recovery-local")!.props.disabled, true);
    assert.equal(
      node("recovery-local-result")!.text?.trim(),
      fileMessages.en.localCopyChecking,
    );
    const fresh = readers[1]!;
    const data = Uint8Array.of(97, 98, 99);
    fresh.result = data.buffer;
    fresh.onload!();
    await second;
    await flush();
    assert.equal(
      node("recovery-local-result")!.text?.trim(),
      fileMessages.en.localCopyMatch,
    );
    assert.deepEqual([...data], [0, 0, 0]);
    const failed = choose();
    readers[2]!.onerror!();
    await failed;
    await flush();
    assert.equal(
      node("recovery-local-result")!.text?.trim(),
      fileMessages.en.localCopyUnavailable,
    );
    assert.equal(node("restore-confirm")!.props.disabled, true);
    assert.equal(requests, 2);
  });
}

test("one owner's local backup IDs survive source selection but restore approval and late reads do not", (t) =>
  exerciseBackup(t, "source"));
for (const scenario of [
  "return",
  "pending",
  "pending-reject",
  "pending-owner",
  "unknown",
  "owner",
  "session",
  "revoked",
  "identity",
]) {
  test("WebDAV recovery across a Files tab change: " + scenario, (t) =>
    exerciseBackup(t, scenario),
  );
}
async function exerciseBackup(t: test.TestContext, scenario: string) {
  const a = "dav-" + "a".repeat(32),
    b = "dav-" + "b".repeat(32);
  const backup = (n: number) => String(n).repeat(64);
  let catalogReads = 0;
  let source = a,
    deleted = 0;
  const calls: string[] = [];
  let wait = false,
    release: (() => void) | undefined,
    inFlight: AbortSignal | undefined;
  const dispatched = Promise.withResolvers<void>();
  let restoreSignal: AbortSignal | undefined;
  const h = harness(
    async () => {
      throw Error("unexpected transport");
    },
    undefined,
    {
      components: [
        "./FileBrowserDAVPane.vue",
        "./DAVRecoveryPanel.vue",
        "./DAVCatalogPanel.vue",
      ],
      imports: {
        "./files-dav-catalog-api": {
          loadDAVCatalog: async () => {
            catalogReads++;
            return {
              editable: false,
              sources: source
                ? [a, b].map((id, index) => ({
                    id,
                    collection: "https://localhost:1947" + index + "/same/",
                    caSha256: id.slice(-1).repeat(64),
                    privateLan: false,
                  }))
                : [],
              active: source,
              revision: source ? 4 : 0,
            };
          },
        },
        "./files-dav-api": {
          davFolderSegment: (name: string) => !!name,
          listFilesDAV: async (
            _s: string,
            _signal: AbortSignal,
            _f: string[],
            _id: string,
            observe: (id: string) => void,
          ) => {
            calls.push("list");
            observe(a);
            return [
              {
                name: "copy" + (deleted + 1),
                directory: false,
                etag: '"version"',
              },
            ];
          },
        },
        "./files-dav-write-api": {
          loadDAVDelete: async () => a,
          deleteDAVFile: async () => {
            calls.push("delete");
            return backup(++deleted);
          },
        },
        "./files-dav-recovery-api": {
          validDAVBackupId: (id: string) =>
            id === backup(1) || id === backup(2),
          previewDAVRecovery: async (
            _auth: unknown,
            signal: AbortSignal,
            id: string,
          ) => {
            calls.push("preview " + id[0]);
            if (wait) {
              inFlight = signal;
              await new Promise<void>((resolve) => {
                release = resolve;
              });
            }
            return {
              backupId: id,
              sourceId: a,
              name: "copy" + id[0],
              folder: [],
              etag: '"version"',
              bytes: 3,
              sha256: "c".repeat(64),
              canRestore: true,
            };
          },
          restoreDAVRecovery: async (
            _authority: unknown,
            signal: AbortSignal,
          ) => {
            calls.push("restore");
            if (scenario.startsWith("pending")) {
              restoreSignal = signal;
              await dispatched.promise;
              if (scenario === "pending-reject")
                throw Error("dav_restore_rejected");
              return;
            }
            throw Error("dav_restore_unconfirmed");
          },
          verifyDAVRestoreTarget: async () => {
            calls.push("verify");
            return true;
          },
        },
      },
    },
  );
  const view = h.mount("FileBrowserView.vue", {
    initialized: false,
    externallyBlocked: false,
    identityVersion: 1,
    transport: {},
    recovery: null,
    mainVersion: 1,
    active: true,
    canManage: true,
    sessionStamp: "3".repeat(64),
    ownerStamp: "4".repeat(64),
    locale: "en",
  });
  t.after(() => view.app.unmount());
  const node = (id: string) =>
    h.nodes().find((n) => n.props["data-testid"] === "dav-" + id);
  async function click(id: string) {
    const button = node(id);
    assert.ok(button, id);
    assert.notEqual(button.props.disabled, true, id);
    await button.props.onClick();
    await flush();
  }
  async function ack(id: string) {
    node(id)!.props["onUpdate:modelValue"](true);
    await flush();
  }
  await click("files-refresh");
  for (let i = 0; i < 2; i++) {
    await click("delete-open");
    await ack("delete-ack");
    await click("delete-confirm");
  }
  await click("recovery-recent-1");
  await click("recovery-preview");
  await ack("restore-ack");
  const old = node("restore-confirm")!.props.onClick;
  if (scenario !== "source") {
    const oldInput = node("recovery-id");
    const writing = scenario.startsWith("pending") || scenario === "unknown";
    const inProgress = writing ? click("restore-confirm") : undefined;
    await flush();
    if (scenario === "unknown") await inProgress;
    const before = [...calls];
    const reads = catalogReads;
    view.props.active = false;
    await flush();
    assert.ok(!node("files") && !node("recovery-id"));
    if (scenario.startsWith("pending"))
      assert.equal(restoreSignal?.aborted, true);
    if (scenario === "owner" || scenario === "pending-owner")
      view.props.ownerStamp = "6".repeat(64);
    if (scenario === "identity") view.props.identityVersion++;
    if (scenario === "session") view.props.sessionStamp = "7".repeat(64);
    if (scenario === "revoked") {
      view.props.canManage = false;
      await flush();
      view.props.canManage = true;
    }
    await flush();
    view.props.active = true;
    await flush();
    assert.notEqual(
      node("recovery-id"),
      oldInput,
      "the old recovery form must be unmounted",
    );
    dispatched.resolve();
    await inProgress;
    await old();
    await flush();
    assert.deepEqual(calls, before);
    assert.equal(catalogReads, reads);
    assert.deepEqual(h.storage, []);
    assert.ok(!node("recovery-reviewed") && !node("restore-done"));
    if (
      !["return", "pending", "pending-reject", "unknown"].includes(scenario)
    ) {
      assert.equal(node("recovery-id")?.value, "");
      assert.ok(!node("recovery-recent-0") && !node("restore-reopen-0"));
      return;
    }
    assert.ok(
      node("recovery-recent-1"),
      "both receipts must survive the tab switch",
    );
    if (writing) {
      await click("restore-reopen-0");
      assert.ok(node("restore-unknown"));
      assert.ok(!node("restore-verify"));
      source = b;
      await click("catalog-check");
      assert.ok(!node("restore-verify"));
      source = a;
      await click("catalog-check");
      assert.equal(node("restore-verify")!.props.disabled, true);
      await ack("restore-verify-ack");
      await click("restore-verify");
      assert.ok(node("restore-verify-match") && node("restore-unknown"));
      assert.ok(!node("restore-done"));
      await click("recovery-preview");
      assert.notEqual(node("restore-confirm")?.props.disabled, false);
      assert.deepEqual(calls, [...before, "verify", "preview 1"]);
    } else {
      await click("recovery-recent-1");
      assert.equal(node("recovery-id")!.value, backup(1));
      await click("recovery-preview");
      assert.ok(node("recovery-download") && !node("restore-confirm"));
      await click("catalog-check");
      await click("recovery-preview");
      assert.equal(node("restore-confirm")!.props.disabled, true);
      assert.deepEqual(calls, [...before, "preview 1", "preview 1"]);
    }
    return;
  }
  await click("catalog-check");
  assert.ok(
    node("recovery-recent-0"),
    "same source first catalog read lost earlier receipts",
  );
  assert.equal(node("restore-confirm")?.props.disabled, false);
  source = b;
  await click("catalog-check");
  assert.equal(node("recovery-reviewed"), undefined);
  await old();
  await flush();
  assert.deepEqual(calls, [
    "list",
    "delete",
    "list",
    "delete",
    "list",
    "preview 1",
  ]);
  await click("recovery-preview");
  assert.ok(node("recovery-download"), "local copy remains accessible");
  assert.equal(
    node("restore-confirm"),
    undefined,
    "source B cannot restore to A",
  );
  source = a;
  await click("catalog-check");
  assert.equal(node("restore-confirm"), undefined);
  await click("recovery-preview");
  assert.equal(node("restore-confirm")!.props.disabled, true);
  await ack("restore-ack");
  await click("restore-confirm");
  assert.ok(node("restore-unknown"));
  await ack("restore-verify-ack");
  const verify = node("restore-verify")!.props.onClick;
  source = "";
  await click("catalog-check");
  assert.ok(node("restore-unknown"));
  await verify();
  await flush();
  assert.equal(node("restore-verify"), undefined);
  source = a;
  await click("catalog-check");
  assert.equal(node("restore-verify")!.props.disabled, true);
  await click("recovery-recent-0");
  wait = true;
  const pending = click("recovery-preview");
  source = b;
  await click("catalog-check");
  assert.equal(inFlight?.aborted, true);
  release!();
  await pending;
  assert.equal(node("recovery-reviewed"), undefined);
  assert.ok(node("restore-reopen-0"));
  assert.deepEqual(calls.slice(6), [
    "preview 1",
    "preview 1",
    "restore",
    "preview 2",
  ]);
  view.props.sessionStamp = "5".repeat(64);
  await flush();
  assert.ok(!node("restore-reopen-0") && !node("recovery-recent-0"));
  assert.equal(node("recovery-id")!.value, "");
  assert.deepEqual(h.storage, []);
}
