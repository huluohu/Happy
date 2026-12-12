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
  finish(data.buffer);
  await old;
  assert.ok(!node("recovery-local-result"));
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
