import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";
import { validDAVRecoveryCopyName } from "../src/files-dav-recovery-api.ts";

test("restore requires distinct confirmation and blocks a repeated attempt after an uncertain write", async () => {
  const id = "a".repeat(64);
  let attempts = 0;
  const host = harness(
    async () => {
      throw Error("unexpected network");
    },
    undefined,
    {
      imports: {
        "./files-dav-recovery-api": {
          validDAVBackupId: (v: string) => v === id,
          previewDAVRecovery: async () => ({
            backupId: id,
            sourceId: "dav-" + "f".repeat(32),
            folder: ["项目"],
            name: "报告.bin",
            sha256: "e".repeat(64),
            bytes: 42,
            canRestore: true,
          }),
          restoreDAVRecovery: async (
            _authority: unknown,
            _signal: unknown,
            reviewed: { backupId: string },
          ) => {
            assert.equal(reviewed.backupId, id);
            attempts++;
            throw Error("dav_restore_unconfirmed");
          },
        },
      },
    },
  );
  const m = host.mount("DAVRecoveryPanel.vue", {
    active: true,
    session: "b".repeat(64),
    owner: "c".repeat(64),
    locale: "zh-Hans",
    receipt: id,
  });
  const node = (id: string) =>
    host.nodes().find((x) => x.props["data-testid"] === id);
  try {
    await node("dav-recovery-preview")?.props.onClick();
    await flush();
    assert.equal(node("dav-restore-confirm")?.props.disabled, true);
    await node("dav-restore-confirm")?.props.onClick();
    assert.equal(attempts, 0);
    node("dav-restore-ack")?.props["onUpdate:modelValue"](true);
    await flush();
    await node("dav-restore-confirm")?.props.onClick();
    await flush();
    assert.equal(attempts, 1);
    assert.ok(node("dav-restore-unknown"));
    await node("dav-recovery-preview")?.props.onClick();
    await flush();
    assert.equal(node("dav-restore-confirm")?.props.disabled, true);
    await node("dav-restore-confirm")?.props.onClick();
    assert.equal(attempts, 1);
  } finally {
    m.app.unmount();
  }
});

test("a new copy name clears approval and an uncertain copy identifies the reviewed sibling", async () => {
  const id = "a".repeat(64);
  const requests: string[] = [];
  const host = harness(
    async () => {
      throw Error("unexpected network");
    },
    undefined,
    {
      imports: {
        "./files-dav-recovery-api": {
          validDAVBackupId: (v: string) => v === id,
          validDAVRecoveryCopyName: (name: string, original: string) =>
            name !== original && !name.includes("/"),
          previewDAVRecovery: async () => ({
            backupId: id,
            sourceId: "dav-" + "f".repeat(32),
            folder: ["项目"],
            name: "报告.bin",
            sha256: "e".repeat(64),
            bytes: 42,
            canRestore: true,
          }),
          restoreDAVRecovery: async (
            _authority: unknown,
            _signal: unknown,
            _reviewed: unknown,
            name: string,
          ) => {
            requests.push(name);
            throw Error("dav_restore_unconfirmed");
          },
        },
      },
    },
  );
  const mounted = host.mount("DAVRecoveryPanel.vue", {
    active: true,
    session: "b".repeat(64),
    owner: "c".repeat(64),
    locale: "zh-Hans",
    receipt: id,
  });
  const node = (id: string) =>
    host.nodes().find((x) => x.props["data-testid"] === id);
  try {
    await node("dav-recovery-preview")?.props.onClick();
    await flush();
    node("dav-restore-ack")?.props["onUpdate:modelValue"](true);
    await flush();
    assert.equal(node("dav-restore-confirm")?.props.disabled, false);
    const field = node("dav-restore-copy-name");
    assert.ok(field);
    field.props["onUpdate:modelValue"]("报告.bin");
    await flush();
    assert.equal(field.props["aria-invalid"], true);
    const description = field.props["aria-describedby"];
    assert.ok(typeof description === "string" && description);
    const error = host.nodes().find((row) => row.props.id === description);
    assert.equal(error?.props.role, "alert");
    assert.equal(node("dav-restore-confirm")?.props.disabled, true);
    field.props["onUpdate:modelValue"]("报告 副本.bin");
    await flush();
    assert.equal(field.props["aria-invalid"], false);
    assert.equal(field.props["aria-describedby"], undefined);
    assert.ok(!host.nodes().some((row) => row.props.id === description));
    await flush();
    assert.equal(node("dav-restore-confirm")?.props.disabled, true);
    await node("dav-restore-confirm")?.props.onClick();
    assert.deepEqual(requests, []);
    node("dav-restore-ack")?.props["onUpdate:modelValue"](true);
    await flush();
    await node("dav-restore-confirm")?.props.onClick();
    await flush();
    assert.deepEqual(requests, ["报告 副本.bin"]);
    assert.ok(node("dav-restore-unknown"));
    assert.equal(node("dav-restore-copy-name")?.props.disabled, true);
    await node("dav-recovery-preview")?.props.onClick();
    await flush();
    assert.equal(node("dav-restore-confirm")?.props.disabled, true);
    await node("dav-restore-confirm")?.props.onClick();
    assert.deepEqual(requests, ["报告 副本.bin"]);
  } finally {
    mounted.app.unmount();
  }
});

test("WebDAV copy never offers restore for the native same-name sharp-S fold", async (t) => {
  const id = "a".repeat(64);
  const calls: string[] = [];
  const host = harness(
    async () => {
      throw Error("unexpected management request");
    },
    undefined,
    {
      imports: {
        "./files-dav-recovery-api": {
          validDAVBackupId: (value: unknown) => value === id,
          validDAVRecoveryCopyName,
          previewDAVRecovery: async () => ({
            backupId: id,
            sourceId: "dav-" + "f".repeat(32),
            folder: ["Owned"],
            name: "Straße.txt",
            sha256: "e".repeat(64),
            bytes: 3,
            canRestore: true,
          }),
          restoreDAVRecovery: async (
            _a: unknown,
            _s: unknown,
            _r: unknown,
            name: string,
          ) => {
            calls.push(name);
          },
        },
      },
    },
  );
  const mounted = host.mount("DAVRecoveryPanel.vue", {
    active: true,
    session: "b".repeat(64),
    owner: "c".repeat(64),
    locale: "en",
    receipt: id,
  });
  t.after(() => mounted.app.unmount());
  const byId = (id: string) => {
    const node = host.nodes().find((row) => row.props["data-testid"] === id);
    assert.ok(node, id);
    return node;
  };
  await flush();
  await byId("dav-recovery-preview").props.onClick();
  await flush();
  const name = byId("dav-restore-copy-name");
  name.props["onUpdate:modelValue"]("STRASSE.txt");
  await flush();
  assert.equal(name.props["aria-invalid"], true);
  assert.equal(byId("dav-restore-ack").props.disabled, true);
  await byId("dav-restore-confirm").props.onClick();
  assert.deepEqual(calls, []);
  name.props["onUpdate:modelValue"]("Straße 2.txt");
  await flush();
  assert.equal(name.props["aria-invalid"], false);
  byId("dav-restore-ack").props["onUpdate:modelValue"](true);
  await flush();
  await byId("dav-restore-confirm").props.onClick();
  assert.deepEqual(calls, ["Straße 2.txt"]);
});
