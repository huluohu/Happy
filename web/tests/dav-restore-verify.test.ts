import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { setExpectedSession } from "../src/api.ts";
import * as recovery from "../src/files-dav-recovery-api.ts";
import { flush, harness } from "./auth-static-harness.ts";

const authority = { session: "a".repeat(64), owner: "b".repeat(64) };
const bytes = Uint8Array.of(1, 2, 3);
const preview = {
  backupId: "c".repeat(64),
  sourceId: "dav-" + "d".repeat(32),
  name: "原始.bin",
  folder: ["项目"],
  etag: '"old"',
  sha256: createHash("sha256").update(bytes).digest("hex"),
  bytes: bytes.length,
  canRestore: true,
};
const copy = "副本.bin";
test("verify an uncertain restore only by fresh owner preview and an exact source-bound read", async (t) => {
  const old = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = old;
    setExpectedSession("");
  });
  setExpectedSession(authority.session);
  let mode = "same",
    target = copy;
  const calls: string[] = [];
  globalThis.fetch = async (url, req) => {
    const headers = new Headers(req?.headers);
    assert.equal(headers.get("X-Happy-Session"), authority.session);
    assert.equal(req?.redirect, "error");
    assert.equal(req?.method, "POST");
    const body = JSON.parse(String(req?.body));
    if (url === "/api/files/dav-source/write/recovery") {
      calls.push("preview");
      if (mode === "lost-session") setExpectedSession("");
      assert.equal(headers.get("X-Happy-Owner"), authority.owner);
      assert.deepEqual(body, { backupId: preview.backupId, download: false });
      const raw = JSON.stringify(
        mode === "changed" ? { ...preview, folder: ["other"] } : preview,
      );
      return new Response(raw, {
        headers: {
          "Content-Length": String(Buffer.byteLength(raw)),
          "Content-Type": "application/json",
        },
      });
    }
    calls.push("read");
    assert.equal(url, "/api/files/dav-source/download");
    assert.equal(headers.get("X-Happy-DAV-Source"), preview.sourceId);
    assert.deepEqual(body, { name: target, folder: preview.folder });
    return new Response(mode === "different" ? Uint8Array.of(3, 2, 1) : bytes, {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": "3",
        "X-Happy-DAV-Source":
          mode === "wrong" ? "dav-" + "e".repeat(32) : preview.sourceId,
      },
    });
  };
  const verify = () =>
    recovery.verifyDAVRestoreTarget(
      authority,
      new AbortController().signal,
      preview,
      target,
    );
  assert.equal(await verify(), true);
  target = preview.name;
  mode = "different";
  assert.equal(await verify(), false);
  mode = "wrong";
  await assert.rejects(verify(), /dav_source_changed/);
  mode = "changed";
  await assert.rejects(verify(), /dav_recovery_invalid/);
  target = "../other";
  await assert.rejects(verify());
  target = copy;
  mode = "lost-session";
  await assert.rejects(verify(), /files_forbidden/);
  assert.deepEqual(calls, [
    "preview",
    "read",
    "preview",
    "read",
    "preview",
    "read",
    "preview",
    "preview",
  ]);
});
test("verification needs distinct consent, never repeats the write, and cannot publish to a different owner", async (t) => {
  let writes = 0,
    checks = 0;
  let complete!: (matched: boolean) => void;
  const host = harness(
    async () => assert.fail("no ambient request"),
    undefined,
    {
      imports: {
        "./files-dav-recovery-api": {
          ...recovery,
          previewDAVRecovery: async () => preview,
          restoreDAVRecovery: async () => {
            writes++;
            throw Error("dav_restore_unconfirmed");
          },
          verifyDAVRestoreTarget: async (
            who: typeof authority,
            _signal: AbortSignal,
            view: typeof preview,
            name: string,
          ) => {
            checks++;
            assert.equal(who.owner, authority.owner);
            assert.equal(who.session, authority.session);
            assert.equal(view.backupId, preview.backupId);
            assert.equal(name, copy);
            if (checks === 1) return true;
            if (checks === 2) return false;
            return new Promise<boolean>((resolve) => {
              complete = resolve;
            });
          },
        },
      },
    },
  );
  const panel = host.mount("DAVRecoveryPanel.vue", {
    active: true,
    ...authority,
    receipt: preview.backupId,
    locale: "en",
  });
  t.after(() => panel.app.unmount());
  const row = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "dav-" + id);
  const click = async (id: string) => {
    const e = row(id);
    assert.ok(e, id);
    await e.props.onClick();
    await flush();
  };
  const set = async (id: string, v: unknown) => {
    row(id)!.props["onUpdate:modelValue"](v);
    await flush();
  };
  await click("recovery-preview");
  await set("restore-copy-name", copy);
  await set("restore-ack", true);
  await click("restore-confirm");
  await click("recovery-preview");
  await click("restore-verify");
  assert.equal(checks, 0);
  for (const expected of ["match", "different"]) {
    await set("restore-verify-ack", true);
    await click("restore-verify");
    assert.ok(row("restore-verify-" + expected));
    assert.ok(row("restore-unknown"));
    assert.ok(!row("restore-done"));
    assert.equal(row("restore-verify")?.props.disabled, true);
    await click("restore-confirm");
    assert.equal(writes, 1);
  }
  await set("restore-verify-ack", true);
  const pending = click("restore-verify");
  await flush();
  panel.props.owner = "f".repeat(64);
  await flush();
  complete(true);
  await pending;
  assert.ok(!row("restore-verify-match"));
  assert.ok(!row("restore-unknown"));
  assert.equal(checks, 3);
});

test("a target read stops at the reviewed byte budget and requires exact EOF", async (t) => {
  const old = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = old;
    setExpectedSession("");
  });
  setExpectedSession(authority.session);
  const cases = [
    {
      name: "exact split response",
      length: "3",
      parts: [bytes.slice(0, 1), bytes.slice(1)],
      reads: 3,
      cancelled: 0,
      accept: true,
    },
    {
      name: "changed size header",
      length: "4",
      parts: [bytes, bytes],
      reads: 0,
      cancelled: 1,
    },
    {
      name: "over recovery maximum",
      length: "8388609",
      parts: [bytes],
      reads: 0,
      cancelled: 1,
    },
    {
      name: "missing required length",
      length: null,
      parts: [bytes],
      reads: 0,
      cancelled: 1,
    },
    {
      name: "surplus in final part",
      length: "3",
      parts: [bytes.slice(0, 1), bytes, bytes],
      reads: 2,
      cancelled: 1,
    },
    {
      name: "surplus after matching digest prefix",
      length: "3",
      parts: [bytes, bytes, bytes],
      reads: 2,
      cancelled: 1,
    },
    {
      name: "truncated",
      length: "3",
      parts: [bytes.slice(0, 2)],
      reads: 2,
      cancelled: 0,
    },
  ];
  for (const row of cases)
    await t.test(row.name, async () => {
      let reads = 0,
        cancelled = 0;
      globalThis.fetch = async (url) => {
        if (url === "/api/files/dav-source/write/recovery") {
          const raw = JSON.stringify(preview);
          return new Response(raw, {
            headers: {
              "Content-Type": "application/json",
              "Content-Length": String(Buffer.byteLength(raw)),
            },
          });
        }
        assert.equal(url, "/api/files/dav-source/download");
        const stream = new ReadableStream<Uint8Array>(
          {
            pull(controller) {
              const part = row.parts[reads++];
              if (part) controller.enqueue(part);
              else controller.close();
            },
            cancel() {
              cancelled++;
            },
          },
          { highWaterMark: 0 },
        );
        return new Response(stream, {
          headers: {
            "Content-Type": "application/octet-stream",
            "X-Happy-DAV-Source": preview.sourceId,
            ...(row.length ? { "Content-Length": row.length } : {}),
          },
        });
      };
      const check = recovery.verifyDAVRestoreTarget(
        authority,
        new AbortController().signal,
        preview,
        copy,
      );
      if (row.accept) assert.equal(await check, true);
      else await assert.rejects(check, /files_invalid/);
      assert.deepEqual(
        { reads, cancelled },
        { reads: row.reads, cancelled: row.cancelled },
      );
    });
});

test("a later backup ID cannot hide the original uncertain target or replay a restore", async (t) => {
  const ids = [preview.backupId, "e".repeat(64)];
  const calls: string[] = [];
  const host = harness(
    async () => assert.fail("no ambient request"),
    undefined,
    {
      imports: {
        "./files-dav-recovery-api": {
          ...recovery,
          previewDAVRecovery: async (
            _who: unknown,
            _signal: AbortSignal,
            id: string,
          ) => {
            calls.push("preview:" + id);
            return {
              ...preview,
              backupId: id,
              folder: id === ids[0] ? ["old"] : ["new"],
            };
          },
          restoreDAVRecovery: async (
            _who: unknown,
            _signal: AbortSignal,
            review: typeof preview,
            name: string,
          ) => {
            calls.push("write:" + review.backupId + ":" + name);
            throw Error("dav_restore_unconfirmed");
          },
          verifyDAVRestoreTarget: async (
            _who: unknown,
            _signal: AbortSignal,
            review: typeof preview,
            name: string,
          ) => {
            calls.push(
              "read:" + review.backupId + ":" + review.folder[0] + ":" + name,
            );
            return true;
          },
        },
      },
    },
  );
  const panel = host.mount("DAVRecoveryPanel.vue", {
    active: true,
    ...authority,
    receipt: ids[0],
    locale: "en",
    blocked: false,
  });
  t.after(() => panel.app.unmount());
  const node = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "dav-" + id);
  const set = async (id: string, value: unknown) => {
    node(id)!.props["onUpdate:modelValue"](value);
    await flush();
  };
  const click = async (id: string) => {
    const button = node(id);
    assert.ok(button, id);
    await button.props.onClick();
    await flush();
  };
  for (const id of ids) {
    panel.props.receipt = id;
    await flush();
    await click("recovery-preview");
    await set("restore-copy-name", copy);
    await set("restore-ack", true);
    await click("restore-confirm");
    assert.ok(node("restore-unknown"));
  }
  assert.equal(calls.length, 4);
  const original = "restore-reopen-0";
  const second = "restore-reopen-1";
  assert.ok(node(original));
  assert.equal(node(second)?.props.disabled, true);
  await set("restore-verify-ack", true);
  await click(original);
  assert.equal(node("restore-verify")?.props.disabled, true);
  await click("restore-verify");
  assert.equal(
    calls.length,
    4,
    "switching must not read, restore or reuse consent",
  );
  await set("restore-verify-ack", true);
  await click("restore-verify");
  assert.equal(calls.at(-1), "read:" + ids[0] + ":old:" + copy);
  assert.ok(node("restore-verify-match"));
  assert.ok(node("restore-unknown"));
  await set("recovery-id", "");
  assert.ok(!node("restore-verify-match"));
  await click(second);
  assert.equal(node("restore-verify")?.props.disabled, true);
  await set("restore-verify-ack", true);
  await click("restore-verify");
  assert.equal(calls.at(-1), "read:" + ids[1] + ":new:" + copy);
  const detached = node(original)!.props.onClick;
  panel.props.blocked = true;
  await flush();
  assert.ok(!node(original));
  panel.props.blocked = false;
  await flush();
  assert.ok(node(original));
  panel.props.owner = "f".repeat(64);
  await flush();
  await detached();
  await flush();
  assert.ok(!node(original));
  assert.ok(!node(second));
  assert.ok(!node("restore-unknown"));
  assert.equal(node("recovery-preview")?.props.disabled, true);
  assert.equal(calls.length, 6);
});
