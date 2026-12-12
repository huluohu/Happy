import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import {
  downloadDAVRecovery,
  previewDAVRecovery,
} from "../src/files-dav-recovery-api.ts";

test("only downloads bytes matching the reviewed recovery digest and size", async () => {
  const realFetch = globalThis.fetch;
  const authority = { session: "a".repeat(64), owner: "b".repeat(64) };
  const backupId = "c".repeat(64);
  const good = Uint8Array.of(0, 13, 255, 42);
  const sha256 = createHash("sha256").update(good).digest("hex");
  const manifest = {
    backupId,
    sourceId: "dav-" + "d".repeat(32),
    folder: ["目录"],
    name: "报告.bin",
    etag: '"v3"',
    sha256,
    bytes: good.length,
  };
  const signal = new AbortController().signal;
  const modes: boolean[] = [];
  let changed = false;
  let wrongPreview = false;
  setExpectedSession(authority.session);
  globalThis.fetch = async (url, options) => {
    assert.equal(url, "/api/files/dav-source/write/recovery");
    assert.equal(options?.method, "POST");
    assert.equal(options?.redirect, "error");
    const headers = new Headers(options?.headers);
    assert.equal(headers.get("X-Happy-Owner"), authority.owner);
    assert.equal(headers.get("X-Happy-Session"), authority.session);
    const request = JSON.parse(String(options?.body));
    assert.equal(request.backupId, backupId);
    modes.push(request.download);
    if (!request.download) {
      const raw = JSON.stringify(
        wrongPreview ? { ...manifest, backupId: "e".repeat(64) } : manifest,
      );
      return new Response(raw, {
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(raw)),
        },
      });
    }
    return new Response(changed ? Uint8Array.of(0, 13, 255, 43) : good, {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(good.length),
        "X-Happy-SHA256": sha256,
      },
    });
  };
  try {
    await assert.rejects(
      previewDAVRecovery(authority, signal, "../file"),
      /files_invalid/,
    );
    assert.deepEqual(modes, []);
    const reviewed = await previewDAVRecovery(authority, signal, backupId);
    assert.deepEqual(reviewed, manifest);
    const blob = await downloadDAVRecovery(authority, signal, reviewed);
    assert.deepEqual(new Uint8Array(await blob.arrayBuffer()), good);
    changed = true;
    await assert.rejects(
      downloadDAVRecovery(authority, signal, reviewed),
      /dav_recovery_invalid/,
    );
    wrongPreview = true;
    await assert.rejects(
      previewDAVRecovery(authority, signal, backupId),
      /dav_recovery_invalid/,
    );
    setExpectedSession("");
    await assert.rejects(
      downloadDAVRecovery(authority, signal, reviewed),
      /files_forbidden/,
    );
    assert.deepEqual(modes, [false, true, true, false]);
  } finally {
    setExpectedSession("");
    globalThis.fetch = realFetch;
  }
});

// Produce the exact Go json.Marshal field order/escaping. The private record
// contains version; the public review replaces it with backupId/bytes/canRestore.
const marshal = (value: unknown) =>
  JSON.stringify(value).replace(
    /[<>&\u2028\u2029]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
function nearLimit(recordSize: number, bytes: number, canRestore: boolean) {
  const entry = {
    sourceId: "dav-" + "d".repeat(32),
    folder: Array.from({ length: 6 }, () => "&".repeat(220)),
    name: "副本<>\u2028\u2029.bin",
    etag: '"v3"',
    sha256: createHash("sha256").update("copy").digest("hex"),
  };
  const raw = () => marshal({ version: 1, ...entry });
  entry.name += "x".repeat(recordSize - Buffer.byteLength(raw()));
  assert.equal(Buffer.byteLength(raw()), recordSize);
  const backupId = createHash("sha256").update(raw()).digest("hex");
  const review = { backupId, ...entry, bytes, canRestore };
  return { review, payload: marshal(review) };
}

test("review a full 8192-byte DAV record including the separate Go response envelope, without raising record or download limits", async () => {
  const realFetch = globalThis.fetch;
  const authority = { session: "a".repeat(64), owner: "b".repeat(64) };
  const signal = new AbortController().signal;
  const limit = nearLimit(8192, 8 << 20, false);
  const small = nearLimit(8192, 4, true);
  const over = nearLimit(8193, 4, true);
  let payload = limit.payload;
  const calls: boolean[] = [];
  setExpectedSession(authority.session);
  globalThis.fetch = async (url, init) => {
    assert.equal(url, "/api/files/dav-source/write/recovery");
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Owner"),
      authority.owner,
    );
    const { download } = JSON.parse(String(init?.body));
    calls.push(download);
    return download
      ? new Response("copy", {
          headers: {
            "Content-Type": "application/octet-stream",
            "Content-Length": "4",
            "X-Happy-SHA256": small.review.sha256,
          },
        })
      : new Response(payload, {
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(Buffer.byteLength(payload)),
          },
        });
  };
  try {
    const read = (fixture = limit) =>
      previewDAVRecovery(authority, signal, fixture.review.backupId);
    assert.equal(Buffer.byteLength(payload), 8293);
    assert.deepEqual(await read(), limit.review);
    payload += " ";
    await assert.rejects(read(), /dav_recovery_invalid/);
    payload = marshal({ ...limit.review, bytes: (8 << 20) + 1 });
    await assert.rejects(read(), /dav_recovery_invalid/);
    payload = over.payload;
    assert.ok(Buffer.byteLength(payload) < 8293);
    await assert.rejects(read(over), /dav_recovery_invalid/);
    payload = marshal({ ...small.review, x: 0 });
    await assert.rejects(read(small), /dav_recovery_invalid/);
    payload = JSON.stringify(over.review);
    assert.ok(Buffer.byteLength(payload) < 8192);
    await assert.rejects(read(over), /dav_recovery_invalid/);
    payload = small.payload + " ";
    await assert.rejects(read(small), /dav_recovery_invalid/);
    payload = small.payload;
    const reviewed = await read(small);
    assert.deepEqual(reviewed, small.review);
    assert.equal(
      await (await downloadDAVRecovery(authority, signal, reviewed)).text(),
      "copy",
    );
    assert.deepEqual(calls, [
      false,
      false,
      false,
      false,
      false,
      false,
      false,
      false,
      true,
    ]);
  } finally {
    setExpectedSession("");
    globalThis.fetch = realFetch;
  }
});
