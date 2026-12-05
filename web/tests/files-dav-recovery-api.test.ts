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
