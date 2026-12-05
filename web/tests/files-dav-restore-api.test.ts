import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import {
  restoreDAVRecovery,
  type DAVRecoveryPreview,
} from "../src/files-dav-recovery-api.ts";

test("restoration sends only the reviewed receipt and accepts only exact confirmed readback", async () => {
  const authority = { session: "a".repeat(64), owner: "b".repeat(64) };
  const review: DAVRecoveryPreview = {
    backupId: "c".repeat(64),
    sourceId: "dav-" + "d".repeat(32),
    sha256: "e".repeat(64),
    etag: '"original"',
    name: "文档.bin",
    folder: [],
    bytes: 0,
    canRestore: true,
  };
  const signal = new AbortController().signal;
  let calls = 0;
  let mode = "valid";
  let copyName: string | undefined;
  const old = globalThis.fetch;
  setExpectedSession(authority.session);
  globalThis.fetch = async (url, req) => {
    calls++;
    assert.equal(url, "/api/files/dav-source/write/recovery/restore");
    assert.equal(req?.method, "POST");
    assert.equal(req?.redirect, "error");
    assert.equal(
      new Headers(req?.headers).get("X-Happy-Owner"),
      authority.owner,
    );
    assert.deepEqual(JSON.parse(String(req?.body)), {
      backupId: review.backupId,
      sourceId: review.sourceId,
      sha256: review.sha256,
      confirm: true,
      ...(copyName ? { copyName } : {}),
    });
    if (mode === "conflict") return new Response("{}", { status: 409 });
    if (mode === "unknown") return new Response("{}", { status: 503 });
    const s = JSON.stringify({
      restored: true,
      backupId: review.backupId,
      sha256: mode === "wrong" ? "0".repeat(64) : review.sha256,
      ...(copyName
        ? { copyName: mode === "wrong-name" ? "different.bin" : copyName }
        : {}),
    });
    return new Response(s, {
      status: 201,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(new TextEncoder().encode(s).byteLength),
      },
    });
  };
  try {
    await assert.rejects(
      restoreDAVRecovery(authority, signal, { ...review, canRestore: false }),
      /dav_restore_rejected/,
    );
    assert.equal(calls, 0);
    await restoreDAVRecovery(authority, signal, review);
    mode = "conflict";
    await assert.rejects(
      restoreDAVRecovery(authority, signal, review),
      /dav_restore_rejected/,
    );
    mode = "unknown";
    await assert.rejects(
      restoreDAVRecovery(authority, signal, review),
      /dav_restore_unconfirmed/,
    );
    mode = "wrong";
    await assert.rejects(
      restoreDAVRecovery(authority, signal, review),
      /dav_restore_unconfirmed/,
    );
    assert.equal(calls, 4);
    for (const bad of [
      "",
      review.name,
      "../forbidden.bin",
      "x%2F.bin",
      "复本.",
    ]) {
      await assert.rejects(
        restoreDAVRecovery(authority, signal, review, bad),
        /dav_restore_rejected/,
      );
    }
    assert.equal(calls, 4);
    mode = "valid";
    copyName = "恢复 副本.bin";
    await restoreDAVRecovery(authority, signal, review, copyName);
    mode = "wrong-name";
    await assert.rejects(
      restoreDAVRecovery(authority, signal, review, copyName),
      /dav_restore_unconfirmed/,
    );
    assert.equal(calls, 6);
    setExpectedSession("");
    await assert.rejects(
      restoreDAVRecovery(authority, signal, review),
      /files_forbidden/,
    );
    assert.equal(calls, 6);
  } finally {
    setExpectedSession("");
    globalThis.fetch = old;
  }
});
