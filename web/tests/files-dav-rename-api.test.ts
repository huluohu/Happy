import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { setExpectedSession } from "../src/api.ts";
import { loadDAVRename, renameDAVFile } from "../src/files-dav-write-api.ts";

test("a matching read and explicit version precede the rename, and stale reads never mutate", async () => {
  const original = globalThis.fetch;
  const authority = { session: "a".repeat(64), owner: "b".repeat(64) };
  const sourceId = "dav-" + "c".repeat(32);
  const input = {
    sourceId,
    folder: ["年度"],
    from: "原 A.bin",
    to: "新 A.bin",
    ifMatch: '"fixture-v1"',
  };
  const bytes = Uint8Array.of(0, 255, 128, 32);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const signal = new AbortController().signal;
  let calls: string[] = [];
  let stale = false;
  const json = (object: unknown, status = 200) => {
    const body = JSON.stringify(object);
    return new Response(body, {
      status,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(Buffer.byteLength(body)),
      },
    });
  };
  setExpectedSession(authority.session);
  globalThis.fetch = async (url, opts) => {
    const headers = new Headers(opts?.headers);
    assert.equal(headers.get("X-Happy-Session"), authority.session);
    assert.equal(opts?.credentials, "same-origin");
    assert.equal(opts?.redirect, "error");
    if (url === "/api/files/dav-source/download") {
      calls.push("read");
      assert.deepEqual(JSON.parse(String(opts?.body)), {
        name: input.from,
        folder: input.folder,
        ifMatch: input.ifMatch,
      });
      assert.equal(headers.has("X-Happy-DAV-Source"), false);
      return new Response(bytes, {
        headers: {
          "Content-Type": "application/octet-stream",
          "Content-Length": "4",
          ETag: stale ? '"new"' : input.ifMatch,
        },
      });
    }
    assert.equal(url, "/api/files/dav-source/write/rename");
    assert.equal(headers.get("X-Happy-Owner"), authority.owner);
    if (opts?.method === "GET") {
      calls.push("status");
      return json({ sourceId });
    }
    calls.push("rename");
    assert.deepEqual(JSON.parse(String(opts?.body)), {
      ...input,
      sha256,
      confirm: true,
    });
    return json({ renamed: true, sha256 });
  };
  try {
    assert.equal(await loadDAVRename(authority, signal), sourceId);
    await renameDAVFile(authority, signal, input);
    assert.deepEqual(calls, ["status", "read", "rename"]);
    stale = true;
    calls = [];
    await assert.rejects(
      renameDAVFile(authority, signal, input),
      /dav_source_revision_changed/,
    );
    assert.deepEqual(calls, ["read"]);
    await assert.rejects(
      renameDAVFile(authority, signal, { ...input, ifMatch: 'W/"x"' }),
      /files_invalid/,
    );
    assert.deepEqual(calls, ["read"]);
  } finally {
    setExpectedSession("");
    globalThis.fetch = original;
  }
});
