import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import {
  createDAVDirectory,
  loadDAVMkdir,
} from "../src/files-dav-write-api.ts";

test("WebDAV directory writer uses the authorized same-origin route and refuses stale or ambiguous data", async () => {
  const previous = globalThis.fetch;
  const session = "a".repeat(64);
  const owner = "b".repeat(64);
  const sourceId = "dav-" + "c".repeat(32);
  const folder = ["年度"];
  const name = "项目 A";
  const signal = new AbortController().signal;
  const authority = { session, owner };
  const reply = (value: unknown, status: number) => {
    const json = JSON.stringify(value);
    return new Response(json, {
      status,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(new TextEncoder().encode(json).length),
      },
    });
  };
  let calls = 0;
  setExpectedSession(session);
  globalThis.fetch = async (route, init) => {
    calls++;
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("X-Happy-Session"), session);
    assert.equal(headers.get("X-Happy-Owner"), owner);
    assert.equal(init?.credentials, "same-origin");
    assert.equal(init?.redirect, "error");
    if (calls === 1) {
      assert.equal(route, "/api/files/dav-source/write");
      assert.equal(init?.method, "GET");
      assert.equal(init?.body, undefined);
      return reply({ sourceId }, 200);
    }
    assert.equal(route, "/api/files/dav-source/write/mkdir");
    assert.equal(init?.method, "POST");
    assert.deepEqual(JSON.parse(String(init?.body)), {
      sourceId,
      folder,
      name,
      confirm: true,
    });
    if (calls === 2) return reply({ created: true }, 201);
    if (calls === 3)
      return reply({ code: "dav_source_collection_rejected" }, 409);
    return reply({ code: "dav_source_write_unconfirmed" }, 503);
  };
  try {
    assert.equal(await loadDAVMkdir(authority, signal), sourceId);
    await createDAVDirectory(authority, signal, sourceId, folder, name);
    await assert.rejects(
      createDAVDirectory(authority, signal, sourceId, folder, name),
      /dav_mkdir_rejected/,
    );
    await assert.rejects(
      createDAVDirectory(authority, signal, sourceId, folder, name),
      /dav_mkdir_unconfirmed/,
    );
    await assert.rejects(
      createDAVDirectory(authority, signal, sourceId, folder, "../escape"),
      /files_invalid/,
    );
    setExpectedSession("d".repeat(64));
    await assert.rejects(loadDAVMkdir(authority, signal), /files_forbidden/);
    assert.equal(calls, 4);
  } finally {
    globalThis.fetch = previous;
    setExpectedSession("");
  }
});
