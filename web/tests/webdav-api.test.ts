import test from "node:test";
import assert from "node:assert/strict";
import {
  webdavManagementRequest,
  setExpectedSession,
  APIError,
} from "../src/api.ts";
test("WebDAV request reuses session source and exact owner header, bounded exact JSON only", async () => {
  const old = globalThis.fetch;
  let body = "[]";
  let called = 0;
  setExpectedSession("a".repeat(64));
  globalThis.fetch = async (url, options) => {
    called++;
    assert.equal(url, "/api/webdav/resources");
    const h = options?.headers as Record<string, string>;
    assert.equal(h["X-Happy-Session"], "a".repeat(64));
    assert.equal(h["X-Happy-Owner"], "b".repeat(64));
    assert.equal(options?.method, "POST");
    assert.equal(options?.body, "{}");
    return new Response(body, {
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    assert.deepEqual(
      await webdavManagementRequest("webdav/resources", {}, "b".repeat(64)),
      [],
    );
    body = '{"a":1,"a":2}';
    await assert.rejects(
      webdavManagementRequest("webdav/resources", {}, "b".repeat(64)),
      APIError,
    );
    body = " ".repeat(131073);
    await assert.rejects(
      webdavManagementRequest("webdav/resources", {}, "b".repeat(64)),
      APIError,
    );
    const n = called;
    await assert.rejects(
      webdavManagementRequest("webdav/resources?x", {}, "b".repeat(64)),
    );
    await assert.rejects(webdavManagementRequest("webdav/resources", {}, ""));
    assert.equal(called, n);
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
