import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import {
  createFolderReadiness,
  decodeFolderReadiness,
  folderReadinessHTTPProof,
} from "../src/file-browser-folder-readiness.ts";

const raw =
  '{"protocol":3,"mode":"read-only","namespace":{"id":"root","revision":1}}';
const exact = JSON.parse(raw);
const reply = (status: number, body = raw) =>
  new Response(body, {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
const stamp = "a".repeat(64);
const adoption = () => ({ mode: "read-only" as const, current: () => true });

test("closed schema only accepts the readonly genesis namespace", () => {
  assert.deepEqual(decodeFolderReadiness(exact), exact);
  for (const bad of [
    { ...exact, canMove: true },
    { ...exact, newer: {} },
    { ...exact, protocol: 2 },
    { ...exact, mode: "write" },
    { ...exact, namespace: { id: "d-" + "0".repeat(32), revision: 1 } },
    { ...exact, namespace: { id: "root", revision: 2 } },
    { ...exact, namespace: { ...exact.namespace, files: [] } },
  ])
    assert.equal(decodeFolderReadiness(bad), null);
});

test("explicit live adoption uses only exact readiness GET and never adopts error bytes", async (t) => {
  t.after(() => setExpectedSession(""));
  setExpectedSession(stamp);
  const replies = [
    reply(200),
    reply(409, raw),
    reply(503, raw),
    reply(
      200,
      '{"protocol":3,"protocol":3,"mode":"read-only","namespace":{"id":"root","revision":1}}',
    ),
    reply(403, raw),
  ];
  const fetch = t.mock.method(
    globalThis,
    "fetch",
    async (path: string, init: RequestInit) => {
      assert.equal(path, "/api/files/folders/readiness");
      assert.equal(init.method, "GET");
      assert.equal(init.credentials, "same-origin");
      assert.equal(init.redirect, "error");
      assert.equal(init.body, undefined);
      assert.deepEqual(init.headers, {
        "X-Happy-Session": stamp,
        "X-Happy-File-Protocol": "3",
      });
      return replies.shift()!;
    },
  );
  const c = createFolderReadiness(folderReadinessHTTPProof);
  await c.read();
  c.adopt({ mode: "read-only", current: () => false });
  await c.read();
  assert.equal(fetch.mock.callCount(), 0);
  const approved = adoption();
  c.adopt(approved);
  await c.read();
  assert.deepEqual(c.state, { status: "ready", view: exact });
  for (const status of [
    "unavailable",
    "unavailable",
    "unavailable",
    "hidden",
  ] as const) {
    await c.read();
    assert.deepEqual(c.state, { status });
  }
  c.adopt(approved);
  await c.read();
  assert.equal(fetch.mock.callCount(), 5);
});

test("owner replacement aborts the original read; late readiness is not visible", async (t) => {
  t.after(() => setExpectedSession(""));
  setExpectedSession(stamp);
  const calls: { signal: AbortSignal; send: (r: Response) => void }[] = [];
  t.mock.method(
    globalThis,
    "fetch",
    (_path: string, init: RequestInit) =>
      new Promise<Response>((send) =>
        calls.push({ signal: init.signal!, send }),
      ),
  );
  const c = createFolderReadiness(folderReadinessHTTPProof);
  c.adopt(adoption());
  const old = c.read();
  await new Promise((done) => setImmediate(done));
  assert.equal(calls.length, 1);
  c.adopt(adoption());
  assert.equal(calls[0]!.signal.aborted, true);
  setExpectedSession("b".repeat(64));
  const next = c.read();
  await new Promise((done) => setImmediate(done));
  calls[0]!.send(reply(200));
  await old;
  assert.equal(c.state.status, "loading");
  calls[1]!.send(reply(200));
  await next;
  assert.equal(c.state.status, "ready");
});
