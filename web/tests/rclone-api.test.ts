import test from "node:test";
import assert from "node:assert/strict";
import { downloadRcloneResult, rcloneRequest } from "../src/rclone-api.ts";
import { setExpectedSession, APIError } from "../src/api.ts";
import { fixture, receipt } from "./rclone-fixture.ts";
import { fileSHA256 } from "../src/file-browser-model.ts";
const rejected = (e: unknown) =>
  e instanceof APIError && e.code === "rclone_invalid";
test("Rclone fixed-action transport uses canonical session headers and never accepts binary/secret ingress", async (t) => {
  const original = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = original;
    setExpectedSession("");
  });
  setExpectedSession("a".repeat(64));
  let calls = 0;
  globalThis.fetch = async (input, init) => {
    calls++;
    assert.equal(input, "/api/rclone/capability");
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Session"],
      "a".repeat(64),
    );
    assert.equal(init?.credentials, "same-origin");
    return new Response("{}", {
      headers: { "Content-Type": "application/json" },
    });
  };
  await rcloneRequest("capability");
  assert.equal(calls, 1);
  await assert.rejects(() =>
    rcloneRequest("preview", { binaryPath: "/bin/sh", password: "forbidden" }),
  );
  assert.equal(calls, 1);
});
test("Rclone transport rejects duplicate/bad UTF8/oversize and closes unusable response bodies", async (t) => {
  const original = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = original;
  });
  for (const bytes of [
    new TextEncoder().encode('{"x":1,"x":2}'),
    new Uint8Array([255]),
    new TextEncoder().encode(" ".repeat(16385) + "{}"),
  ]) {
    globalThis.fetch = async () =>
      new Response(bytes, { headers: { "Content-Type": "application/json" } });
    await assert.rejects(() => rcloneRequest("capability"), rejected);
  }
  let cancelled = 0;
  globalThis.fetch = async () =>
    new Response(
      new ReadableStream({
        cancel() {
          cancelled++;
        },
      }),
      { headers: { "Content-Type": "text/plain" } },
    );
  await assert.rejects(() => rcloneRequest("capability"), rejected);
  assert.equal(cancelled, 1);
});
test("Rclone already-revoked read never dispatches a new request", async (t) => {
  const original = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = original;
  });
  let called = 0;
  globalThis.fetch = async () => {
    called++;
    return new Response("{}", {
      headers: { "Content-Type": "application/json" },
    });
  };
  const c = new AbortController();
  c.abort();
  await assert.rejects(() => rcloneRequest("capability", undefined, c.signal));
  assert.equal(called, 0);
});

test("execute requires the actual-dispatch hook and a revoked queued request never invokes it", async (t) => {
  const original = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = original;
  });
  let sent = 0,
    hook = 0;
  globalThis.fetch = async () => {
    sent++;
    return new Response("{}", {
      headers: { "Content-Type": "application/json" },
    });
  };
  const body = {
    reviewId: "a".repeat(48),
    key: "k-" + "b".repeat(32),
    confirm: true,
  };
  await assert.rejects(() => rcloneRequest("execute", body), rejected);
  assert.equal(sent, 0);
  const c = new AbortController();
  c.abort();
  await assert.rejects(() =>
    rcloneRequest("execute", body, c.signal, () => {
      hook++;
    }),
  );
  assert.equal(sent, 0);
  assert.equal(hook, 0);
});

test("Verified-copy download uses the original receipt and verifies exact bytes; invalid and unconfirmed copies never yield a Blob", async (t) => {
  const original = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = original;
    setExpectedSession("");
  });
  setExpectedSession("a".repeat(64));
  const review = await fixture();
  const good = new TextEncoder().encode("data");
  review.file.sha256 = await fileSHA256(good);
  const job = receipt(review);
  let hits = 0;
  let content = good;
  let length = "4";
  globalThis.fetch = async (input, init) => {
    hits++;
    assert.equal(input, "/api/rclone/download");
    assert.deepEqual(JSON.parse(String(init?.body)), { jobId: job.id });
    assert.equal(init?.redirect, "error");
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Session"],
      "a".repeat(64),
    );
    return new Response(content, {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": length,
      },
    });
  };
  const { signal } = new AbortController();
  assert.equal(await (await downloadRcloneResult(job, signal)).text(), "data");
  content = new TextEncoder().encode("oops");
  await assert.rejects(
    () => downloadRcloneResult(job, signal),
    (e: unknown) =>
      e instanceof APIError && e.code === "rclone_result_unavailable",
  );
  content = good;
  length = "5";
  await assert.rejects(() => downloadRcloneResult(job, signal), rejected);
  await assert.rejects(() =>
    downloadRcloneResult(receipt(review, "unknown"), signal),
  );
  assert.equal(hits, 3);
});
