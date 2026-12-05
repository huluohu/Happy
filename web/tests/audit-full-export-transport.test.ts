import test from "node:test";
import assert from "node:assert/strict";
import { APIError, setExpectedSession } from "../src/api.ts";
import { clock, deferred, bounded, flush } from "./helpers/json-deadline.ts";
const module = await import("../src/audit-full-export.ts").catch(() => null);
const encode = (s: string) => new TextEncoder().encode(s);
function response(
  bytes: Uint8Array,
  patch: Record<string, string> = {},
  status = 200,
) {
  return new Response(bytes, {
    status,
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition":
        'attachment; filename="happy-audit-all-20261116T120000.csv"',
      "Content-Length": String(bytes.length),
      ...patch,
    },
  });
}
const failure =
  (code = "audit_request_failed") =>
  (error: unknown) =>
    error instanceof APIError && error.code === code;
test("full audit transport module exists", () => assert.ok(module));
test("exact 8MiB returns complete blob and bounded preview with shared session header", async (t) => {
  assert.ok(module);
  clock(t);
  setExpectedSession("a".repeat(64));
  const bytes = new Uint8Array(8 * 1024 * 1024).fill(65);
  globalThis.fetch = async (input, init) => {
    assert.equal(input, "/api/audit/export-all");
    assert.equal(init?.method, "POST");
    assert.equal(init?.credentials, "same-origin");
    assert.equal(init?.redirect, "error");
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Session"),
      "a".repeat(64),
    );
    assert.deepEqual(JSON.parse(String(init?.body)), {
      query: { service: "one" },
      locale: "en",
      format: "csv",
    });
    return response(bytes);
  };
  const result = await module.exportAllAudit({ service: "one" }, "en", "csv");
  assert.equal(result.bytes, bytes.length);
  assert.equal(result.blob.size, bytes.length);
  assert.equal(result.preview.length, 16384);
  assert.deepEqual(new Uint8Array(await result.blob.arrayBuffer()), bytes);
});
test("strict length, headers, status and UTF8 refuse partial or malformed artifacts", async (t) => {
  assert.ok(module);
  clock(t);
  for (const make of [
    () => response(encode("ok"), { "Content-Length": "3" }),
    () => response(encode("ok"), { "Content-Length": "1" }),
    () => response(encode("ok"), { "Content-Length": "02" }),
    () => response(encode("ok"), { "Content-Length": "" }),
    () => response(encode("ok"), { "Content-Type": "text/plain" }),
    () => response(encode("ok"), { "Content-Range": "bytes 0-1/2" }),
    () =>
      response(encode("ok"), {
        "Content-Disposition":
          'attachment; filename="happy-audit-all-20261116T120000.md"',
      }),
    () => response(encode("ok"), {}, 201),
    () => response(new Uint8Array([0xff])),
  ]) {
    globalThis.fetch = async () => make();
    await assert.rejects(module.exportAllAudit({}, "en", "csv"), failure());
  }
  globalThis.fetch = async () => response(new Uint8Array(8 * 1024 * 1024 + 1));
  await assert.rejects(
    module.exportAllAudit({}, "en", "csv"),
    failure("audit_export_limit"),
  );
});
test("UTF8 chunk splits preserve complete blob and preview never ends in half a surrogate", async (t) => {
  assert.ok(module);
  clock(t);
  const bytes = encode("a".repeat(16383) + "😀" + "終");
  globalThis.fetch = async () => {
    const headers = response(bytes).headers;
    return new Response(
      new ReadableStream({
        start(c) {
          c.enqueue(bytes.slice(0, 16384));
          c.enqueue(bytes.slice(16384));
          c.close();
        },
      }),
      { headers },
    );
  };
  const result = await module.exportAllAudit({}, "en", "csv");
  assert.equal(result.preview, "a".repeat(16383));
  assert.equal(await result.blob.text(), "a".repeat(16383) + "😀" + "終");
});
test("bounded JSON errors preserve codes and reject oversized or malformed bodies", async (t) => {
  assert.ok(module);
  clock(t);
  globalThis.fetch = async () =>
    new Response('{"code":"forbidden"}', {
      status: 403,
      headers: { "Content-Type": "application/json" },
    });
  await assert.rejects(
    module.exportAllAudit({}, "en", "csv"),
    failure("forbidden"),
  );
  for (const text of [
    '{"code":"x","secret":"bad"}',
    "x".repeat(4097),
    "[]",
    '{"code":12}',
  ]) {
    globalThis.fetch = async () =>
      new Response(text, {
        status: 400,
        headers: { "Content-Type": "application/json" },
      });
    await assert.rejects(module.exportAllAudit({}, "en", "csv"), failure());
  }
});
test("caller abort settles even if fetch ignores signal and cancels late body", async (t) => {
  assert.ok(module);
  clock(t);
  const late = deferred<Response>();
  let cancelled = 0;
  const controller = new AbortController();
  globalThis.fetch = () => late.promise;
  const pending = module.exportAllAudit({}, "en", "csv", controller.signal);
  controller.abort();
  await assert.rejects(bounded(pending), failure());
  late.resolve(
    new Response(
      new ReadableStream({
        cancel() {
          cancelled++;
        },
      }),
      { headers: response(encode("a")).headers },
    ),
  );
  await flush();
  assert.equal(cancelled, 1);
});
for (const phase of ["headers", "body"] as const)
  test(`absolute deadline cancels stalled ${phase} without waiting for cancellation`, async (t) => {
    assert.ok(module);
    const time = clock(t),
      late = deferred<Response>();
    let cancelled = 0;
    const body = new ReadableStream<Uint8Array>({
      cancel() {
        cancelled++;
        return new Promise(() => {});
      },
    });
    globalThis.fetch = () =>
      phase === "headers"
        ? late.promise
        : Promise.resolve(
            new Response(body, { headers: response(encode("a")).headers }),
          );
    const pending = module.exportAllAudit({}, "en", "csv");
    await flush();
    time.move(-60000, 8000);
    time.fire();
    await assert.rejects(bounded(pending), failure());
    if (phase === "headers") {
      late.resolve(
        new Response(body, { headers: response(encode("a")).headers }),
      );
      await flush();
    }
    assert.equal(cancelled, 1);
    assert.equal(time.active, 0);
  });

test("strict request DTO rejects cursor/limit and pre-abort dispatches nothing", async (t) => {
  assert.ok(module);
  clock(t);
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return response(encode("ok"));
  };
  for (const query of [{ cursor: "" }, { limit: 100 }, { service: 4 }, []])
    await assert.rejects(
      module.exportAllAudit(query as never, "en", "csv"),
      failure(),
    );
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    module.exportAllAudit({}, "en", "csv", controller.signal),
    failure(),
  );
  assert.equal(calls, 0);
});
test("markdown type/name are exact and empty complete body remains an actual artifact", async (t) => {
  assert.ok(module);
  clock(t);
  globalThis.fetch = async () =>
    response(new Uint8Array(), {
      "Content-Type": "text/markdown; charset=utf-8",
      "Content-Disposition":
        'attachment; filename="happy-audit-all-20261116T120000.md"',
    });
  const result = await module.exportAllAudit({}, "zh-Hans", "markdown");
  assert.equal(result.format, "markdown");
  assert.equal(result.bytes, 0);
  assert.equal(result.preview, "");
});
test("8MiB stream overflow and incomplete UTF8 tail are refused without a partial artifact", async (t) => {
  assert.ok(module);
  clock(t);
  const bytes = new Uint8Array(8 * 1024 * 1024 + 1).fill(65);
  globalThis.fetch = async () =>
    response(bytes, { "Content-Length": String(8 * 1024 * 1024) });
  await assert.rejects(
    module.exportAllAudit({}, "en", "csv"),
    failure("audit_export_limit"),
  );
  globalThis.fetch = async () => response(new Uint8Array([0xe2, 0x82]));
  await assert.rejects(module.exportAllAudit({}, "en", "csv"), failure());
});
test("wall and monotonic deadlines reject late success even without timer dispatch", async (t) => {
  assert.ok(module);
  const time = clock(t);
  const late = deferred<Response>();
  globalThis.fetch = () => late.promise;
  const pending = module.exportAllAudit({}, "en", "csv");
  time.move(8000, -60000);
  late.resolve(response(encode("ok")));
  await assert.rejects(bounded(pending), failure());
  assert.equal(time.active, 0);
});
test("caller abort during body rejects late bytes even if reader ignores cancel", async (t) => {
  assert.ok(module);
  clock(t);
  const held = deferred<ReadableStreamReadResult<Uint8Array>>();
  let cancels = 0;
  const fake = {
    status: 200,
    headers: response(encode("ok")).headers,
    bodyUsed: false,
    body: {
      getReader() {
        return {
          read: () => held.promise,
          cancel() {
            cancels++;
            return new Promise(() => {});
          },
          releaseLock() {},
        };
      },
    },
  };
  globalThis.fetch = async () => fake as unknown as Response;
  const controller = new AbortController();
  const pending = module.exportAllAudit({}, "en", "csv", controller.signal);
  await flush();
  controller.abort();
  await assert.rejects(bounded(pending), failure());
  assert.equal(cancels, 1);
  held.resolve({ done: false, value: encode("ok") });
  await flush();
});
test("error bodies accept exactly4096 bytes but require exact declared length and valid JSON UTF8", async (t) => {
  assert.ok(module);
  clock(t);
  const text = '{"code":"audit_busy"}';
  globalThis.fetch = async () =>
    new Response(text.padEnd(4096, " "), {
      status: 409,
      headers: { "Content-Type": "application/json", "Content-Length": "4096" },
    });
  await assert.rejects(
    module.exportAllAudit({}, "en", "csv"),
    failure("audit_busy"),
  );
  for (const patch of [
    { "Content-Length": "4095" },
    { "Content-Type": "text/html" },
    { "Content-Length": "+4096" },
  ]) {
    globalThis.fetch = async () =>
      new Response(text.padEnd(4096, " "), {
        status: 409,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": "4096",
          ...patch,
        },
      });
    await assert.rejects(module.exportAllAudit({}, "en", "csv"), failure());
  }
});

test("preview is at most16KiB UTF8 bytes with a codepoint split across chunks and limit", async (t) => {
  assert.ok(module);
  clock(t);
  const content = "界".repeat(6000);
  const bytes = encode(content);
  globalThis.fetch = async () =>
    new Response(
      new ReadableStream({
        start(c) {
          c.enqueue(bytes.slice(0, 10001));
          c.enqueue(bytes.slice(10001));
          c.close();
        },
      }),
      { headers: response(bytes).headers },
    );
  const result = await module.exportAllAudit({}, "en", "csv");
  assert.equal(encode(result.preview).length, 16383);
  assert.equal(result.preview, "界".repeat(5461));
  assert.equal(await result.blob.text(), content);
});
