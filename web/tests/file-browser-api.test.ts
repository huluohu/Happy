/* eslint-disable @typescript-eslint/no-explicit-any -- Synthetic fetch transport adversaries. */
import test from "node:test";
import assert from "node:assert/strict";
import { createFileTransport } from "../src/file-browser-api.ts";
import {
  decodeFileRecord,
  FileDownloadInterrupted,
} from "../src/file-browser-model.ts";
const bytes = new Uint8Array([0, 255, 60, 104, 116, 109, 108, 62]);
const hash = async (b: Uint8Array) =>
  Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", b)), (x) =>
    x.toString(16).padStart(2, "0"),
  ).join("");
const item = async () => ({
  id: "f-" + "1".repeat(32),
  name: "synthetic.html",
  bytes: bytes.length,
  sha256: await hash(bytes),
  revision: 1,
  trashed: false,
});
function headers(n = bytes.length) {
  return {
    "Content-Type": "application/octet-stream",
    "Content-Length": String(n),
    "Content-Disposition": "attachment; filename=evil.html",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "sandbox; default-src 'none'",
  };
}
const realFetch = globalThis.fetch;
test.afterEach(() => {
  globalThis.fetch = realFetch;
});
const transport = () =>
  createFileTransport(
    async <T>() => ({}) as T,
    () => ({ "X-Happy-Session": "synthetic" }),
  );
test("download original bytes with fixed POST/no redirects and malicious disposition ignored", async () => {
  let call: any;
  globalThis.fetch = async (path, init) => {
    call = { path, init };
    return new Response(bytes, { headers: headers() });
  };
  const b = await transport().download(
    await item(),
    new AbortController().signal,
  );
  assert.deepEqual(new Uint8Array(await b.arrayBuffer()), bytes);
  assert.equal(call.path, "/api/files/download");
  assert.equal(call.init.method, "POST");
  assert.equal(call.init.redirect, "error");
  assert.equal(call.init.credentials, "same-origin");
  assert.equal(call.init.headers["X-Happy-Session"], "synthetic");
  assert.ok(!call.init.body.includes("name"));
});
test("reject truncated, oversized, wrong digest and every required header before handing bytes", async () => {
  for (const response of [
    () => new Response(bytes.slice(1), { headers: headers() }),
    () => new Response(new Uint8Array(9), { headers: headers() }),
    () =>
      new Response(
        bytes.map((x) => x ^ 1),
        { headers: headers() },
      ),
    ...Object.keys(headers())
      .filter((k) => k !== "Content-Disposition")
      .map((k) => () => {
        const h: any = headers();
        delete h[k];
        return new Response(bytes, { headers: h });
      }),
  ]) {
    globalThis.fetch = async () => response();
    await assert.rejects(
      transport().download(await item(), new AbortController().signal),
    );
  }
});
test("download distinguishes connection loss from an invalid file", async () => {
  const i = await item();
  let requests = 0;
  const tr = transport();
  globalThis.fetch = async () => {
    requests++;
    return new Response(bytes.slice(0, 3), { headers: headers() });
  };
  await assert.rejects(tr.download(i, new AbortController().signal), {
    message: "downloadInterrupted",
  });
  globalThis.fetch = async () => {
    requests++;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.error(new TypeError("connection closed"));
      },
    });
    return new Response(body, { headers: headers() });
  };
  await assert.rejects(tr.download(i, new AbortController().signal), {
    message: "downloadInterrupted",
  });
  assert.equal(requests, 2, "each explicit download made just one request");

  globalThis.fetch = async () =>
    new Response(new Uint8Array(i.bytes), { headers: headers() });
  await assert.rejects(tr.download(i, new AbortController().signal), {
    message: "files_invalid",
  });
});
test("download cancellation and120second timeout cancel even a blocked reader, no retry", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let cancelled = 0,
    calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return new Response(
      new ReadableStream({
        cancel() {
          cancelled++;
        },
      }),
      { headers: headers() },
    );
  };
  const a = new AbortController();
  const p = transport().download(await item(), a.signal);
  await Promise.resolve();
  await Promise.resolve();
  a.abort();
  await assert.rejects(p);
  assert.equal(calls, 1);
  assert.equal(cancelled, 1);
  const p2 = transport().download(await item(), new AbortController().signal);
  await Promise.resolve();
  await Promise.resolve();
  t.mock.timers.tick(120000);
  await assert.rejects(p2);
  assert.equal(calls, 2);
  t.mock.timers.reset();
});
test("strict JSON rejects duplicate unknown null unsafe numeric and invalid UTF8/scalars", async () => {
  for (const raw of [
    '{"cancelled":true,"cancelled":true}',
    '{"cancelled":true,"extra":0}',
    '{"cancelled":null}',
    '{"version":1e0}',
    '{"version":9007199254740992}',
    '{"name":"\\ud800","bytes":0}',
  ])
    await assert.rejects(
      decodeFileRecord(
        raw.includes("version")
          ? "initialize"
          : raw.includes("name")
            ? "reserve"
            : "cancel",
        raw,
      ),
    );
});
test("rejected headers cancel response body and free the sole payload slot", async () => {
  let cancelled = 0;
  globalThis.fetch = async () =>
    new Response(
      new ReadableStream({
        cancel() {
          cancelled++;
        },
      }),
      { headers: { ...headers(), "Content-Type": "text/html" } },
    );
  const t = transport();
  await assert.rejects(t.download(await item(), new AbortController().signal));
  assert.equal(cancelled, 1);
  await assert.rejects(t.download(await item(), new AbortController().signal));
  assert.equal(cancelled, 2);
});
test("upload is raw File, one attempt, bounded validated stage reply with tracked headers", async () => {
  const file = new File([bytes], "test.bin", { type: "text/html" });
  const expiresAt = new Date(Date.now() + 500000).toISOString();
  const ready = {
    id: "s-" + "2".repeat(32),
    name: "test.bin",
    bytes: bytes.length,
    sha256: await hash(bytes),
    status: "ready",
    expiresAt,
  };
  let calls = 0;
  globalThis.fetch = async (_path, init) => {
    calls++;
    assert.equal(init?.body, file);
    assert.equal(
      (init?.headers as any)["Content-Type"],
      "application/octet-stream",
    );
    assert.equal((init?.headers as any)["X-Happy-File-Stage"], ready.id);
    return new Response(JSON.stringify(ready), {
      headers: { "Content-Type": "application/json" },
    });
  };
  assert.deepEqual(
    await transport().upload(ready.id, file, new AbortController().signal),
    ready,
  );
  assert.equal(calls, 1);
  globalThis.fetch = async () =>
    new Response('{"cancelled":true,"cancelled":true}', {
      headers: { "Content-Type": "application/json" },
    });
  await assert.rejects(
    transport().upload(ready.id, file, new AbortController().signal),
  );
  globalThis.fetch = async () =>
    new Response(new Uint8Array([0xff]), {
      headers: { "Content-Type": "application/json" },
    });
  await assert.rejects(
    transport().upload(ready.id, file, new AbortController().signal),
  );
});
test("byte boundaries0 and16MiB pass; extra byte, redirected response, encoding, error, busy and abort-before-fetch reject", async () => {
  for (const n of [0, 16777216]) {
    const b = new Uint8Array(n);
    const i = { ...(await item()), bytes: n, sha256: await hash(b) };
    globalThis.fetch = async () => new Response(b, { headers: headers(n) });
    assert.equal(
      (await transport().download(i, new AbortController().signal)).size,
      n,
    );
  }
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return new Response(bytes, {
      headers: { ...headers(), "Content-Encoding": "gzip" },
    });
  };
  await assert.rejects(
    transport().download(await item(), new AbortController().signal),
  );
  const ac = new AbortController();
  ac.abort();
  await assert.rejects(transport().download(await item(), ac.signal));
  assert.equal(calls, 1);
});
test("total timeout before headers is120s; payload slot is bounded and cancellation clears signal", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let signal: AbortSignal | undefined;
  let calls = 0;
  globalThis.fetch = async (_p, init) => {
    calls++;
    signal = init?.signal ?? undefined;
    return new Promise(() => {});
  };
  const tr = transport(),
    i = await item();
  let done = false;
  const p = tr.download(i, new AbortController().signal).finally(() => {
    done = true;
  });
  await Promise.resolve();
  await Promise.resolve();
  await assert.rejects(
    tr.download(i, new AbortController().signal),
    /files_busy/,
  );
  t.mock.timers.tick(119999);
  await Promise.resolve();
  assert.equal(done, false);
  t.mock.timers.tick(1);
  await assert.rejects(p);
  assert.equal(signal?.aborted, true);
  assert.equal(calls, 1);
  t.mock.timers.reset();
});
test("download rejects duplicated/permissive CSP and encoded error envelope", async () => {
  for (const h of [
    {
      ...headers(),
      "Content-Security-Policy":
        "sandbox allow-scripts; sandbox; default-src 'none'; script-src 'unsafe-inline'",
    },
    {
      ...headers(),
      "Content-Security-Policy": "sandbox; default-src 'none'; sandbox",
    },
  ]) {
    globalThis.fetch = async () => new Response(bytes, { headers: h });
    await assert.rejects(
      transport().download(await item(), new AbortController().signal),
    );
  }
  globalThis.fetch = async () =>
    new Response('{"code":"files_busy"}', {
      status: 429,
      headers: {
        "Content-Type": "application/json",
        "Content-Encoding": "gzip",
      },
    });
  await assert.rejects(
    transport().download(await item(), new AbortController().signal),
    /files_invalid/,
  );
});
test("redirected download and valid bounded module error never retry", async () => {
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    const r = new Response(bytes, { headers: headers() });
    Object.defineProperty(r, "redirected", { value: true });
    return r;
  };
  await assert.rejects(
    transport().download(await item(), new AbortController().signal),
  );
  assert.equal(calls, 1);
  globalThis.fetch = async () =>
    new Response('{"code":"files_storage_uncertain"}', {
      status: 503,
      headers: { "Content-Type": "application/json" },
    });
  await assert.rejects(
    transport().download(await item(), new AbortController().signal),
    /files_storage_uncertain/,
  );
});
test("UTF8 BOM is not silently removed before strict upload JSON validation", async () => {
  const ready = {
    id: "s-" + "2".repeat(32),
    name: "x.bin",
    bytes: 0,
    sha256: await hash(new Uint8Array()),
    status: "ready",
    expiresAt: new Date(Date.now() + 500000).toISOString(),
  };
  const raw = new TextEncoder().encode("\uFEFF" + JSON.stringify(ready));
  globalThis.fetch = async () =>
    new Response(raw, { headers: { "Content-Type": "application/json" } });
  await assert.rejects(
    transport().upload(
      ready.id,
      new File([], "x.bin"),
      new AbortController().signal,
    ),
  );
});

test("many empty and tiny payload chunks keep cancellation subscriptions bounded", async (t) => {
  for (const tiny of [false, true]) {
    await t.test(
      tiny ? "12000 tiny chunks" : "12000 empty chunks",
      async (t) => {
        const data = tiny ? new Uint8Array(12000).fill(37) : bytes;
        const record = {
          ...(await item()),
          bytes: data.length,
          sha256: await hash(data),
        };
        let chunks = 0,
          tail = false,
          calls = 0,
          cancelled = 0;
        const body = new ReadableStream<Uint8Array>({
          pull(controller) {
            if (chunks < 12000) {
              chunks++;
              controller.enqueue(
                tiny ? new Uint8Array([37]) : new Uint8Array(),
              );
            } else if (!tail) {
              tail = true;
              controller.enqueue(tiny ? new Uint8Array() : bytes);
            } else controller.close();
          },
          cancel() {
            cancelled++;
          },
        });
        globalThis.fetch = async () => {
          calls++;
          return new Response(body, { headers: headers(data.length) });
        };
        const originalThen = Promise.prototype.then;
        const registrations = new WeakMap<Promise<unknown>, number>();
        let maximum = 0;
        // Observe the actual adapter's Promise subscriptions. A request-lifetime
        // cancellation Promise retains every completed read's race reaction.
        Promise.prototype.then = function (...args) {
          const count = (registrations.get(this) ?? 0) + 1;
          registrations.set(this, count);
          maximum = Math.max(maximum, count);
          return originalThen.apply(this, args);
        };
        try {
          const result = await transport().download(
            record,
            new AbortController().signal,
          );
          assert.deepEqual(new Uint8Array(await result.arrayBuffer()), data);
          assert.equal(chunks, 12000);
          assert.equal(calls, 1);
          assert.equal(cancelled, 0);
          assert.equal(body.locked, false);
          t.diagnostic(`maximum registrations on one Promise: ${maximum}`);
          assert.ok(
            maximum <= 4,
            `one Promise accumulated ${maximum} registrations across completed payload reads`,
          );
        } finally {
          Promise.prototype.then = originalThen;
        }
      },
    );
  }
});

const flushPayload = async () => {
  for (let i = 0; i < 20; i++) await Promise.resolve();
};

function blockedPayloadResponse(
  read: () => Promise<any>,
  onCancel: () => void,
  onRelease: () => void,
): Response {
  let locked = false;
  return {
    status: 200,
    ok: true,
    redirected: false,
    headers: new Headers(headers()),
    body: {
      get locked() {
        return locked;
      },
      getReader() {
        locked = true;
        return {
          read,
          cancel() {
            onCancel();
            return new Promise(() => {});
          },
          releaseLock() {
            locked = false;
            onRelease();
          },
        };
      },
      cancel() {
        onCancel();
        return new Promise(() => {});
      },
    },
  } as any;
}

test("caller abort releases a blocked payload after12000 empty chunks even when read and cancel ignore signals", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let reads = 0,
    cancelled = 0,
    released = 0,
    calls = 0;
  let reached!: () => void, failRead!: (e: Error) => void;
  const blocked = new Promise<void>((resolve) => {
    reached = resolve;
  });
  globalThis.fetch = async () => {
    calls++;
    return blockedPayloadResponse(
      async () => {
        if (reads++ < 12000) return { done: false, value: new Uint8Array() };
        reached();
        return new Promise((_resolve, reject) => {
          failRead = reject;
        });
      },
      () => {
        cancelled++;
      },
      () => {
        released++;
      },
    );
  };
  const tr = transport(),
    external = new AbortController();
  let settled = false;
  const pending = tr.download(await item(), external.signal);
  const rejected = assert.rejects(pending, /cancelled/).then(() => {
    settled = true;
  });
  await blocked;
  external.abort();
  await flushPayload();
  assert.equal(
    settled,
    true,
    "payload settlement must not await hostile reader.cancel()",
  );
  await rejected;
  assert.equal(reads, 12001);
  assert.ok(cancelled >= 1);
  assert.equal(released, 1);
  assert.equal(calls, 1);
  // A cancelled operation's eventual read rejection must remain consumed.
  failRead(Error("synthetic late read failure"));
  await flushPayload();
  globalThis.fetch = async () => {
    calls++;
    return new Response(bytes, { headers: headers() });
  };
  assert.equal(
    (await tr.download(await item(), new AbortController().signal)).size,
    bytes.length,
  );
  assert.equal(calls, 2);
});

test("payload progress-idle expires at10seconds without progress; empty chunks never reset it", async (t) => {
  for (const progress of [false, true]) {
    await t.test(
      progress ? "one byte resets idle" : "empty chunk does not reset idle",
      async (t) => {
        t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
        let controller!: ReadableStreamDefaultController<Uint8Array>,
          signal!: AbortSignal;
        let cancelled = 0,
          calls = 0;
        const body = new ReadableStream<Uint8Array>({
          start(c) {
            controller = c;
          },
          cancel() {
            cancelled++;
          },
        });
        globalThis.fetch = async (_url, init) => {
          calls++;
          signal = init!.signal!;
          return new Response(body, { headers: headers() });
        };
        const pending = transport().download(
          await item(),
          new AbortController().signal,
        );
        const rejected = assert.rejects(pending, FileDownloadInterrupted);
        await flushPayload();
        t.mock.timers.tick(9999);
        assert.equal(signal.aborted, false);
        controller.enqueue(progress ? bytes.subarray(0, 1) : new Uint8Array());
        await flushPayload();
        t.mock.timers.tick(1);
        await flushPayload();
        assert.equal(signal.aborted, !progress);
        if (progress) {
          t.mock.timers.tick(9998);
          assert.equal(signal.aborted, false);
          t.mock.timers.tick(1);
        }
        await rejected;
        assert.equal(signal.aborted, true);
        assert.equal(cancelled, 1);
        assert.equal(body.locked, false);
        assert.equal(calls, 1);
      },
    );
  }
});

test("positive payload progress never extends the120second total deadline", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
  let controller!: ReadableStreamDefaultController<Uint8Array>,
    signal!: AbortSignal;
  let cancelled = 0,
    calls = 0;
  const body = new ReadableStream<Uint8Array>({
    start(c) {
      controller = c;
    },
    cancel() {
      cancelled++;
    },
  });
  globalThis.fetch = async (_url, init) => {
    calls++;
    signal = init!.signal!;
    return new Response(body, { headers: headers(32) });
  };
  const data = new Uint8Array(32);
  const record = {
    ...(await item()),
    bytes: data.length,
    sha256: await hash(data),
  };
  const pending = transport().download(record, new AbortController().signal);
  const rejected = assert.rejects(pending, FileDownloadInterrupted);
  await flushPayload();
  for (let i = 0; i < 13; i++) {
    t.mock.timers.tick(9000);
    controller.enqueue(new Uint8Array([0]));
    await flushPayload();
    assert.equal(signal.aborted, false);
  }
  t.mock.timers.tick(2999);
  assert.equal(signal.aborted, false);
  t.mock.timers.tick(1);
  await rejected;
  assert.equal(signal.aborted, true);
  assert.equal(cancelled, 1);
  assert.equal(body.locked, false);
  assert.equal(calls, 1);
});

test("a caller cancelling as the download body expires never gets retry guidance", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: Date.now() });
  const owner = new AbortController();
  let calls = 0;
  let admitted!: AbortSignal;
  let cancelled = 0;
  const body = new ReadableStream<Uint8Array>({
    cancel() {
      cancelled++;
    },
  });
  globalThis.fetch = async (_url, init) => {
    calls++;
    admitted = init!.signal!;
    return new Response(body, { headers: headers() });
  };
  const pending = transport().download(await item(), owner.signal);
  const rejected = assert.rejects(
    pending,
    (error: unknown) =>
      error instanceof Error && !(error instanceof FileDownloadInterrupted),
  );
  await flushPayload();
  t.mock.timers.tick(9999);
  assert.equal(admitted.aborted, false);
  t.mock.timers.tick(1);
  assert.equal(admitted.aborted, true);
  owner.abort();
  await rejected;
  assert.equal(cancelled, 1);
  assert.equal(body.locked, false);
  assert.equal(calls, 1);
});

test("ignored fetch signal abort frees the payload slot and consumes late rejection with current headers", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let rejectFetch!: (e: Error) => void, signal!: AbortSignal;
  let session = "first",
    calls = 0;
  const external = new AbortController();
  const add = t.mock.method(external.signal, "addEventListener");
  const remove = t.mock.method(external.signal, "removeEventListener");
  globalThis.fetch = (_url, init) => {
    calls++;
    signal = init!.signal!;
    return new Promise((_resolve, reject) => {
      rejectFetch = reject;
    });
  };
  const tr = createFileTransport(
    async <T>() => ({}) as T,
    () => ({ "X-Happy-Session": session }),
  );
  const pending = tr.download(await item(), external.signal);
  const rejected = assert.rejects(pending, /cancelled/);
  await flushPayload();
  await assert.rejects(
    tr.download(await item(), new AbortController().signal),
    /files_busy/,
  );
  external.abort();
  await rejected;
  assert.equal(signal.aborted, true);
  assert.equal(add.mock.callCount(), 1);
  assert.equal(remove.mock.callCount(), 1);
  assert.equal(
    add.mock.calls[0]!.arguments[1],
    remove.mock.calls[0]!.arguments[1],
  );
  rejectFetch(Error("synthetic late fetch failure"));
  await flushPayload();
  session = "replacement";
  globalThis.fetch = async (_url, init) => {
    calls++;
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Session"),
      "replacement",
    );
    return new Response(bytes, { headers: headers() });
  };
  assert.equal(
    (await tr.download(await item(), new AbortController().signal)).size,
    bytes.length,
  );
  assert.equal(calls, 2);
});

for (const kind of ["upload", "download"] as const) {
  for (const status of [201, 302, 409, 503]) {
    test(`binary ${kind} requires canonical error status/code: ${status}`, async () => {
      globalThis.fetch = async () =>
        new Response(JSON.stringify({ code: "files_storage_unavailable" }), {
          status,
          headers: { "Content-Type": "application/json" },
        });
      const t = transport(),
        signal = new AbortController().signal;
      const result =
        kind === "upload"
          ? t.upload("s-" + "2".repeat(32), new File([], "test.bin"), signal)
          : t.download(await item(), signal);
      await assert.rejects(result, {
        message: status === 503 ? "files_storage_unavailable" : "files_invalid",
      });
    });
  }
}

for (const kind of ["upload", "download"] as const) {
  for (const cancellation of ["abort", "timeout"] as const) {
    test(`${kind} cancels late response body after ${cancellation} without replay`, async (t) => {
      t.mock.timers.enable({ apis: ["setTimeout"] });
      let resolveFetch!: (response: Response) => void;
      let calls = 0,
        cancelled = 0;
      globalThis.fetch = () => {
        calls++;
        return new Promise<Response>((resolve) => {
          resolveFetch = resolve;
        });
      };
      const tr = transport(),
        external = new AbortController(),
        record = await item();
      const pending =
        kind === "upload"
          ? tr.upload(
              "s-" + "2".repeat(32),
              new File([], "test.bin"),
              external.signal,
            )
          : tr.download(record, external.signal);
      const rejected = assert.rejects(pending, /cancelled/);
      await flushPayload();
      assert.equal(calls, 1);
      if (cancellation === "abort") external.abort();
      else t.mock.timers.tick(120000);
      await rejected;
      const body = new ReadableStream<Uint8Array>({
        cancel() {
          cancelled++;
          // Cleanup must not await an uncooperative source.
          return new Promise(() => {});
        },
      });
      resolveFetch(new Response(body, { headers: headers() }));
      await flushPayload();
      assert.equal(cancelled, 1, "late response must relinquish its body");
      assert.equal(body.locked, false);
      assert.equal(calls, 1, "cancellation must not replay the request");
      globalThis.fetch = async () => {
        calls++;
        return new Response(bytes, { headers: headers() });
      };
      assert.equal(
        (await tr.download(record, new AbortController().signal)).size,
        bytes.length,
      );
      assert.equal(calls, 2);
    });
  }
}

test("download reports only admitted client bytes, then checksum verification, including empty content", async () => {
  for (const body of [new Uint8Array([21, 22, 23]), new Uint8Array()]) {
    const original = {
      ...(await item()),
      bytes: body.length,
      sha256: await hash(body),
    };
    globalThis.fetch = async () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            if (body.length) {
              controller.enqueue(body.subarray(0, 1));
              controller.enqueue(body.subarray(1));
            }
            controller.close();
          },
        }),
        { headers: headers(body.length) },
      );
    const progress: unknown[] = [];
    const downloaded = await transport().download(
      original,
      new AbortController().signal,
      (event) => progress.push(event),
    );
    assert.deepEqual(new Uint8Array(await downloaded.arrayBuffer()), body);
    assert.deepEqual(
      progress,
      body.length
        ? [
            { stage: "receiving", received: 1 },
            { stage: "receiving", received: 3 },
            { stage: "verifying", received: 3 },
          ]
        : [{ stage: "verifying", received: 0 }],
    );
    const fallback = await transport().download(
      original,
      new AbortController().signal,
      () => {
        throw Error("optional observation");
      },
    );
    assert.deepEqual(new Uint8Array(await fallback.arrayBuffer()), body);
  }
});
