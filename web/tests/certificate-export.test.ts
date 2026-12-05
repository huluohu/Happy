import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { runInNewContext } from "node:vm";
import { APIError, exportCertificate, setExpectedSession } from "../src/api.ts";
import { BlobArtifact } from "../src/download-artifact.ts";
import { certificateDownloadCurrent } from "../src/certificate-model.ts";
import type { State } from "../src/api.ts";

test("public export validates exact received digest and bound response identity", async () => {
  const content = "PUBLIC SYNTHETIC PEM\n";
  const hash = Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(content)),
    ),
  )
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const filename = `happy-public-cert-v3-${hash.slice(0, 12)}.pem`;
  const headers = {
    "Content-Type": "application/x-pem-file",
    "Content-Disposition": `attachment; filename="${filename}"`,
    "X-Happy-SHA256": hash,
    "X-Happy-Config-Version": "3",
  };
  const original = globalThis.fetch;
  try {
    globalThis.fetch = async (input, init) => {
      assert.equal(input, "/api/certificates/export");
      assert.equal(init?.redirect, "error");
      return new Response(content, { headers });
    };
    const artifact = await exportCertificate("cert", 3, hash);
    assert.equal(artifact.content, content);
    assert.equal(artifact.filename, filename);
    for (const changed of [
      { "X-Happy-SHA256": "0".repeat(64) },
      { "X-Happy-Config-Version": "4" },
      { "Content-Disposition": 'attachment; filename="../private.key"' },
      { "Content-Type": "text/html" },
    ]) {
      globalThis.fetch = async () =>
        new Response(content, { headers: { ...headers, ...changed } });
      await assert.rejects(exportCertificate("cert", 3, hash));
    }
    globalThis.fetch = async () => new Response("CORRUPTED", { headers });
    await assert.rejects(exportCertificate("cert", 3, hash));
    globalThis.fetch = async () => new Response("x".repeat(65537), { headers });
    await assert.rejects(exportCertificate("cert", 3, hash));
  } finally {
    globalThis.fetch = original;
  }
});
test("temporary Blob owner revokes replacements and cleanup without retaining content", () => {
  const revoked: string[] = [];
  let next = 0;
  const artifact = new BlobArtifact({
    createObjectURL: () => `blob:test-${++next}`,
    revokeObjectURL: (url) => revoked.push(url),
  });
  artifact.replace(new Blob(["public"]));
  assert.equal(artifact.url, "blob:test-1");
  artifact.replace(new Blob(["new"]));
  assert.deepEqual(revoked, ["blob:test-1"]);
  artifact.clear();
  artifact.clear();
  assert.deepEqual(revoked, ["blob:test-1", "blob:test-2"]);
  assert.equal(artifact.url, "");
});
test("download snapshot expires and rejects changed object version/hash/navigation", () => {
  const state = {
    version: 3,
    services: [
      { kind: "certificate", name: "cert", certificateSHA256: "hash" },
    ],
  } as State;
  const token = { name: "cert", version: 3, sha256: "hash", expiresAt: 1000 };
  assert.equal(certificateDownloadCurrent(token, state, 999, true), true);
  assert.equal(certificateDownloadCurrent(token, state, 1000, true), false);
  assert.equal(certificateDownloadCurrent(token, state, 999, false), false);
  assert.equal(
    certificateDownloadCurrent(token, { ...state, version: 4 }, 999, true),
    false,
  );
  assert.equal(
    certificateDownloadCurrent({ ...token, sha256: "other" }, state, 999, true),
    false,
  );
  assert.equal(
    certificateDownloadCurrent(token, { ...state, services: [] }, 999, true),
    false,
  );
});

// Synthetic transport fixtures call the real export function with native streams;
// they do not make network requests or claim browser integration coverage.
const pem = "PUBLIC SYNTHETIC PEM\n";
const pemHash = createHash("sha256").update(pem).digest("hex");
function certificateResponse(
  body: BodyInit | null,
  hash = pemHash,
  changed: Record<string, string> = {},
) {
  return new Response(body, {
    headers: {
      "Content-Type": "application/x-pem-file",
      "Content-Disposition": `attachment; filename="happy-public-cert-v3-${hash.slice(0, 12)}.pem"`,
      "X-Happy-SHA256": hash,
      "X-Happy-Config-Version": "3",
      ...changed,
    },
  });
}
function wire(t: test.TestContext, fetcher: typeof fetch) {
  const original = globalThis.fetch;
  globalThis.fetch = fetcher;
  t.after(() => {
    globalThis.fetch = original;
  });
}
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: Error) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}
const flush = async () => {
  for (let i = 0; i < 40; i++) await Promise.resolve();
};
function observe<T>(pending: Promise<T>) {
  const outcome: {
    state: "pending" | "fulfilled" | "rejected";
    value?: T;
    reason?: unknown;
  } = { state: "pending" };
  void pending.then(
    (value) => {
      outcome.state = "fulfilled";
      outcome.value = value;
    },
    (reason) => {
      outcome.state = "rejected";
      outcome.reason = reason;
    },
  );
  return outcome;
}
function assertFailure(
  outcome: ReturnType<typeof observe>,
  code = "certificate_export_failed",
) {
  assert.equal(outcome.state, "rejected", "export must settle without cleanup");
  assert.ok(outcome.reason instanceof APIError);
  assert.equal(outcome.reason.code, code);
}
function clock(t: test.TestContext) {
  const set = globalThis.setTimeout,
    clear = globalThis.clearTimeout,
    now = Date.now;
  const performanceNow = Object.getOwnPropertyDescriptor(performance, "now");
  let elapsed = 1_000_000,
    monotonic = 10_000,
    next = 0,
    clears = 0;
  const timers = new Map<number, () => void>();
  globalThis.setTimeout = ((fire: () => void, ms: number) => {
    assert.equal(ms, 8000);
    const id = ++next;
    timers.set(id, fire);
    return id;
  }) as unknown as typeof setTimeout;
  globalThis.clearTimeout = ((id: number) => {
    timers.delete(id);
    clears++;
  }) as unknown as typeof clearTimeout;
  Date.now = () => elapsed;
  Object.defineProperty(performance, "now", {
    configurable: true,
    value: () => monotonic,
  });
  t.after(() => {
    globalThis.setTimeout = set;
    globalThis.clearTimeout = clear;
    Date.now = now;
    if (performanceNow)
      Object.defineProperty(performance, "now", performanceNow);
    else Reflect.deleteProperty(performance, "now");
  });
  return {
    advance(ms: number, deliver = false, id = next) {
      elapsed += ms;
      if (deliver) {
        const fire = timers.get(id);
        assert.ok(fire, "export must own an active deadline");
        fire();
      }
    },
    advanceWall(ms: number) {
      elapsed += ms;
    },
    advanceMonotonic(ms: number) {
      monotonic += ms;
    },
    get active() {
      return timers.size;
    },
    get clears() {
      return clears;
    },
  };
}

test(
  "deadline settles blocked artifact read without waiting for native cancellation",
  { timeout: 2000 },
  async (t) => {
    const time = clock(t),
      cleanup = deferred<void>();
    let source!: ReadableStreamDefaultController<Uint8Array>;
    let reading = false,
      cancelled = 0,
      signal: AbortSignal | null | undefined;
    const body = new ReadableStream<Uint8Array>(
      {
        start(c) {
          source = c;
        },
        pull() {
          reading = true;
        },
        cancel() {
          cancelled++;
          return cleanup.promise;
        },
      },
      { highWaterMark: 0 },
    );
    wire(t, async (_input, init) => {
      signal = init?.signal;
      return certificateResponse(body);
    });
    t.after(async () => {
      cleanup.resolve();
      if (!cancelled) {
        source.enqueue(new TextEncoder().encode(pem));
        source.close();
      }
      await flush();
    });
    const outcome = observe(exportCertificate("cert", 3, pemHash));
    await flush();
    assert.equal(reading, true);
    assert.equal(body.locked, true);
    time.advance(8000, true);
    await flush();
    assertFailure(outcome);
    assert.equal(signal?.aborted, true);
    assert.equal(cancelled, 1);
    assert.equal(body.locked, false);
    assert.equal(time.active, 0);
  },
);

test(
  "oversize body preserves failure without waiting for native cancellation",
  { timeout: 2000 },
  async (t) => {
    const time = clock(t),
      cleanup = deferred<void>();
    let cancelled = 0;
    const body = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new Uint8Array(65537));
      },
      cancel() {
        cancelled++;
        return cleanup.promise;
      },
    });
    wire(t, async () => certificateResponse(body));
    t.after(async () => {
      cleanup.resolve();
      await flush();
    });
    const outcome = observe(exportCertificate("cert", 3, pemHash));
    await flush();
    assertFailure(outcome);
    assert.equal(cancelled, 1);
    assert.equal(body.locked, false);
    assert.equal(time.active, 0);
  },
);

test(
  "deadline rejects late fetch success without reading artifact bytes",
  { timeout: 2000 },
  async (t) => {
    const time = clock(t),
      headers = deferred<Response>();
    let pulls = 0,
      cancelled = 0,
      calls = 0,
      signal: AbortSignal | null | undefined;
    const body = new ReadableStream<Uint8Array>(
      {
        pull(c) {
          pulls++;
          c.enqueue(new TextEncoder().encode(pem));
          c.close();
        },
        cancel() {
          cancelled++;
        },
      },
      { highWaterMark: 0 },
    );
    const response = certificateResponse(body);
    wire(t, (_input, init) => {
      calls++;
      signal = init?.signal;
      return headers.promise;
    });
    t.after(async () => {
      headers.resolve(response);
      await flush();
    });
    const outcome = observe(exportCertificate("cert", 3, pemHash));
    time.advance(8000, true);
    await flush();
    assertFailure(outcome);
    headers.resolve(response);
    await new Promise<void>((resolve) => setImmediate(resolve));
    assertFailure(outcome);
    assert.equal(pulls, 0);
    assert.equal(cancelled, 1);
    assert.equal(body.locked, false);
    assert.equal(signal?.aborted, true);
    assert.equal(time.active, 0);
    assert.equal(calls, 1);
  },
);

for (const cleanup of ["throw", "reject", "pending"] as const) {
  test(
    `late response ${cleanup} cancellation cannot revive an expired export`,
    { timeout: 2000 },
    async (t) => {
      const time = clock(t),
        headers = deferred<Response>(),
        cancellation = deferred<void>();
      let cancelled = 0,
        pulls = 0;
      const body = new ReadableStream<Uint8Array>(
        {
          pull(c) {
            pulls++;
            c.close();
          },
          cancel() {
            cancelled++;
            if (cleanup === "throw") throw Error("synthetic cancel throw");
            if (cleanup === "reject")
              return Promise.reject(Error("synthetic cancel rejection"));
            return cancellation.promise;
          },
        },
        { highWaterMark: 0 },
      );
      const response = certificateResponse(body);
      wire(t, () => headers.promise);
      t.after(async () => {
        headers.resolve(response);
        cancellation.resolve();
        await flush();
      });
      const outcome = observe(exportCertificate("cert", 3, pemHash));
      time.advance(8000, true);
      await flush();
      assertFailure(outcome);
      headers.resolve(response);
      await new Promise<void>((resolve) => setImmediate(resolve));
      assertFailure(outcome);
      assert.equal(pulls, 0);
      assert.equal(cancelled, 1);
      assert.equal(body.locked, false);
      assert.equal(time.active, 0);
    },
  );
}

test(
  "late fetch rejection remains handled after the caller has timed out",
  { timeout: 2000 },
  async (t) => {
    const time = clock(t),
      headers = deferred<Response>();
    wire(t, () => headers.promise);
    t.after(async () => {
      headers.reject(Error("late synthetic fetch failure"));
      await flush();
    });
    const outcome = observe(exportCertificate("cert", 3, pemHash));
    time.advance(8000, true);
    await flush();
    assertFailure(outcome);
    headers.reject(Error("late synthetic fetch failure"));
    await new Promise<void>((resolve) => setImmediate(resolve));
    assertFailure(outcome);
    assert.equal(time.clears, 1);
  },
);

test(
  "blocked error JSON read settles at deadline and releases native ownership",
  { timeout: 2000 },
  async (t) => {
    const time = clock(t),
      cleanup = deferred<void>();
    let source!: ReadableStreamDefaultController<Uint8Array>;
    let reading = false,
      cancelled = 0;
    const body = new ReadableStream<Uint8Array>(
      {
        start(c) {
          source = c;
        },
        pull() {
          reading = true;
        },
        cancel() {
          cancelled++;
          return cleanup.promise;
        },
      },
      { highWaterMark: 0 },
    );
    wire(t, async () => new Response(body, { status: 503 }));
    t.after(async () => {
      cleanup.resolve();
      if (!cancelled) {
        source.enqueue(new TextEncoder().encode('{"code":"certificate_busy"}'));
        source.close();
      }
      await flush();
    });
    const outcome = observe(exportCertificate("cert", 3, pemHash));
    await flush();
    assert.equal(reading, true);
    time.advance(8000, true);
    await flush();
    assertFailure(outcome);
    assert.equal(cancelled, 1);
    assert.equal(body.locked, false);
    assert.equal(time.active, 0);
  },
);

for (const settlement of ["resolve", "reject"] as const) {
  test(
    `deadline bounds digest that ignores cancellation and later ${settlement}s`,
    { timeout: 2000 },
    async (t) => {
      const time = clock(t),
        digest = deferred<ArrayBuffer>();
      const original = crypto.subtle.digest;
      const expected = await original.call(
        crypto.subtle,
        "SHA-256",
        new TextEncoder().encode(pem),
      );
      let hashing = false,
        signal: AbortSignal | null | undefined;
      crypto.subtle.digest = (() => {
        hashing = true;
        return digest.promise;
      }) as typeof original;
      t.after(async () => {
        crypto.subtle.digest = original;
        digest.resolve(expected);
        await flush();
      });
      const response = certificateResponse(pem);
      wire(t, async (_input, init) => {
        signal = init?.signal;
        return response;
      });
      const outcome = observe(exportCertificate("cert", 3, pemHash));
      await flush();
      assert.equal(hashing, true);
      time.advance(8000, true);
      await flush();
      assertFailure(outcome);
      assert.equal(signal?.aborted, true);
      assert.equal(response.body?.locked, false);
      assert.equal(time.active, 0);
      if (settlement === "resolve") digest.resolve(expected);
      else digest.reject(Error("late synthetic digest rejection"));
      await new Promise<void>((resolve) => setImmediate(resolve));
      assertFailure(outcome);
    },
  );

  test(
    `deadline bounds an uncooperative read with late ${settlement}`,
    { timeout: 2000 },
    async (t) => {
      const time = clock(t),
        read = deferred<ReadableStreamReadResult<Uint8Array>>();
      let reads = 0,
        cancelled = 0;
      const body = new ReadableStream<Uint8Array>(
        {
          cancel() {
            cancelled++;
          },
        },
        { highWaterMark: 0 },
      );
      const getReader = body.getReader.bind(body);
      Object.defineProperty(body, "getReader", {
        value() {
          const owned = getReader();
          owned.read = () =>
            reads++ === 0
              ? read.promise
              : Promise.resolve({ done: true, value: undefined });
          return owned;
        },
      });
      wire(t, async () => certificateResponse(body));
      t.after(async () => {
        read.resolve({ done: true, value: undefined });
        await flush();
      });
      const outcome = observe(exportCertificate("cert", 3, pemHash));
      await flush();
      assert.equal(reads, 1);
      time.advance(8000, true);
      await flush();
      assertFailure(outcome);
      assert.equal(cancelled, 1);
      assert.equal(body.locked, false);
      if (settlement === "resolve")
        read.resolve({ done: false, value: new TextEncoder().encode(pem) });
      else read.reject(Error("late synthetic read rejection"));
      await new Promise<void>((resolve) => setImmediate(resolve));
      assertFailure(outcome);
      assert.equal(reads, 1);
    },
  );
}

for (const failure of [
  "metadata",
  "success limit",
  "error limit",
  "read",
] as const) {
  for (const cleanup of ["throw", "reject", "pending"] as const) {
    test(
      `${failure} failure is not delayed or replaced by ${cleanup} cleanup`,
      { timeout: 2000 },
      async (t) => {
        const time = clock(t),
          cancellation = deferred<void>();
        let cancelled = 0,
          pulls = 0;
        const body = new ReadableStream<Uint8Array>(
          {
            pull(c) {
              pulls++;
              c.enqueue(
                new Uint8Array(failure === "error limit" ? 4097 : 65537),
              );
            },
            cancel() {
              cancelled++;
              if (cleanup === "throw") throw Error("synthetic cancel throw");
              if (cleanup === "reject")
                return Promise.reject(Error("synthetic cancel rejection"));
              return cancellation.promise;
            },
          },
          { highWaterMark: 0 },
        );
        if (failure === "read") {
          const getReader = body.getReader.bind(body);
          Object.defineProperty(body, "getReader", {
            value() {
              const reader = getReader();
              reader.read = () =>
                Promise.reject(new APIError("synthetic_first_error"));
              return reader;
            },
          });
        }
        wire(t, async () =>
          failure === "error limit"
            ? new Response(body, { status: 503 })
            : certificateResponse(
                body,
                pemHash,
                failure === "metadata" ? { "Content-Type": "text/html" } : {},
              ),
        );
        t.after(async () => {
          cancellation.resolve();
          await body.cancel().catch(() => {});
        });
        const outcome = observe(exportCertificate("cert", 3, pemHash));
        await flush();
        assertFailure(
          outcome,
          failure === "read"
            ? "synthetic_first_error"
            : "certificate_export_failed",
        );
        assert.equal(cancelled, 1);
        assert.equal(body.locked, false);
        if (failure === "metadata") assert.equal(pulls, 0);
        assert.equal(time.active, 0);
      },
    );
  }
}

for (const failure of ["business", "digest", "UTF-8"] as const) {
  test(
    `${failure} error survives throwing release after the native lock is released`,
    { timeout: 2000 },
    async (t) => {
      const time = clock(t);
      const content =
        failure === "business"
          ? '{"code":"certificate_busy"}'
          : failure === "UTF-8"
            ? new Uint8Array([255])
            : pem;
      const hash =
        failure === "UTF-8"
          ? createHash("sha256").update(content).digest("hex")
          : "0".repeat(64);
      const body = new Response(content).body!;
      const getReader = body.getReader.bind(body);
      let released = 0;
      Object.defineProperty(body, "getReader", {
        value() {
          const owned = getReader(),
            release = owned.releaseLock.bind(owned);
          owned.releaseLock = () => {
            release();
            released++;
            throw Error("synthetic release error");
          };
          return owned;
        },
      });
      wire(t, async () =>
        failure === "business"
          ? new Response(body, { status: 503 })
          : certificateResponse(body, hash),
      );
      await assert.rejects(exportCertificate("cert", 3, hash), {
        code:
          failure === "business"
            ? "certificate_busy"
            : "certificate_export_failed",
      });
      assert.equal(released, 1);
      assert.equal(body.locked, false);
      assert.equal(time.active, 0);
    },
  );
}

for (const phase of ["headers", "digest", "decode"] as const) {
  test(
    `elapsed deadline rejects ${phase} even if the timer callback is suppressed`,
    { timeout: 2000 },
    async (t) => {
      const time = clock(t);
      let pulls = 0,
        cancelled = 0;
      const body = new ReadableStream<Uint8Array>(
        {
          pull(c) {
            pulls++;
            c.enqueue(new TextEncoder().encode(pem));
            c.close();
          },
          cancel() {
            cancelled++;
          },
        },
        { highWaterMark: 0 },
      );
      if (phase === "digest") {
        const original = crypto.subtle.digest;
        crypto.subtle.digest = (async (
          ...args: Parameters<typeof original>
        ) => {
          const value = await original.apply(crypto.subtle, args);
          time.advance(8000);
          return value;
        }) as typeof original;
        t.after(() => {
          crypto.subtle.digest = original;
        });
      }
      if (phase === "decode") {
        const original = TextDecoder.prototype.decode;
        TextDecoder.prototype.decode = function (
          ...args: Parameters<typeof original>
        ) {
          const value = original.apply(this, args);
          time.advance(8000);
          return value;
        };
        t.after(() => {
          TextDecoder.prototype.decode = original;
        });
      }
      wire(t, async () => {
        if (phase === "headers") time.advance(8000);
        return certificateResponse(body);
      });
      await assert.rejects(exportCertificate("cert", 3, pemHash), {
        code: "certificate_export_failed",
      });
      if (phase === "headers") {
        assert.equal(pulls, 0);
        assert.equal(cancelled, 1);
      }
      assert.equal(body.locked, false);
      assert.equal(time.active, 0);
    },
  );
}

for (const tiny of [false, true]) {
  test(
    `${tiny ? "tiny" : "empty"} chunks cannot starve an absolute deadline`,
    { timeout: 2000 },
    async (t) => {
      const time = clock(t);
      let chunks = 0,
        cancelled = 0;
      const body = new ReadableStream<Uint8Array>(
        {
          pull(c) {
            time.advance(500);
            if (chunks++ < 20)
              c.enqueue(tiny ? new Uint8Array([120]) : new Uint8Array());
            else c.close();
          },
          cancel() {
            cancelled++;
          },
        },
        { highWaterMark: 0 },
      );
      const content = tiny ? "x".repeat(20) : "",
        hash = createHash("sha256").update(content).digest("hex");
      wire(t, async () => certificateResponse(body, hash));
      const outcome = observe(exportCertificate("cert", 3, hash));
      for (let i = 0; i < 30; i++) await flush();
      assertFailure(outcome);
      assert.ok(chunks <= 16, "expired work must stop reading");
      assert.equal(cancelled, 1);
      assert.equal(body.locked, false);
      assert.equal(time.active, 0);
    },
  );

  test(
    `12000 ${tiny ? "tiny" : "empty"} chunks retain bounded cancellation wait registrations`,
    { timeout: 3000 },
    async (t) => {
      const time = clock(t);
      let chunks = 0,
        cancelled = 0,
        signal: AbortSignal | null | undefined;
      const body = new ReadableStream<Uint8Array>({
        pull(c) {
          if (chunks++ < 12000)
            c.enqueue(tiny ? new Uint8Array([120]) : new Uint8Array());
          else c.close();
        },
        cancel() {
          cancelled++;
        },
      });
      const content = tiny ? "x".repeat(12000) : "",
        hash = createHash("sha256").update(content).digest("hex");
      wire(t, async (_input, init) => {
        signal = init?.signal;
        return certificateResponse(body, hash);
      });
      const original = Promise.prototype.then,
        registrations = new WeakMap<Promise<unknown>, number>();
      let maximum = 0;
      Promise.prototype.then = function (...args) {
        const count = (registrations.get(this) ?? 0) + 1;
        registrations.set(this, count);
        maximum = Math.max(maximum, count);
        return original.apply(this, args);
      };
      try {
        const artifact = await exportCertificate("cert", 3, hash);
        assert.equal(artifact.content, content);
        assert.equal(
          signal?.aborted,
          true,
          "success preserves the original finally abort",
        );
        assert.equal(cancelled, 0);
        assert.equal(body.locked, false);
        assert.equal(time.active, 0);
        assert.ok(maximum <= 4, `one promise retained ${maximum} reactions`);
        t.diagnostic(`maximum registrations on one promise: ${maximum}`);
      } finally {
        Promise.prototype.then = original;
      }
    },
  );
}

test(
  "one timed-out invocation does not abort a concurrently pending export",
  { timeout: 2000 },
  async (t) => {
    const time = clock(t),
      first = deferred<Response>(),
      second = deferred<Response>();
    const signals: AbortSignal[] = [];
    wire(t, (_input, init) => {
      signals.push(init!.signal!);
      return signals.length === 1 ? first.promise : second.promise;
    });
    t.after(async () => {
      first.reject(Error("fixture closed"));
      second.resolve(certificateResponse(pem));
      await flush();
    });
    const old = observe(exportCertificate("cert", 3, pemHash));
    time.advance(7999);
    const active = exportCertificate("cert", 3, pemHash);
    const current = observe(active);
    time.advance(1, true, 1);
    await flush();
    assertFailure(old);
    assert.equal(current.state, "pending");
    assert.equal(signals[0].aborted, true);
    assert.equal(signals[1].aborted, false);
    second.resolve(certificateResponse(pem));
    assert.equal((await active).content, pem);
    assert.equal(current.state, "fulfilled");
    assert.equal(current.value?.content, pem);
    assert.equal(signals[1].aborted, true);
    assert.equal(time.active, 0);
  },
);

test(
  "success preserves exact request, UTF-8 BOM, chunk splits and the 65536-byte boundary",
  { timeout: 3000 },
  async (t) => {
    const time = clock(t);
    setExpectedSession("a".repeat(64));
    t.after(() => {
      setExpectedSession("");
    });
    wire(t, async () => certificateResponse(null));
    for (const content of ["", pem, "\uFEFF公共证书\r\n", "x".repeat(65536)]) {
      const bytes = new TextEncoder().encode(content),
        hash = createHash("sha256").update(bytes).digest("hex");
      let calls = 0,
        signal: AbortSignal | null | undefined;
      const body = new ReadableStream<Uint8Array>({
        start(c) {
          for (let i = 0; i < bytes.length; i += 2)
            c.enqueue(bytes.subarray(i, i + 2));
          c.close();
        },
      });
      globalThis.fetch = async (input, init) => {
        calls++;
        assert.equal(input, "/api/certificates/export");
        assert.equal(init?.method, "POST");
        assert.equal(init?.credentials, "same-origin");
        assert.equal(init?.cache, "no-store");
        assert.equal(init?.redirect, "error");
        assert.equal(
          new Headers(init?.headers).get("Content-Type"),
          "application/json",
        );
        assert.equal(
          new Headers(init?.headers).get("X-Happy-Session"),
          "a".repeat(64),
        );
        assert.deepEqual(JSON.parse(String(init?.body)), {
          name: "cert",
          version: 3,
          sha256: hash,
        });
        signal = init?.signal;
        return certificateResponse(body, hash, {
          "Content-Type": " application/x-pem-file ; charset=utf-8",
        });
      };
      const result = await exportCertificate("cert", 3, hash);
      assert.equal(result.content, content);
      assert.equal(result.sha256, hash);
      assert.equal(result.version, 3);
      assert.equal(calls, 1);
      assert.equal(signal?.aborted, true);
      assert.equal(body.locked, false);
      assert.equal(time.active, 0);
    }
  },
);

test(
  "error byte reader preserves strict UTF-8, BOM, code rules and 4096-byte boundary",
  { timeout: 2000 },
  async (t) => {
    const time = clock(t),
      encoder = new TextEncoder();
    const base = '{"code":"certificate_busy"}';
    const invalid = encoder.encode('{"code":"certificate_busy","detail":"x"}');
    invalid[invalid.length - 3] = 255;
    const cases = [
      { raw: '\uFEFF{"code":"unauthorized"}', code: "unauthorized" },
      { raw: '{"code":"first","code":"forbidden"}', code: "forbidden" },
      { raw: base + " ".repeat(4096 - base.length), code: "certificate_busy" },
      {
        raw: base + " ".repeat(4097 - base.length),
        code: "certificate_export_failed",
      },
      { raw: '{"code":""}', code: "" },
      { raw: JSON.stringify({ code: "x".repeat(99) }), code: "x".repeat(99) },
      {
        raw: JSON.stringify({ code: "x".repeat(100) }),
        code: "certificate_export_failed",
      },
      { raw: '{"code":7}', code: "certificate_export_failed" },
      { raw: '{"code":null}', code: "certificate_export_failed" },
      { raw: "null", code: "certificate_export_failed" },
      { raw: "17", code: "certificate_export_failed" },
      { raw: "{broken", code: "certificate_export_failed" },
      { raw: invalid, code: "certificate_export_failed" },
    ];
    wire(t, async () => certificateResponse(null));
    for (const item of cases) {
      const response = new Response(item.raw, { status: 503 });
      globalThis.fetch = async () => response;
      await assert.rejects(exportCertificate("cert", 3, pemHash), {
        code: item.code,
      });
      assert.equal(response.body?.locked, false);
      assert.equal(time.active, 0);
    }
  },
);

for (const errorBody of [false, true]) {
  test(
    `${errorBody ? "error" : "success"} keeps cross-realm and array-like bytes without new brand restrictions`,
    { timeout: 2000 },
    async (t) => {
      const content = errorBody ? '{"code":"certificate_busy"}' : pem;
      const hash = createHash("sha256").update(content).digest("hex");
      wire(t, async () => certificateResponse(null));
      for (const chunk of [
        runInNewContext("new Uint8Array(bytes)", {
          bytes: Array.from(new TextEncoder().encode(content)),
        }) as Uint8Array,
        new Uint8ClampedArray(
          new TextEncoder().encode(content),
        ) as unknown as Uint8Array,
      ]) {
        const body = new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(chunk);
            c.close();
          },
        });
        globalThis.fetch = async () =>
          errorBody
            ? new Response(body, { status: 503 })
            : certificateResponse(body, hash);
        if (errorBody)
          await assert.rejects(exportCertificate("cert", 3, hash), {
            code: "certificate_busy",
          });
        else
          assert.equal(
            (await exportCertificate("cert", 3, hash)).content,
            content,
          );
        assert.equal(body.locked, false);
      }
    },
  );

  test(
    `${errorBody ? "error" : "success"} keeps used-but-unlocked byte-reader behavior`,
    { timeout: 2000 },
    async (t) => {
      const content = errorBody ? '{"code":"certificate_busy"}' : pem;
      const hash = createHash("sha256").update(content).digest("hex");
      let pulls = 0;
      const body = new ReadableStream<Uint8Array>(
        {
          pull(c) {
            if (++pulls === 1) c.enqueue(new Uint8Array());
            else {
              c.enqueue(new TextEncoder().encode(content));
              c.close();
            }
          },
        },
        { highWaterMark: 0 },
      );
      const response = errorBody
        ? new Response(body, { status: 503 })
        : certificateResponse(body, hash);
      const reader = body.getReader();
      await reader.read();
      reader.releaseLock();
      assert.equal(response.bodyUsed, true);
      assert.equal(body.locked, false);
      wire(t, async () => response);
      if (errorBody)
        await assert.rejects(exportCertificate("cert", 3, hash), {
          code: "certificate_busy",
        });
      else
        assert.equal(
          (await exportCertificate("cert", 3, hash)).content,
          content,
        );
      assert.equal(pulls, 2);
      assert.equal(body.locked, false);
    },
  );
}

test("invalid input fails before any POST and leaves no active deadline", async (t) => {
  const time = clock(t);
  let calls = 0;
  wire(t, async () => {
    calls++;
    return certificateResponse(pem);
  });
  for (const [name, version, hash] of [
    ["../cert", 3, pemHash],
    ["", 3, pemHash],
    ["x".repeat(49), 3, pemHash],
    ["cert", 0, pemHash],
    ["cert", 1.5, pemHash],
    ["cert", Number.MAX_SAFE_INTEGER + 1, pemHash],
    ["cert", 3, pemHash.toUpperCase()],
    ["cert", 3, "0".repeat(63)],
  ] as const)
    await assert.rejects(exportCertificate(name, version, hash), {
      code: "certificate_export_failed",
    });
  assert.equal(calls, 0);
  assert.equal(time.active, 0);
});

for (const phase of ["fetch", "read", "digest"] as const) {
  test(
    `elapsed deadline replaces a late ${phase} rejection before a suppressed timer fires`,
    { timeout: 2000 },
    async (t) => {
      const time = clock(t);
      if (phase === "digest") {
        const original = crypto.subtle.digest;
        crypto.subtle.digest = (() => {
          time.advance(8000);
          return Promise.reject(new APIError("late_synthetic_failure"));
        }) as typeof original;
        t.after(() => {
          crypto.subtle.digest = original;
        });
      }
      const body = new Response(pem).body!;
      if (phase === "read") {
        const getReader = body.getReader.bind(body);
        Object.defineProperty(body, "getReader", {
          value() {
            const reader = getReader();
            reader.read = () => {
              time.advance(8000);
              return Promise.reject(new APIError("late_synthetic_failure"));
            };
            return reader;
          },
        });
      }
      wire(t, () => {
        if (phase === "fetch") {
          time.advance(8000);
          return Promise.reject(new APIError("late_synthetic_failure"));
        }
        return Promise.resolve(certificateResponse(body));
      });
      await assert.rejects(exportCertificate("cert", 3, pemHash), {
        code: "certificate_export_failed",
      });
      assert.equal(body.locked, false);
      assert.equal(time.active, 0);
    },
  );
}

test("strict success UTF-8 and missing bodies fail without weakening digest validation", async (t) => {
  const time = clock(t),
    invalid = new Uint8Array([255]);
  const hash = createHash("sha256").update(invalid).digest("hex");
  wire(t, async () => certificateResponse(invalid, hash));
  await assert.rejects(exportCertificate("cert", 3, hash), {
    code: "certificate_export_failed",
  });
  for (const response of [
    certificateResponse(null),
    new Response(null, { status: 503 }),
  ]) {
    globalThis.fetch = async () => response;
    await assert.rejects(exportCertificate("cert", 3, pemHash), {
      code: "certificate_export_failed",
    });
  }
  assert.equal(time.active, 0);
});

for (const phase of ["fetch", "read", "digest"] as const) {
  for (const settlement of ["resolve", "reject", "timely"] as const) {
    test(
      `wall rollback cannot extend ${phase} ${settlement} past monotonic deadline`,
      { timeout: 3000 },
      async (t) => {
        const time = clock(t);
        const expired = settlement !== "timely";
        let pulls = 0,
          cancelled = 0;
        let signal: AbortSignal | null | undefined;
        const reachBoundary = () => {
          time.advanceWall(-60_000);
          time.advanceMonotonic(expired ? 8000 : 7999);
        };
        const body = new ReadableStream<Uint8Array>(
          {
            pull(c) {
              pulls++;
              if (phase === "read") {
                reachBoundary();
                if (settlement === "reject") {
                  c.error(new APIError("rollback_synthetic_failure"));
                  return;
                }
              }
              c.enqueue(new TextEncoder().encode(pem));
              c.close();
            },
            cancel() {
              cancelled++;
            },
          },
          { highWaterMark: 0 },
        );
        const response = certificateResponse(body);
        if (phase === "digest") {
          const original = crypto.subtle.digest;
          crypto.subtle.digest = (async (
            ...args: Parameters<typeof original>
          ) => {
            if (settlement === "reject") {
              reachBoundary();
              throw new APIError("rollback_synthetic_failure");
            }
            const value = await original.apply(crypto.subtle, args);
            reachBoundary();
            return value;
          }) as typeof original;
          t.after(() => {
            crypto.subtle.digest = original;
          });
        }
        wire(t, async (_input, init) => {
          signal = init?.signal;
          if (phase === "fetch") {
            reachBoundary();
            if (settlement === "reject")
              throw new APIError("rollback_synthetic_failure");
          }
          return response;
        });
        t.after(async () => {
          await body.cancel().catch(() => {});
        });
        const pending = exportCertificate("cert", 3, pemHash);
        if (expired) {
          await assert.rejects(pending, { code: "certificate_export_failed" });
        } else {
          // Await the real native digest/export completion under node:test's
          // watchdog, not a guessed number of event-loop turns.
          assert.equal((await pending).content, pem);
        }
        if (phase === "fetch" && settlement === "resolve") {
          assert.equal(
            pulls,
            0,
            "monotonically late fetch must not read its body",
          );
          assert.equal(cancelled, 1);
        }
        assert.equal(signal?.aborted, true);
        assert.equal(body.locked, false);
        assert.equal(time.active, 0);
        assert.equal(time.clears, 1);
      },
    );
  }
}
