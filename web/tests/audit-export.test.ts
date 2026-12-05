import test from "node:test";
import assert from "node:assert/strict";
import { runInNewContext } from "node:vm";
import { exportAudit, setExpectedSession, APIError } from "../src/api.ts";

const filename = "happy-audit-20261110T120000";
function response(
  content: BodyInit | null,
  format = "csv",
  patch: Record<string, string> = {},
) {
  return new Response(content, {
    headers: {
      "Content-Type":
        format === "csv"
          ? "text/csv; charset=utf-8"
          : "text/markdown; charset=utf-8",
      "Content-Disposition": `attachment; filename="${filename}.${format === "csv" ? "csv" : "md"}"`,
      ...patch,
    },
  });
}
function wire(t: test.TestContext, fetcher: typeof fetch) {
  const original = globalThis.fetch;
  globalThis.fetch = fetcher;
  t.after(() => {
    globalThis.fetch = original;
    setExpectedSession("");
  });
}
test("real transport sends committed query, locale, format and validates artifact metadata", async (t) => {
  const calls: { url: string; init: RequestInit }[] = [];
  wire(t, async (url, init = {}) => {
    calls.push({ url: String(url), init });
    return response(
      "literal,汉字\r\n",
      calls.length === 1 ? "csv" : "markdown",
    );
  });
  setExpectedSession("a".repeat(64));
  const artifact = await exportAudit(
    { cursor: "current-page", limit: 25 },
    "fr",
    "csv",
  );
  assert.equal(calls[0]!.url, "/api/audit/export");
  const init = calls[0]!.init;
  assert.equal(init.method, "POST");
  assert.equal(init.credentials, "same-origin");
  assert.equal(init.redirect, "error");
  assert.deepEqual(init.headers, {
    "X-Happy-Session": "a".repeat(64),
    "Content-Type": "application/json",
  });
  assert.deepEqual(JSON.parse(String(init.body)), {
    query: { cursor: "current-page", limit: 25 },
    locale: "fr",
    format: "csv",
  });
  assert.equal(artifact.format, "csv");
  assert.equal(artifact.contentType, "text/csv; charset=utf-8");
  assert.equal(artifact.filename, filename + ".csv");
  assert.equal(artifact.content, "literal,汉字\r\n");
  const markdown = await exportAudit({ limit: 25 }, "en");
  assert.equal(JSON.parse(String(calls[1]!.init.body)).format, "markdown");
  assert.equal(markdown.format, "markdown");
  assert.equal(markdown.contentType, "text/markdown; charset=utf-8");
  assert.equal(markdown.filename, filename + ".md");
  assert.equal(init.signal?.aborted, false);
});
test("UTF-8 split chunks and exact encoded-byte limit are accepted", async (t) => {
  const bytes = new TextEncoder().encode("x".repeat(65533) + "汉");
  wire(t, async () =>
    response(
      new ReadableStream({
        start(c) {
          c.enqueue(bytes.slice(0, 65534));
          c.enqueue(bytes.slice(65534, 65535));
          c.enqueue(bytes.slice(65535));
          c.close();
        },
      }),
    ),
  );
  const artifact = await exportAudit({}, "en", "csv");
  assert.equal(new TextEncoder().encode(artifact.content).length, 65536);
  assert.ok(artifact.content.endsWith("汉"));
});
test("oversize and invalid UTF-8 abort and cancel the reader without returning an artifact", async (t) => {
  for (const bytes of [
    new Uint8Array(65537),
    new Uint8Array([0xff]),
    new Uint8Array([0xe6, 0xb1]),
  ]) {
    let cancelled = false;
    let signal: AbortSignal | null | undefined;
    const original = globalThis.fetch;
    globalThis.fetch = async (_url, init) => {
      signal = init?.signal;
      return response(
        new ReadableStream({
          start(c) {
            c.enqueue(bytes);
            if (bytes.length < 3) c.close();
          },
          cancel() {
            cancelled = true;
          },
        }),
      );
    };
    try {
      await assert.rejects(
        exportAudit({}, "en", "csv"),
        (e: unknown) =>
          e instanceof APIError &&
          e.code ===
            (bytes.length > 65536
              ? "audit_export_limit"
              : "audit_request_failed"),
      );
      assert.equal(signal?.aborted, true);
      // Closed invalid streams cannot invoke their underlying cancel callback,
      // but must still be aborted. A live oversize stream must be cancelled.
      if (bytes.length > 65536) assert.equal(cancelled, true);
    } finally {
      globalThis.fetch = original;
    }
  }
  t.after(() => setExpectedSession(""));
});
test("invalid MIME/name pairs, missing body and HTTP failures fail closed and cancel bodies", async (t) => {
  const cases = [
    { "Content-Type": "text/markdown; charset=utf-8" },
    { "Content-Type": "text/html; charset=utf-8" },
    { "Content-Type": "text/csv; charset=utf-8; extra=true" },
    { "Content-Disposition": `attachment; filename="${filename}.md"` },
    { "Content-Disposition": `attachment; filename="../${filename}.csv"` },
    {
      "Content-Disposition": `attachment; filename="${filename}.csv"; filename*=evil`,
    },
    { "Content-Disposition": `prefix attachment; filename="${filename}.csv"` },
    { "Content-Disposition": "" },
  ];
  for (const headers of cases) {
    let cancelled = false;
    let signal: AbortSignal | null | undefined;
    const original = globalThis.fetch;
    globalThis.fetch = async (_url, init) => {
      signal = init?.signal;
      return response(
        new ReadableStream({
          cancel() {
            cancelled = true;
          },
        }),
        "csv",
        headers,
      );
    };
    try {
      await assert.rejects(exportAudit({}, "en", "csv"), {
        code: "audit_request_failed",
      });
      assert.equal(cancelled, true);
      assert.equal(signal?.aborted, true);
    } finally {
      globalThis.fetch = original;
    }
  }
  wire(t, async () => response(null));
  await assert.rejects(exportAudit({}, "en", "csv"), {
    code: "audit_request_failed",
  });
  for (const [status, code] of [
    [401, "unauthorized"],
    [403, "forbidden"],
    [503, "audit_busy"],
    [400, "audit_export_limit"],
  ] as const) {
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ code }), {
        status,
        headers: { "Content-Type": "application/json" },
      });
    await assert.rejects(exportAudit({}, "en", "csv"), { code });
  }
});
test("eight-second export deadline aborts stalled fetch and always clears timer", async (t) => {
  const originalSet = globalThis.setTimeout,
    originalClear = globalThis.clearTimeout;
  let deadline = 0,
    fire: (() => void) | undefined,
    cleared = false;
  globalThis.setTimeout = ((callback: () => void, ms: number) => {
    deadline = ms;
    fire = callback;
    return 123;
  }) as unknown as typeof setTimeout;
  globalThis.clearTimeout = (() => {
    cleared = true;
  }) as typeof clearTimeout;
  t.after(() => {
    globalThis.setTimeout = originalSet;
    globalThis.clearTimeout = originalClear;
  });
  wire(
    t,
    async (_url, init) =>
      new Promise((_resolve, reject) =>
        init?.signal?.addEventListener("abort", () =>
          reject(new Error("aborted")),
        ),
      ),
  );
  const pending = exportAudit({}, "en", "csv");
  assert.equal(deadline, 8000);
  assert.ok(fire);
  fire();
  await assert.rejects(pending, { code: "audit_request_failed" });
  assert.equal(cleared, true);
});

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
  for (let i = 0; i < 30; i++) await Promise.resolve();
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
    (reason: unknown) => {
      outcome.state = "rejected";
      outcome.reason = reason;
    },
  );
  return outcome;
}
function clock(t: test.TestContext) {
  const originalSet = globalThis.setTimeout,
    originalClear = globalThis.clearTimeout,
    originalNow = Date.now;
  let now = 1_000_000,
    callback: (() => void) | undefined,
    active = false,
    clears = 0;
  globalThis.setTimeout = ((fire: () => void, ms: number) => {
    assert.equal(ms, 8000);
    callback = fire;
    active = true;
    return 123;
  }) as unknown as typeof setTimeout;
  globalThis.clearTimeout = (() => {
    active = false;
    clears++;
  }) as typeof clearTimeout;
  Date.now = () => now;
  t.after(() => {
    globalThis.setTimeout = originalSet;
    globalThis.clearTimeout = originalClear;
    Date.now = originalNow;
  });
  return {
    advance(ms: number, deliverTimer = false) {
      now += ms;
      if (deliverTimer) {
        assert.ok(active && callback, "export must own an active deadline");
        callback();
      }
    },
    get active() {
      return active;
    },
    get clears() {
      return clears;
    },
  };
}
function assertFailure(
  outcome: ReturnType<typeof observe>,
  code = "audit_request_failed",
) {
  assert.equal(outcome.state, "rejected", "export must settle without cleanup");
  assert.ok(outcome.reason instanceof APIError);
  assert.equal(outcome.reason.code, code);
}

test(
  "deadline settles an abort-ignoring fetch and cancels a late response without reading it",
  { timeout: 2000 },
  async (t) => {
    const time = clock(t),
      headers = deferred<Response>();
    let calls = 0,
      pulls = 0,
      cancelled = 0,
      signal: AbortSignal | null | undefined;
    const body = new ReadableStream<Uint8Array>(
      {
        pull(c) {
          pulls++;
          c.enqueue(new TextEncoder().encode("late artifact"));
          c.close();
        },
        cancel() {
          cancelled++;
        },
      },
      { highWaterMark: 0 },
    );
    const late = response(body);
    wire(t, (_url, init) => {
      calls++;
      signal = init?.signal;
      return headers.promise;
    });
    t.after(async () => {
      headers.resolve(late);
      await flush();
    });
    const outcome = observe(exportAudit({}, "en", "csv"));
    time.advance(8000, true);
    await flush();
    assertFailure(outcome);
    assert.equal(signal?.aborted, true);
    assert.equal(time.active, false);
    headers.resolve(late);
    await flush();
    assert.equal(outcome.state, "rejected");
    assert.equal(pulls, 0, "late artifact bytes must never be read");
    assert.equal(cancelled, 1);
    assert.equal(body.locked, false);
    assert.equal(calls, 1);
  },
);

test(
  "a fetch rejection arriving after deadline remains handled",
  { timeout: 2000 },
  async (t) => {
    const time = clock(t),
      headers = deferred<Response>();
    wire(t, () => headers.promise);
    t.after(async () => {
      headers.reject(Error("late synthetic fetch failure"));
      await flush();
    });
    const outcome = observe(exportAudit({}, "en", "csv"));
    time.advance(8000, true);
    await flush();
    assertFailure(outcome);
    headers.reject(Error("late synthetic fetch failure"));
    await new Promise<void>((resolve) => setImmediate(resolve));
    assertFailure(outcome);
    assert.equal(time.clears, 1);
  },
);

for (const kind of ["artifact", "error JSON"] as const) {
  test(
    `${kind} blocked read settles at deadline even when native cancellation never completes`,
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
      wire(t, async (_url, init) => {
        signal = init?.signal;
        return kind === "artifact"
          ? response(body)
          : new Response(body, { status: 503 });
      });
      t.after(async () => {
        cleanup.resolve();
        if (!cancelled) {
          source.enqueue(
            new TextEncoder().encode(
              kind === "artifact" ? "late" : '{"code":"audit_busy"}',
            ),
          );
          source.close();
        }
        await flush();
      });
      const outcome = observe(exportAudit({}, "en", "csv"));
      await flush();
      assert.equal(reading, true);
      assert.equal(body.locked, true);
      time.advance(8000, true);
      await flush();
      assertFailure(outcome);
      assert.equal(signal?.aborted, true);
      assert.equal(cancelled, 1);
      assert.equal(body.locked, false, "export must release its reader lock");
      assert.equal(time.active, false);
    },
  );
}

for (const failure of ["limit", "UTF-8", "headers"] as const) {
  for (const cleanup of ["throw", "reject", "pending"] as const) {
    test(
      `${failure} error survives ${cleanup} body cancellation`,
      { timeout: 2000 },
      async (t) => {
        const time = clock(t),
          cancellation = deferred<void>();
        let cancelled = 0,
          signal: AbortSignal | null | undefined;
        const body = new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(
              failure === "limit"
                ? new Uint8Array(65537)
                : new Uint8Array([0xff]),
            );
          },
          cancel() {
            cancelled++;
            if (cleanup === "throw") throw Error("synthetic cancel throw");
            if (cleanup === "reject")
              return Promise.reject(Error("synthetic cancel rejection"));
            return cancellation.promise;
          },
        });
        wire(t, async (_url, init) => {
          signal = init?.signal;
          return response(
            body,
            "csv",
            failure === "headers" ? { "Content-Type": "text/html" } : {},
          );
        });
        t.after(async () => {
          cancellation.resolve();
          await flush();
        });
        const outcome = observe(exportAudit({}, "en", "csv"));
        await flush();
        assertFailure(
          outcome,
          failure === "limit" ? "audit_export_limit" : "audit_request_failed",
        );
        assert.equal(cancelled, 1);
        assert.equal(signal?.aborted, true);
        assert.equal(body.locked, false);
        assert.equal(time.active, false);
      },
    );
  }
}

test(
  "owned error JSON keeps native JSON decoding and existing error-code behavior",
  { timeout: 2000 },
  async (t) => {
    const time = clock(t),
      encoder = new TextEncoder();
    const replacement = encoder.encode('{"code":"audit_busy","detail":"x"}');
    replacement[replacement.length - 3] = 0xff;
    const cases: { raw: string | Uint8Array; code: string | number }[] = [
      { raw: '\uFEFF{"code":"forbidden"}', code: "forbidden" },
      { raw: replacement, code: "audit_busy" },
      { raw: '{"code":"first","code":"unauthorized"}', code: "unauthorized" },
      {
        raw: JSON.stringify({ code: "audit_busy", detail: "x".repeat(70000) }),
        code: "audit_busy",
      },
      { raw: '{"code":7}', code: 7 },
      { raw: '{"code":null}', code: "audit_request_failed" },
      { raw: "null", code: "audit_request_failed" },
      { raw: "17", code: "audit_request_failed" },
      { raw: "{broken", code: "audit_request_failed" },
    ];
    wire(t, async () => response(null));
    for (const item of cases) {
      const result = new Response(item.raw, { status: 503 });
      globalThis.fetch = async () => result;
      await assert.rejects(exportAudit({}, "en", "csv"), { code: item.code });
      assert.equal(
        result.body?.locked,
        false,
        "error JSON ownership must be released",
      );
      assert.equal(time.active, false);
    }
  },
);

for (const tiny of [false, true]) {
  test(
    `12000 ${tiny ? "tiny" : "empty"} chunks keep cancellation waits bounded and success un-aborted`,
    { timeout: 2000 },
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
      wire(t, async (_url, init) => {
        signal = init?.signal;
        return response(body, tiny ? "csv" : "markdown");
      });
      const originalThen = Promise.prototype.then,
        registrations = new WeakMap<Promise<unknown>, number>();
      let maximum = 0;
      // A shared pending cancellation promise would retain one reaction for
      // every completed chunk. Observe the actual wait subscriptions.
      Promise.prototype.then = function (...args) {
        const count = (registrations.get(this) ?? 0) + 1;
        registrations.set(this, count);
        maximum = Math.max(maximum, count);
        return originalThen.apply(this, args);
      };
      try {
        const artifact = await exportAudit({}, "en", tiny ? "csv" : "markdown");
        assert.equal(artifact.content, tiny ? "x".repeat(12000) : "");
        assert.equal(artifact.filename, filename + (tiny ? ".csv" : ".md"));
        assert.equal(signal?.aborted, false);
        assert.equal(cancelled, 0);
        assert.equal(body.locked, false);
        assert.equal(time.active, false);
        assert.equal(time.clears, 1);
        assert.ok(
          maximum <= 4,
          `one Promise retained ${maximum} wait reactions`,
        );
        t.diagnostic(`maximum registrations on one Promise: ${maximum}`);
      } finally {
        Promise.prototype.then = originalThen;
      }
    },
  );
}

test(
  "elapsed deadline refuses late headers even before the timer callback runs",
  { timeout: 2000 },
  async (t) => {
    const time = clock(t);
    let pulls = 0,
      cancelled = 0;
    const body = new ReadableStream<Uint8Array>(
      {
        pull(c) {
          pulls++;
          c.enqueue(new Uint8Array([120]));
          c.close();
        },
        cancel() {
          cancelled++;
        },
      },
      { highWaterMark: 0 },
    );
    wire(t, async () => {
      time.advance(8000);
      return response(body);
    });
    const outcome = observe(exportAudit({}, "en", "csv"));
    await flush();
    assertFailure(outcome);
    assert.equal(pulls, 0);
    assert.equal(cancelled, 1);
    assert.equal(body.locked, false);
  },
);

for (const tiny of [false, true]) {
  test(
    `${tiny ? "positive" : "empty"} chunk progress cannot extend or starve the absolute deadline`,
    { timeout: 2000 },
    async (t) => {
      const time = clock(t);
      let chunks = 0,
        cancelled = 0,
        signal: AbortSignal | null | undefined;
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
      wire(t, async (_url, init) => {
        signal = init?.signal;
        return response(body);
      });
      const outcome = observe(exportAudit({}, "en", "csv"));
      for (let i = 0; i < 30; i++) await flush();
      assertFailure(outcome);
      assert.ok(chunks <= 16, "expired export must stop consuming chunks");
      assert.equal(cancelled, 1);
      assert.equal(signal?.aborted, true);
      assert.equal(body.locked, false);
      assert.equal(time.active, false);
    },
  );
}

for (const settlement of ["resolve", "reject"] as const) {
  test(
    `deadline rejects a reader whose read ignores cancellation and later ${settlement}s`,
    { timeout: 2000 },
    async (t) => {
      const time = clock(t),
        late = deferred<ReadableStreamReadResult<Uint8Array>>();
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
      // Keep the native reader's ownership/cancellation/release behavior, but
      // isolate a hostile read promise that deliberately ignores cancellation.
      Object.defineProperty(body, "getReader", {
        value() {
          const owned = getReader();
          owned.read = () =>
            reads++ === 0
              ? late.promise
              : Promise.resolve({ done: true, value: undefined });
          return owned;
        },
      });
      wire(t, async () => response(body));
      t.after(async () => {
        late.resolve({ done: true, value: undefined });
        await flush();
      });
      const outcome = observe(exportAudit({}, "en", "csv"));
      await flush();
      assert.equal(reads, 1);
      assert.equal(body.locked, true);
      time.advance(8000, true);
      await flush();
      assertFailure(outcome);
      assert.equal(cancelled, 1);
      assert.equal(body.locked, false);
      if (settlement === "resolve")
        late.resolve({ done: false, value: new TextEncoder().encode("late") });
      else late.reject(Error("late synthetic read rejection"));
      await new Promise<void>((resolve) => setImmediate(resolve));
      assertFailure(outcome);
      assert.equal(
        reads,
        1,
        "late read settlement must not resume consumption",
      );
    },
  );
}

for (const cleanup of ["throw", "reject", "pending"] as const) {
  test(
    `late response ${cleanup} cancellation cannot revive a timed-out export`,
    { timeout: 2000 },
    async (t) => {
      const time = clock(t),
        headers = deferred<Response>(),
        cancellation = deferred<void>();
      let pulls = 0,
        cancelled = 0;
      const body = new ReadableStream<Uint8Array>(
        {
          pull(c) {
            pulls++;
            c.close();
          },
          cancel() {
            cancelled++;
            if (cleanup === "throw") throw Error("late cancel throw");
            if (cleanup === "reject")
              return Promise.reject(Error("late cancel rejection"));
            return cancellation.promise;
          },
        },
        { highWaterMark: 0 },
      );
      const late = response(body);
      wire(t, () => headers.promise);
      t.after(async () => {
        headers.resolve(late);
        cancellation.resolve();
        await flush();
      });
      const outcome = observe(exportAudit({}, "en", "csv"));
      time.advance(8000, true);
      await flush();
      assertFailure(outcome);
      headers.resolve(late);
      await new Promise<void>((resolve) => setImmediate(resolve));
      assertFailure(outcome);
      assert.equal(pulls, 0);
      assert.equal(cancelled, 1);
      assert.equal(body.locked, false);
      assert.equal(time.active, false);
    },
  );
}

test(
  "business error survives a throwing reader release after error JSON is consumed",
  { timeout: 2000 },
  async (t) => {
    const body = new Response('{"code":"audit_busy"}').body!;
    const getReader = body.getReader.bind(body);
    let released = 0;
    Object.defineProperty(body, "getReader", {
      value() {
        const owned = getReader(),
          release = owned.releaseLock.bind(owned);
        owned.releaseLock = () => {
          release();
          released++;
          throw Error("synthetic reader release failure");
        };
        return owned;
      },
    });
    wire(t, async () => new Response(body, { status: 503 }));
    await assert.rejects(exportAudit({}, "en", "csv"), { code: "audit_busy" });
    assert.equal(released, 1);
    assert.equal(body.locked, false);
  },
);

test(
  "error JSON preserves native rejection of non-byte stream chunks",
  { timeout: 2000 },
  async (t) => {
    const bytes = new TextEncoder().encode('{"code":"audit_busy"}');
    wire(t, async () => response(null));
    const padded = new Uint8Array(bytes.byteLength + (bytes.byteLength % 2));
    padded.fill(32);
    padded.set(bytes);
    const disguised = [
      new DataView(bytes.buffer),
      new Uint8ClampedArray(bytes),
      new Uint16Array(padded.buffer),
    ];
    for (const view of disguised) {
      Object.defineProperty(view, "constructor", {
        value: { name: "Uint8Array" },
      });
      Object.defineProperty(view, Symbol.toStringTag, { value: "Uint8Array" });
    }
    for (const chunk of [
      bytes.buffer,
      new DataView(bytes.buffer),
      new Uint8ClampedArray(bytes),
      ...disguised,
    ]) {
      const stream = () =>
        new ReadableStream<Uint8Array>({
          start(c) {
            // Deliberately violate the stream type to exercise Response.json's
            // existing failure behavior, not introduce a stricter protocol.
            c.enqueue(chunk as unknown as Uint8Array);
            c.close();
          },
        });
      await assert.rejects(new Response(stream()).json(), TypeError);
      const body = stream();
      globalThis.fetch = async () => new Response(body, { status: 503 });
      await assert.rejects(exportAudit({}, "en", "csv"), {
        code: "audit_request_failed",
      });
      assert.equal(body.locked, false);
    }
  },
);

test(
  "cross-realm error bytes retain native JSON business codes despite spoofed public tags",
  { timeout: 2000 },
  async (t) => {
    wire(t, async () => response(null));
    for (const disguised of [false, true]) {
      const bytes = runInNewContext("new Uint8Array(bytes)", {
        bytes: Array.from(new TextEncoder().encode('{"code":"audit_busy"}')),
      }) as Uint8Array;
      assert.equal(bytes instanceof Uint8Array, false);
      if (disguised) {
        Object.defineProperty(bytes, "constructor", {
          value: { name: "DataView" },
        });
        Object.defineProperty(bytes, Symbol.toStringTag, { value: "DataView" });
      }
      const stream = () =>
        new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(bytes);
            c.close();
          },
        });
      const native = await new Response(stream(), { status: 503 }).json();
      assert.deepEqual(native, { code: "audit_busy" });
      const result = new Response(stream(), { status: 503 });
      globalThis.fetch = async () => result;
      await assert.rejects(exportAudit({}, "en", "csv"), {
        code: "audit_busy",
      });
      assert.equal(result.body?.locked, false);
    }
  },
);

for (const format of ["markdown", "csv"] as const) {
  test(
    `${format} accepts cross-realm artifact bytes and releases successful ownership`,
    { timeout: 2000 },
    async (t) => {
      const content = "literal,汉字\r\n";
      const bytes = runInNewContext("new Uint8Array(bytes)", {
        bytes: Array.from(new TextEncoder().encode(content)),
      }) as Uint8Array;
      assert.equal(bytes instanceof Uint8Array, false);
      assert.equal(new TextDecoder().decode(bytes), content);
      const body = new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(bytes);
          c.close();
        },
      });
      let signal: AbortSignal | null | undefined;
      wire(t, async (_url, init) => {
        signal = init?.signal;
        return response(body, format);
      });
      const artifact = await exportAudit({}, "en", format);
      assert.equal(artifact.content, content);
      assert.equal(artifact.format, format);
      assert.equal(
        artifact.filename,
        filename + (format === "csv" ? ".csv" : ".md"),
      );
      assert.equal(signal?.aborted, false);
      assert.equal(body.locked, false);
    },
  );
}

async function disturbedResponse(
  t: test.TestContext,
  format?: "markdown" | "csv",
) {
  const cleanup = deferred<void>();
  let pulls = 0,
    cancelled = 0;
  const body = new ReadableStream<Uint8Array>(
    {
      pull(c) {
        if (++pulls === 1) c.enqueue(new Uint8Array());
        else {
          c.enqueue(
            new TextEncoder().encode(
              format ? "remaining,汉字\n" : '{"code":"audit_busy"}',
            ),
          );
          c.close();
        }
      },
      cancel() {
        cancelled++;
        return cleanup.promise;
      },
    },
    { highWaterMark: 0 },
  );
  const result = format
    ? response(body, format)
    : new Response(body, { status: 503 });
  const held = body.getReader();
  const first = await held.read();
  assert.equal(first.done, false);
  assert.equal(first.value?.byteLength, 0);
  held.releaseLock();
  assert.equal(result.bodyUsed, true);
  assert.equal(body.locked, false);
  t.after(async () => {
    cleanup.resolve();
    await body.cancel().catch(() => {});
  });
  return {
    result,
    body,
    get pulls() {
      return pulls;
    },
    get cancelled() {
      return cancelled;
    },
  };
}

test(
  "used error body preserves native JSON refusal without reading its remainder or waiting for cancel",
  { timeout: 2000 },
  async (t) => {
    const native = await disturbedResponse(t);
    await assert.rejects(native.result.json(), TypeError);
    assert.equal(native.pulls, 1);
    assert.equal(native.body.locked, false);
    const used = await disturbedResponse(t);
    let signal: AbortSignal | null | undefined;
    wire(t, async (_url, init) => {
      signal = init?.signal;
      return used.result;
    });
    const outcome = observe(exportAudit({}, "en", "csv"));
    await flush();
    assertFailure(outcome);
    assert.equal(used.pulls, 1, "used error remainder must not be read");
    assert.equal(used.cancelled, 1);
    assert.equal(used.body.locked, false);
    assert.equal(signal?.aborted, true);
  },
);

for (const format of ["markdown", "csv"] as const) {
  test(
    `${format} keeps existing success behavior for a used but unlocked body`,
    { timeout: 2000 },
    async (t) => {
      const used = await disturbedResponse(t, format);
      let signal: AbortSignal | null | undefined;
      wire(t, async (_url, init) => {
        signal = init?.signal;
        return used.result;
      });
      const artifact = await exportAudit({}, "en", format);
      assert.equal(artifact.content, "remaining,汉字\n");
      assert.equal(artifact.format, format);
      assert.equal(used.pulls, 2);
      assert.equal(used.cancelled, 0);
      assert.equal(used.body.locked, false);
      assert.equal(signal?.aborted, false);
    },
  );
}
