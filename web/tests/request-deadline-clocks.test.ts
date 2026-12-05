import test from "node:test";
import assert from "node:assert/strict";
import {
  setTimeout as nativeSetTimeout,
  clearTimeout as nativeClearTimeout,
} from "node:timers";
import { APIError, api, exportAudit, setExpectedSession } from "../src/api.ts";

const encoder = new TextEncoder();
const planId = "p-" + "2".repeat(32);
const filename = "happy-audit-20261110T120000.csv";
const auditContent = "literal,汉字\r\n";
type Helper = "audit" | "file";
type Phase = "headers" | "body";
type Outcome =
  | { state: "fulfilled"; value: unknown }
  | { state: "rejected"; reason: unknown };

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  // Consume even a deferred rejection that arrives during test cleanup.
  void promise.catch(() => {});
  return { promise, resolve, reject };
}

async function bounded<T>(pending: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof nativeSetTimeout> | undefined;
  try {
    return await Promise.race([
      pending,
      new Promise<never>((_, reject) => {
        timer = nativeSetTimeout(
          () => reject(Error("native 500 ms watchdog expired")),
          500,
        );
      }),
    ]);
  } finally {
    nativeClearTimeout(timer);
  }
}

function clock(t: test.TestContext) {
  const original = {
    date: Object.getOwnPropertyDescriptor(Date, "now")!,
    performance: Object.getOwnPropertyDescriptor(performance, "now"),
    set: globalThis.setTimeout,
    clear: globalThis.clearTimeout,
    fetch: globalThis.fetch,
  };
  let wall = 1_000_000;
  let monotonic = 10_000;
  let next = 0;
  let clears = 0;
  const timers = new Map<number, () => void>();
  Date.now = () => wall;
  Object.defineProperty(performance, "now", {
    configurable: true,
    value: () => monotonic,
  });
  globalThis.setTimeout = ((fire: () => void, ms: number) => {
    assert.equal(ms, 8000);
    const id = ++next;
    timers.set(id, fire);
    return id;
  }) as unknown as typeof setTimeout;
  globalThis.clearTimeout = ((id: number) => {
    assert.equal(
      timers.delete(id),
      true,
      "request must clear its own active timer",
    );
    clears++;
  }) as unknown as typeof clearTimeout;
  t.after(() => {
    Object.defineProperty(Date, "now", original.date);
    if (original.performance)
      Object.defineProperty(performance, "now", original.performance);
    else Reflect.deleteProperty(performance, "now");
    globalThis.setTimeout = original.set;
    globalThis.clearTimeout = original.clear;
    globalThis.fetch = original.fetch;
    setExpectedSession("");
    assert.deepEqual(
      Object.getOwnPropertyDescriptor(performance, "now"),
      original.performance,
    );
    assert.deepEqual(
      Object.getOwnPropertyDescriptor(Date, "now"),
      original.date,
    );
  });
  return {
    // Timers are deliberately withheld. The two clock stores are independent.
    move(wallDelta: number, monotonicDelta: number) {
      wall += wallDelta;
      monotonic += monotonicDelta;
    },
    get active() {
      return timers.size;
    },
    get clears() {
      return clears;
    },
  };
}

function fixture(helper: Helper, blocked: boolean, problem: boolean) {
  const ready = deferred<ReadableStreamDefaultController<Uint8Array>>();
  let pulls = 0;
  let cancelled = 0;
  const content = problem
    ? JSON.stringify({ code: helper === "audit" ? "audit_busy" : "files_busy" })
    : helper === "audit"
      ? auditContent
      : '{"cancelled":true}';
  const body = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        pulls++;
        if (pulls > 1) controller.close();
        else if (blocked) ready.resolve(controller);
        else controller.enqueue(encoder.encode(content));
      },
      cancel() {
        cancelled++;
      },
    },
    { highWaterMark: 0 },
  );
  const response = new Response(body, {
    status: problem ? (helper === "audit" ? 503 : 429) : 200,
    headers:
      helper === "audit" && !problem
        ? {
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": `attachment; filename="${filename}"`,
          }
        : { "Content-Type": "application/json" },
  });
  return {
    body,
    response,
    ready,
    content,
    get pulls() {
      return pulls;
    },
    get cancelled() {
      return cancelled;
    },
  };
}

const scenarios = [
  {
    name: "rollback exact 8000 ms",
    wall: -60_000,
    monotonic: 8000,
    expired: true,
  },
  {
    name: "rollback 7999 ms control",
    wall: -60_000,
    monotonic: 7999,
    expired: false,
  },
  {
    name: "forward wall expiry before monotonic expiry",
    wall: 8000,
    monotonic: 7999,
    expired: true,
  },
] as const;

async function exercise(
  t: test.TestContext,
  helper: Helper,
  phase: Phase,
  settlement: "fulfill" | "reject",
  scenario: (typeof scenarios)[number],
  problem = false,
) {
  const time = clock(t);
  const headers = deferred<Response>();
  const dispatched = deferred<RequestInit>();
  const stream = fixture(helper, phase === "body", problem);
  const synthetic = new APIError(
    helper === "audit" ? "audit_busy" : "files_busy",
  );
  let published = 0;
  globalThis.fetch = (_input, init = {}) => {
    assert.equal(
      String(_input),
      helper === "audit" ? "/api/audit/export" : "/api/files/cancel",
    );
    assert.equal(init.method, "POST");
    assert.equal(init.credentials, "same-origin");
    assert.equal(init.redirect, "error");
    dispatched.resolve(init);
    return phase === "headers"
      ? headers.promise
      : Promise.resolve(stream.response);
  };
  const request =
    helper === "audit"
      ? exportAudit({}, "en", "csv")
      : api("files/cancel", { planId });
  const outcome: Promise<Outcome> = request.then(
    (value) => {
      published++;
      return { state: "fulfilled", value };
    },
    (reason: unknown) => ({ state: "rejected", reason }),
  );
  try {
    const init = await bounded(dispatched.promise);
    const reader =
      phase === "body" ? await bounded(stream.ready.promise) : undefined;
    assert.equal(time.active, 1);
    time.move(scenario.wall, scenario.monotonic);
    if (phase === "headers") {
      if (settlement === "fulfill") headers.resolve(stream.response);
      else headers.reject(synthetic);
    } else if (settlement === "fulfill")
      reader!.enqueue(encoder.encode(stream.content));
    else reader!.error(synthetic);

    const result = await bounded(outcome);
    if (scenario.expired || settlement === "reject" || problem) {
      assert.equal(
        result.state,
        "rejected",
        "late work must not publish an artifact or DTO",
      );
      if (result.state !== "rejected") throw Error("unreachable");
      assert.ok(result.reason instanceof APIError);
      assert.equal(
        result.reason.code,
        scenario.expired
          ? helper === "audit"
            ? "audit_request_failed"
            : "connection_unknown"
          : helper === "audit"
            ? "audit_busy"
            : "files_busy",
      );
      if (!scenario.expired && settlement === "reject")
        assert.equal(result.reason, synthetic);
      assert.equal(published, 0);
      assert.equal(init.signal?.aborted, true);
    } else {
      assert.equal(result.state, "fulfilled");
      if (result.state !== "fulfilled") throw Error("unreachable");
      assert.deepEqual(
        result.value,
        helper === "audit"
          ? {
              filename,
              content: auditContent,
              format: "csv",
              contentType: "text/csv; charset=utf-8",
            }
          : { cancelled: true },
      );
      assert.equal(published, 1);
      assert.equal(
        init.signal?.aborted,
        helper === "file",
        "successful audit must remain un-aborted",
      );
    }
    if (phase === "headers" && scenario.expired && settlement === "fulfill") {
      assert.equal(stream.pulls, 0, "late headers must never read body bytes");
      assert.equal(stream.cancelled, 1, "late header body must be cancelled");
    }
    if (phase === "body" && scenario.expired && settlement === "fulfill") {
      assert.equal(
        stream.pulls,
        1,
        "expired body must not request another chunk",
      );
      assert.equal(stream.cancelled, 1, "open native body must be cancelled");
    }
    // A native errored stream does not call its underlying source cancel hook.
    if (phase === "body" && settlement === "reject")
      assert.equal(stream.cancelled, 0);
    assert.equal(
      stream.body.locked,
      false,
      "owned native reader lock must be released",
    );
    assert.equal(time.active, 0);
    assert.equal(time.clears, 1);
  } finally {
    headers.resolve(stream.response);
    // Cleanup is not completion proof. The operation above was explicitly awaited.
    await stream.body.cancel().catch(() => {});
    await bounded(outcome);
  }
}

for (const helper of ["audit", "file"] as const) {
  for (const phase of ["headers", "body"] as const) {
    for (const settlement of ["fulfill", "reject"] as const) {
      for (const scenario of scenarios) {
        test(
          `${helper} ${phase} ${settlement}: ${scenario.name}`,
          { timeout: 2500 },
          async (t) => {
            await exercise(t, helper, phase, settlement, scenario);
          },
        );
      }
    }
  }
  for (const scenario of scenarios) {
    test(
      `${helper} native HTTP error body: ${scenario.name}`,
      { timeout: 2500 },
      async (t) => {
        await exercise(t, helper, "body", "fulfill", scenario, true);
      },
    );
  }
}
