// Deterministic transport boundary only: no browser, server or mounted Vue.
import assert from "node:assert/strict";
import type test from "node:test";
import { setImmediate, setTimeout, clearTimeout } from "node:timers";
import { APIError, setExpectedSession } from "../../src/api.ts";

export function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  void promise.catch(() => {});
  return { promise, resolve, reject };
}
export const flush = () =>
  new Promise<void>((resolve) => setImmediate(resolve));
export function observe<T>(pending: Promise<T>) {
  return pending.then(
    (value) => ({ state: "fulfilled" as const, value }),
    (reason: unknown) => ({ state: "rejected" as const, reason }),
  );
}
export async function bounded<T>(pending: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      pending,
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(Error("request did not settle after deadline/abort")),
          150,
        );
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}
export function unknown(result: Awaited<ReturnType<typeof observe>>) {
  assert.equal(result.state, "rejected");
  if (result.state !== "rejected") throw Error("unreachable");
  assert.ok(result.reason instanceof APIError);
  assert.equal(result.reason.code, "connection_unknown");
}
export function clock(t: test.TestContext) {
  const saved = {
    date: Object.getOwnPropertyDescriptor(Date, "now")!,
    performance: Object.getOwnPropertyDescriptor(performance, "now"),
    set: globalThis.setTimeout,
    clear: globalThis.clearTimeout,
    fetch: globalThis.fetch,
  };
  let wall = 1_000_000,
    monotonic = 10_000,
    next = 0,
    clears = 0;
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
  }) as unknown as typeof globalThis.setTimeout;
  globalThis.clearTimeout = ((id: number) => {
    timers.delete(id);
    clears++;
  }) as unknown as typeof globalThis.clearTimeout;
  t.after(() => {
    Object.defineProperty(Date, "now", saved.date);
    if (saved.performance)
      Object.defineProperty(performance, "now", saved.performance);
    else Reflect.deleteProperty(performance, "now");
    globalThis.setTimeout = saved.set;
    globalThis.clearTimeout = saved.clear;
    globalThis.fetch = saved.fetch;
    setExpectedSession("");
  });
  return {
    move(w: number, m: number) {
      wall += w;
      monotonic += m;
    },
    fire(id = [...timers.keys()][0]!) {
      assert.ok(timers.has(id));
      timers.get(id)!();
    },
    get ids() {
      return [...timers.keys()];
    },
    get active() {
      return timers.size;
    },
    get clears() {
      return clears;
    },
  };
}
export function nativeBody(
  options: {
    text?: string;
    blocked?: boolean;
    status?: number;
    cancel?: () => void | Promise<void>;
  } = {},
) {
  const ready = deferred<ReadableStreamDefaultController<Uint8Array>>();
  const bytes = new TextEncoder().encode(options.text ?? '{"ok":true}');
  let pulls = 0,
    cancels = 0;
  const body = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        pulls++;
        if (options.blocked && pulls === 1) ready.resolve(controller);
        else if (pulls === 1) {
          controller.enqueue(bytes);
          controller.close();
        } else controller.close();
      },
      cancel() {
        cancels++;
        return options.cancel?.();
      },
    },
    { highWaterMark: 0 },
  );
  return {
    body,
    ready,
    bytes,
    response: new Response(body, { status: options.status ?? 200 }),
    get pulls() {
      return pulls;
    },
    get cancels() {
      return cancels;
    },
  };
}
