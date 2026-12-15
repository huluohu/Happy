// Real imported api(), fake fetch, native Response/ReadableStream. These are
// transport tests, not mounted Vue, browser scheduling or backend qualification.
import test from "node:test";
import assert from "node:assert/strict";
import { APIError, api, setExpectedSession } from "../src/api.ts";
import {
  bounded,
  clock,
  deferred,
  flush,
  nativeBody,
  observe,
  unknown,
} from "./helpers/json-deadline.ts";

for (const phase of ["headers", "body"] as const) {
  test(`ordinary ${phase} ignores abort: deadline independently settles and cleans up`, async (t) => {
    const time = clock(t),
      headers = deferred<Response>();
    const stream = nativeBody({
      blocked: phase === "body",
      cancel: () => new Promise(() => {}),
    });
    let sent!: AbortSignal;
    globalThis.fetch = (_input, init) => {
      sent = init!.signal!;
      return phase === "headers"
        ? headers.promise
        : Promise.resolve(stream.response);
    };
    const result = observe(
      api("execute", { planId: "original", key: "once", confirm: true }),
    );
    if (phase === "body") await bounded(stream.ready.promise);
    time.move(8000, 8000);
    time.fire();
    try {
      unknown(await bounded(result));
      assert.equal(sent.aborted, true);
      assert.equal(time.active, 0);
      headers.resolve(stream.response);
      await flush();
      assert.equal(stream.cancels, 1);
      assert.equal(stream.body.locked, false);
      if (phase === "headers") assert.equal(stream.pulls, 0);
    } finally {
      headers.resolve(stream.response);
      if (phase === "body" && stream.cancels === 0)
        (await stream.ready.promise).error(Error("test cleanup"));
      await flush();
    }
  });
}
const scenarios = [
  { name: "7999 ms control", wall: 7999, monotonic: 7999, expired: false },
  { name: "8000 ms boundary", wall: 8000, monotonic: 8000, expired: true },
  {
    name: "rollback at 7999 ms",
    wall: -60_000,
    monotonic: 7999,
    expired: false,
  },
  {
    name: "rollback at 8000 ms",
    wall: -60_000,
    monotonic: 8000,
    expired: true,
  },
  {
    name: "forward wall at 8000 ms",
    wall: 8000,
    monotonic: 7999,
    expired: true,
  },
];
for (const phase of ["headers", "body"] as const)
  for (const settlement of ["success", "business-error", "reject"] as const)
    for (const scenario of scenarios) {
      test(`ordinary ${phase} ${settlement}, delayed timer: ${scenario.name}`, async (t) => {
        const time = clock(t),
          headers = deferred<Response>();
        const stream = nativeBody({
          blocked: phase === "body",
          status: settlement === "business-error" ? 409 : 200,
          text:
            settlement === "business-error"
              ? '{"code":"conflict"}'
              : '{"ok":true}',
        });
        const synthetic = new APIError("conflict");
        globalThis.fetch = () =>
          phase === "headers"
            ? headers.promise
            : Promise.resolve(stream.response);
        const pending = observe(
          api("execute", { planId: "original", key: "once", confirm: true }),
        );
        const controller =
          phase === "body" ? await bounded(stream.ready.promise) : undefined;
        time.move(scenario.wall, scenario.monotonic); // Deliberately do not fire timer.
        if (phase === "headers") {
          if (settlement === "reject") headers.reject(synthetic);
          else headers.resolve(stream.response);
        } else if (settlement === "reject") controller!.error(synthetic);
        else controller!.enqueue(stream.bytes);
        const result = await bounded(pending);
        if (scenario.expired) unknown(result);
        else if (settlement === "success")
          assert.deepEqual(result, { state: "fulfilled", value: { ok: true } });
        else {
          assert.equal(result.state, "rejected");
          if (result.state !== "rejected") throw Error("unreachable");
          assert.ok(result.reason instanceof APIError);
          assert.equal(result.reason.code, "conflict");
        }
        if (
          phase === "headers" &&
          scenario.expired &&
          settlement !== "reject"
        ) {
          assert.equal(stream.pulls, 0);
          assert.equal(stream.cancels, 1);
        }
        if (phase === "body") assert.equal(stream.body.locked, false);
        assert.equal(time.active, 0);
        assert.equal(time.clears, 1);
      });
    }

test("ordinary native AbortError is already unknown and settles promptly", async (t) => {
  const time = clock(t);
  globalThis.fetch = (_input, init) =>
    new Promise((_resolve, reject) => {
      init!.signal!.addEventListener(
        "abort",
        () => reject(new DOMException("aborted", "AbortError")),
        { once: true },
      );
    });
  const pending = observe(api("state"));
  time.fire();
  unknown(await bounded(pending));
  assert.equal(time.active, 0);
});

for (const phase of ["before", "headers", "body"] as const)
  test(`ordinary external abort ${phase} does not wait for hostile transport`, async (t) => {
    const time = clock(t),
      outer = new AbortController(),
      headers = deferred<Response>();
    const stream = nativeBody({ blocked: phase === "body" });
    let calls = 0,
      adds = 0,
      removes = 0;
    const add = outer.signal.addEventListener.bind(outer.signal),
      remove = outer.signal.removeEventListener.bind(outer.signal);
    outer.signal.addEventListener = (
      ...args: Parameters<AbortSignal["addEventListener"]>
    ) => {
      adds++;
      add(...args);
    };
    outer.signal.removeEventListener = (
      ...args: Parameters<AbortSignal["removeEventListener"]>
    ) => {
      removes++;
      remove(...args);
    };
    globalThis.fetch = () => {
      calls++;
      return phase === "body"
        ? Promise.resolve(stream.response)
        : headers.promise;
    };
    if (phase === "before") outer.abort();
    const result = observe(api("preview", { name: "route" }, outer.signal));
    if (phase === "body") await bounded(stream.ready.promise);
    outer.abort();
    try {
      unknown(await bounded(result));
      assert.equal(calls, phase === "before" ? 0 : 1);
      assert.equal(adds, removes);
      assert.equal(time.active, 0);
      if (phase === "body") {
        assert.equal(stream.cancels, 1);
        assert.equal(stream.body.locked, false);
      }
    } finally {
      headers.resolve(stream.response);
      if (phase === "body" && stream.cancels === 0)
        (await stream.ready.promise).error(Error("test cleanup"));
      await flush();
    }
  });

test("ordinary requests isolate timers, cancellation, headers and synchronous body snapshots", async (t) => {
  const time = clock(t),
    a = deferred<Response>(),
    b = deferred<Response>(),
    outer = new AbortController();
  const calls: RequestInit[] = [];
  setExpectedSession("a".repeat(64));
  globalThis.fetch = (_input, init) => {
    calls.push(init!);
    return calls.length === 1 ? a.promise : b.promise;
  };
  const payload = { planId: "original", key: "once", confirm: true };
  const first = observe(api("execute", payload, outer.signal));
  payload.key = "changed";
  setExpectedSession("b".repeat(64));
  const second = observe(api("state"));
  assert.equal(
    calls[0]!.body,
    '{"planId":"original","key":"once","confirm":true}',
  );
  assert.equal(
    new Headers(calls[0]!.headers).get("X-Happy-Session"),
    "a".repeat(64),
  );
  assert.equal(
    new Headers(calls[1]!.headers).get("X-Happy-Session"),
    "b".repeat(64),
  );
  const ids = time.ids;
  outer.abort();
  try {
    unknown(await bounded(first));
    assert.deepEqual(time.ids, [ids[1]]);
    b.resolve(new Response('{"version":8}'));
    assert.deepEqual(await bounded(second), {
      state: "fulfilled",
      value: { version: 8 },
    });
    assert.equal(calls[1]!.signal!.aborted, false);
    assert.equal(time.active, 0);
    assert.equal(time.clears, 2);
  } finally {
    a.resolve(new Response("{}"));
    b.resolve(new Response("{}"));
    await flush();
  }
});

const jsonCases = [
  {
    name: "split BOM and multibyte UTF-8",
    parts: [
      new Uint8Array([239]),
      new Uint8Array([187, 191, 34, 230]),
      new Uint8Array([177, 137, 34]),
    ],
  },
  { name: "replacement UTF-8", parts: [new Uint8Array([34, 255, 34])] },
  { name: "duplicate keys", text: '{"value":1,"value":2}' },
  { name: "primitive", text: "42" },
  { name: "null", text: "null" },
  { name: "empty array", text: "[]" },
  { name: "invalid JSON", text: "{" },
  { name: "empty body", text: "" },
  {
    name: "oversize relative to file API cap",
    text: JSON.stringify("x".repeat(2_097_153)),
  },
];
for (const fixture of jsonCases)
  test(`ordinary JSON retains native decoding: ${fixture.name}`, async (t) => {
    const time = clock(t);
    const parts = fixture.parts ?? [new TextEncoder().encode(fixture.text)];
    const response = () =>
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            for (const part of parts) controller.enqueue(part);
            controller.close();
          },
        }),
        {
          headers: {
            "Content-Type": "text/plain",
            "Content-Encoding": "not-enforced-here",
            "Content-Range": "bytes 0-1/2",
          },
        },
      );
    const expected = await observe(response().json()); // Native compatibility oracle, not implementation helper.
    const actual = response();
    globalThis.fetch = async () => actual;
    const result = await bounded(observe(api("state")));
    if (expected.state === "fulfilled") assert.deepEqual(result, expected);
    else unknown(result);
    assert.equal(actual.body!.locked, false);
    assert.equal(time.active, 0);
  });
for (const fixture of [
  { status: 200, text: '{"ok":true}', code: "" },
  { status: 201, text: '{"ok":true}', code: "" },
  { status: 206, text: '{"ok":true}', code: "" },
  { status: 400, text: '{"code":"plan_expired"}', code: "plan_expired" },
  { status: 401, text: '{"code":"unauthorized"}', code: "unauthorized" },
  { status: 403, text: '{"code":"forbidden"}', code: "forbidden" },
  { status: 409, text: '{"code":"conflict"}', code: "conflict" },
  { status: 500, text: "{}", code: "request_failed" },
  { status: 500, text: "null", code: "connection_unknown" },
])
  test(`ordinary timely status ${fixture.status} retains ${fixture.code || "success"}`, async (t) => {
    const time = clock(t),
      response = new Response(fixture.text, { status: fixture.status });
    globalThis.fetch = async () => response;
    const result = await bounded(observe(api("execute", null)));
    if (!fixture.code)
      assert.deepEqual(result, { state: "fulfilled", value: { ok: true } });
    else {
      assert.equal(result.state, "rejected");
      if (result.state !== "rejected") throw Error("unreachable");
      assert.ok(result.reason instanceof APIError);
      assert.equal(result.reason.code, fixture.code);
    }
    assert.equal(response.body!.locked, false);
    assert.equal(time.active, 0);
  });
for (const mode of ["null", "used", "locked", "non-byte"] as const)
  test(`ordinary unusable ${mode} body remains unknown`, async (t) => {
    const time = clock(t);
    const response =
      mode === "null"
        ? new Response(null, { status: 204 })
        : mode === "non-byte"
          ? new Response(
              new ReadableStream({
                start(c) {
                  c.enqueue("not bytes");
                  c.close();
                },
              }),
            )
          : new Response("{}");
    const foreignReader =
      mode === "locked" ? response.body!.getReader() : undefined;
    if (mode === "used") await response.text();
    globalThis.fetch = async () => response;
    unknown(await bounded(observe(api("state"))));
    assert.equal(time.active, 0);
    if (foreignReader) {
      assert.equal(
        response.body!.locked,
        true,
        "cannot release a reader owned by another consumer",
      );
      foreignReader.releaseLock();
    }
  });
for (const cleanup of ["throw", "reject", "never"] as const)
  test(`ordinary cancellation cleanup ${cleanup} cannot replace or delay unknown`, async (t) => {
    const time = clock(t);
    const stream = nativeBody({
      blocked: true,
      cancel: () => {
        if (cleanup === "throw") throw Error("hostile cleanup");
        if (cleanup === "reject")
          return Promise.reject(Error("hostile cleanup"));
        return new Promise(() => {});
      },
    });
    globalThis.fetch = async () => stream.response;
    const pending = observe(api("state"));
    await bounded(stream.ready.promise);
    time.fire();
    unknown(await bounded(pending));
    await flush();
    assert.equal(stream.cancels, 1);
    assert.equal(stream.body.locked, false);
    assert.equal(time.active, 0);
  });
for (const outcome of ["abort", "expire", "throw-late"] as const)
  test(`ordinary ${outcome} during synchronous snapshot never dispatches`, async (t) => {
    const time = clock(t),
      outer = new AbortController();
    let calls = 0;
    globalThis.fetch = async () => {
      calls++;
      return new Response("{}");
    };
    const body = {
      toJSON() {
        if (outcome === "abort") outer.abort();
        else time.move(-60_000, 8000);
        if (outcome === "throw-late") throw new APIError("conflict");
        return { approved: true };
      },
    };
    unknown(await bounded(observe(api("execute", body, outer.signal))));
    assert.equal(calls, 0);
    assert.equal(time.active, 0);
  });
for (const path of [
  "state",
  "preview",
  "execute",
  "cancel",
  "login",
  "logout",
  "auth/mode",
])
  test(`ordinary ${path} retains request headers and releases listeners on success`, async (t) => {
    const time = clock(t),
      outer = new AbortController();
    setExpectedSession("c".repeat(64));
    const listeners = new Set<EventListenerOrEventListenerObject>();
    const add = outer.signal.addEventListener.bind(outer.signal),
      remove = outer.signal.removeEventListener.bind(outer.signal);
    outer.signal.addEventListener = (type, listener, options) => {
      if (type === "abort" && listener) listeners.add(listener);
      add(type, listener, options);
    };
    outer.signal.removeEventListener = (type, listener, options) => {
      if (type === "abort" && listener)
        assert.equal(listeners.delete(listener), true);
      remove(type, listener, options);
    };
    let sent!: RequestInit;
    globalThis.fetch = async (input, init) => {
      assert.equal(input, "/api/" + path);
      sent = init!;
      return path === "auth/mode"
        ? Response.json(
            { mode: "local-account" },
            { headers: { "Cache-Control": "no-store" } },
          )
        : new Response("{}");
    };
    const body = ["state", "auth/mode"].includes(path) ? undefined : null;
    await bounded(api(path, body, outer.signal));
    assert.equal(sent.method, body === undefined ? "GET" : "POST");
    assert.equal(sent.body, body === undefined ? undefined : "null");
    assert.equal(sent.credentials, "same-origin");
    if (path === "auth/mode") {
      assert.equal(sent.mode, "same-origin");
      assert.equal(sent.redirect, "error");
      assert.equal(sent.cache, "no-store");
    }
    assert.equal(
      new Headers(sent.headers).get("X-Happy-Session"),
      ["login", "logout", "auth/mode"].includes(path) ? null : "c".repeat(64),
    );
    assert.equal(listeners.size, 0);
    assert.equal(time.active, 0);
    outer.abort();
    assert.equal(
      sent.signal!.aborted,
      false,
      "settled success no longer follows external cancellation",
    );
  });

test("ordinary spontaneous timely fetch AbortError remains unknown", async (t) => {
  const time = clock(t);
  globalThis.fetch = async () => {
    throw new DOMException("aborted", "AbortError");
  };
  unknown(await bounded(observe(api("state"))));
  assert.equal(time.active, 0);
});

test("ordinary late fetch rejection after timeout is consumed without changing the result", async (t) => {
  const time = clock(t),
    headers = deferred<Response>();
  globalThis.fetch = () => headers.promise;
  const pending = observe(
    api("execute", { planId: "original", key: "once", confirm: true }),
  );
  time.fire();
  unknown(await bounded(pending));
  headers.reject(new APIError("conflict"));
  await flush();
  unknown(await pending);
  assert.equal(time.active, 0);
});
test("ordinary older timer cannot abort a newer request", async (t) => {
  const time = clock(t),
    firstHeaders = deferred<Response>(),
    secondHeaders = deferred<Response>();
  const calls: RequestInit[] = [];
  globalThis.fetch = (_input, init) => {
    calls.push(init!);
    return calls.length === 1 ? firstHeaders.promise : secondHeaders.promise;
  };
  const first = observe(api("state")),
    firstTimer = time.ids[0]!;
  time.move(4000, 4000);
  const second = observe(api("state"));
  time.move(4000, 4000);
  time.fire(firstTimer);
  unknown(await bounded(first));
  assert.equal(calls[1]!.signal!.aborted, false);
  assert.equal(time.active, 1);
  secondHeaders.resolve(new Response('{"version":9}'));
  assert.deepEqual(await bounded(second), {
    state: "fulfilled",
    value: { version: 9 },
  });
  firstHeaders.resolve(new Response('{"version":8}'));
  await flush();
  assert.equal(time.active, 0);
});
