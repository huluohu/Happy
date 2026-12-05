/* eslint-disable @typescript-eslint/no-explicit-any -- Synthetic hostile fetch/readers, never real network. */
import test from "node:test";
import assert from "node:assert/strict";
import * as shared from "../src/api.ts";
import { createFileTransport } from "../src/file-browser-api.ts";
import {
  FileBrowserController,
  FILE_LIMITS,
  filePlanDigest,
  type FileRecovery,
} from "../src/file-browser-model.ts";
const { api, APIError, setExpectedSession } = shared;
const encoder = new TextEncoder();
const realFetch = globalThis.fetch;
const stageId = "s-" + "1".repeat(32);
const planId = "p-" + "2".repeat(32);
const coreId = "3".repeat(48);
const key = "k-" + "4".repeat(32);
const stage = {
  id: stageId,
  name: "synthetic.txt",
  bytes: 1,
  sha256: null,
  status: "reserved",
  expiresAt: "2099-01-01T00:00:00Z",
};
const snapshot = {
  schema: 1,
  storeId: "fs-" + "5".repeat(32),
  version: 0,
  blocked: false,
  observation: "current",
  items: [],
  stages: [],
  receipts: [],
  limits: FILE_LIMITS,
};
const response = (
  raw: string | Uint8Array = JSON.stringify(snapshot),
  status = 200,
  headers: Record<string, string> = {},
) =>
  new Response(raw, {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
const rejectCode = (pending: Promise<unknown>, code: string) =>
  assert.rejects(
    pending,
    (e: unknown) => e instanceof APIError && e.code === code,
  );
const flush = async () => {
  for (let i = 0; i < 15; i++) await Promise.resolve();
};
test.afterEach(() => {
  globalThis.fetch = realFetch;
  setExpectedSession("");
});

test("shared file JSON rejects raw duplicates, scalar errors, BOM and noncanonical numbers", async () => {
  for (const raw of [
    '{"cancelled":false,"cancelled":true}',
    '{"cancelled":true,"cance\\u006cled":true}',
    '\ufeff{"cancelled":true}',
    '{"n":-0}',
    '{"n":1.0}',
    '{"n":1e0}',
    '{"n":9007199254740992}',
    '{"n":NaN}',
    '{"n":01}',
    '{"text":"\\ud800"}',
    '{"cancelled":true}{}',
    new Uint8Array([123, 34, 120, 34, 58, 34, 0xc3, 0x28, 34, 125]),
  ]) {
    globalThis.fetch = async () => response(raw);
    await rejectCode(api("files/cancel", { planId }), "files_invalid");
  }
});

test("all exact control routes use their fixed method, request shape and success status", async () => {
  const routes: [string, unknown, number, unknown][] = [
    ["files", undefined, 200, snapshot],
    ["files/stages", { name: "synthetic.txt", bytes: 1 }, 201, stage],
    ["files/stages/read", { stageId }, 200, stage],
    ["files/stages/cancel", { stageId }, 200, { cancelled: true }],
    ["files/preview", { operation: "publish", version: 0, stageId }, 200, {}],
    ["files/cancel", { planId }, 200, { cancelled: true }],
    ["files/execute", { planId, key }, 200, {}],
    ["files/receipt", { planId }, 200, {}],
    ["files/initialize/preview", { version: 0 }, 200, {}],
    ["files/initialize/execute", { planId: coreId, key }, 200, {}],
    ["files/initialize/cancel", { planId: coreId }, 200, { cancelled: true }],
    ["files/initialize/receipt", { planId: coreId }, 200, {}],
  ];
  for (const [path, body, status, value] of routes) {
    let calls = 0;
    globalThis.fetch = async (url, init) => {
      calls++;
      assert.equal(url, "/api/" + path);
      assert.equal(init?.method, body === undefined ? "GET" : "POST");
      assert.equal(init?.credentials, "same-origin");
      assert.equal(init?.redirect, "error");
      assert.equal(
        init?.body,
        body === undefined ? undefined : JSON.stringify(body),
      );
      assert.equal(
        new Headers(init?.headers).get("Content-Type"),
        body === undefined ? null : "application/json",
      );
      return response(JSON.stringify(value), status);
    };
    assert.deepEqual(await api(path, body), value);
    assert.equal(calls, 1);
  }
});

test("noncanonical or binary file paths and method misuse never reach fetch or generic fallback", async () => {
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return response("{}");
  };
  for (const path of [
    "files/",
    "files?x=1",
    "files#x",
    "files/stages/",
    "files//cancel",
    "files/stages/body",
    "files/download",
    "files/unknown",
    "files%2fcancel",
    "%66iles/cancel",
    "Files/cancel",
    "x/../files/cancel",
    "files/../state",
    "/files/cancel",
    "/api/files/cancel",
    "files\\cancel",
    "files/cancel?x=1",
    "files/cancel#x",
    "files/initialize",
    "files/initialize/execute/",
  ])
    await assert.rejects(api(path, { planId }));
  await rejectCode(api("files", {}), "files_method");
  await rejectCode(api("files/cancel"), "files_method");
  await rejectCode(api("files/stages"), "files_method");
  assert.equal(calls, 0);
});

test("closed request grammar rejects extra fields, wrong IDs, unsafe and negative numbers before dispatch", async () => {
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return response("{}");
  };
  for (const [path, body] of [
    ["files/stages", { name: "synthetic.txt", bytes: 1, owner: "other" }],
    ["files/stages", { name: "synthetic.txt", bytes: -1 }],
    ["files/stages", { name: "synthetic.txt", bytes: NaN }],
    ["files/preview", { operation: "publish", version: -0, stageId }],
    ["files/preview", { operation: "publish", version: 1.5, stageId }],
    ["files/cancel", { planId: coreId }],
    ["files/execute", { planId, key, extra: true }],
    ["files/initialize/execute", { planId, key }],
  ] as [string, unknown][])
    await rejectCode(api(path, body), "files_invalid");
  assert.equal(calls, 0);
});

test("file request bytes are bounded at 4KiB before dispatch even with hostile toJSON", async () => {
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return response("{}");
  };
  const body = { toJSON: () => ({ name: "x".repeat(4096), bytes: 0 }) };
  await rejectCode(api("files/stages", body), "files_size");
  const cycle: any = {};
  cycle.self = cycle;
  await rejectCode(api("files/stages", cycle), "files_invalid");
  assert.equal(calls, 0);
});

test("2MiB success and 1KiB error caps count raw bytes including whitespace and multibyte UTF8", async () => {
  const base = '{"cancelled":true}';
  const exact = base + " ".repeat(2097152 - encoder.encode(base).length);
  for (const raw of [exact, '{"text":"' + "é".repeat(1048569) + '"}   ']) {
    assert.equal(encoder.encode(raw).length, 2097152);
    globalThis.fetch = async () => response(raw);
    await api("files/cancel", { planId });
  }
  globalThis.fetch = async () => response(exact + " ");
  await rejectCode(api("files/cancel", { planId }), "files_size");
  const error = '{"code":"files_conflict"}';
  globalThis.fetch = async () =>
    response(error + " ".repeat(1024 - error.length), 409);
  await rejectCode(api("files/cancel", { planId }), "files_conflict");
  globalThis.fetch = async () =>
    response(error + " ".repeat(1025 - error.length), 409);
  await rejectCode(api("files/cancel", { planId }), "files_size");
});

test("valid JSON streamed one byte at a time is parsed without Response.json", async () => {
  const raw = encoder.encode('{"cancelled":true}');
  let at = 0;
  globalThis.fetch = async () =>
    new Response(
      new ReadableStream({
        pull(c) {
          if (at === raw.length) c.close();
          else c.enqueue(raw.slice(at, ++at));
        },
      }),
      { headers: { "Content-Type": "application/json; charset=utf-8" } },
    );
  assert.deepEqual(await api("files/cancel", { planId }), { cancelled: true });
});

test("file success status, media, encoding and range are exact and invalid headers cancel body", async () => {
  for (const [status, headers] of [
    [201, {}],
    [202, {}],
    [206, {}],
    [200, { "Content-Type": "text/json" }],
    [200, { "Content-Type": "application/json; charset=latin1" }],
    [200, { "Content-Type": "application/json; charset=utf-8; extra=1" }],
    [200, { "Content-Encoding": "identity" }],
    [200, { "Content-Range": "bytes 0-1/2" }],
  ] as [number, Record<string, string>][]) {
    let cancelled = 0;
    globalThis.fetch = async () =>
      new Response(
        new ReadableStream({
          cancel() {
            cancelled++;
          },
        }),
        {
          status,
          headers: { "Content-Type": "application/json", ...headers },
        },
      );
    await rejectCode(api("files/cancel", { planId }), "files_invalid");
    assert.equal(cancelled, 1);
  }
  globalThis.fetch = async () => response(JSON.stringify(stage), 200);
  await rejectCode(
    api("files/stages", { name: "synthetic.txt", bytes: 1 }),
    "files_invalid",
  );
  globalThis.fetch = async () =>
    new Response(null, {
      status: 204,
      headers: { "Content-Type": "application/json" },
    });
  await rejectCode(api("files/cancel", { planId }), "files_invalid");
});

test("file errors require closed raw whitelist envelope and matching status, never imply non-admission", async () => {
  const codes: [string, number][] = [
    ["unauthorized", 401],
    ["origin_denied", 403],
    ["host_denied", 403],
    ["files_invalid", 400],
    ["files_forbidden", 403],
    ["files_not_found", 404],
    ["files_method", 405],
    ["files_conflict", 409],
    ["files_name_conflict", 409],
    ["files_expired", 409],
    ["files_size", 413],
    ["files_media", 415],
    ["files_range", 416],
    ["files_capacity", 429],
    ["files_busy", 429],
    ["files_storage_unavailable", 503],
    ["files_storage_uncertain", 503],
  ];
  let calls = 0;
  for (const [code, status] of codes) {
    globalThis.fetch = async () => {
      calls++;
      return response(JSON.stringify({ code }), status);
    };
    await rejectCode(api("files/execute", { planId, key }), code);
  }
  assert.equal(calls, codes.length);
  for (const raw of [
    '{"code":"files_busy","message":"private"}',
    '{"code":"request_failed"}',
    '{"code":"files_busy","code":"files_conflict"}',
    "null",
    "[]",
    '{"Code":"files_busy"}',
    '{"code":null}',
    "{}",
  ]) {
    globalThis.fetch = async () => response(raw, 429);
    await rejectCode(api("files/execute", { planId, key }), "files_invalid");
  }
  globalThis.fetch = async () => response('{"code":"files_busy"}', 400);
  await rejectCode(api("files/execute", { planId, key }), "files_invalid");
});

test("management header wrapper shares one tracked store and reads it fresh on every dispatch", async () => {
  assert.equal(typeof shared.managementHeaders, "function");
  const seen: string[] = [];
  globalThis.fetch = async (_url, init) => {
    seen.push(new Headers(init?.headers).get("X-Happy-Session") ?? "");
    return response();
  };
  const first = "a".repeat(64),
    second = "b".repeat(64);
  setExpectedSession(first);
  assert.deepEqual(shared.managementHeaders(), { "X-Happy-Session": first });
  shared.managementHeaders()["X-Happy-Session"] = "mutated";
  await api("files");
  setExpectedSession(second);
  await api("files");
  assert.deepEqual(shared.managementHeaders("login"), {});
  assert.deepEqual(shared.managementHeaders("logout"), {});
  assert.deepEqual(shared.managementHeaders("auth/mode"), {});
  setExpectedSession("");
  await api("files");
  assert.deepEqual(seen, [first, second, ""]);
});

test("file cancellation rejects ignored fetch promptly and cancels a late response without retry", async () => {
  let finish!: (r: Response) => void,
    calls = 0,
    cancelled = 0;
  globalThis.fetch = () => {
    calls++;
    return new Promise((resolve) => {
      finish = resolve;
    });
  };
  const external = new AbortController();
  const pending = api("files", undefined, external.signal);
  const rejected = rejectCode(pending, "connection_unknown");
  await flush();
  external.abort();
  await rejected;
  finish(
    new Response(
      new ReadableStream({
        cancel() {
          cancelled++;
        },
      }),
      { headers: { "Content-Type": "application/json" } },
    ),
  );
  await flush();
  assert.equal(cancelled, 1);
  assert.equal(calls, 1);
});

test("file eight-second bound includes ignored fetch and is not reset by response progress", async (t) => {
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
      { headers: { "Content-Type": "application/json" } },
    );
  };
  const pending = api("files");
  const rejected = rejectCode(pending, "connection_unknown");
  await flush();
  t.mock.timers.tick(7999);
  await flush();
  assert.equal(cancelled, 0);
  t.mock.timers.tick(1);
  await rejected;
  assert.equal(cancelled, 1);
  assert.equal(calls, 1);
  globalThis.fetch = () => new Promise(() => {});
  const fetchPending = api("files");
  const fetchRejected = rejectCode(fetchPending, "connection_unknown");
  t.mock.timers.tick(8000);
  await fetchRejected;
});

function hostileResponse(
  read: () => Promise<any>,
  onCancel: () => void,
  onRelease: () => void,
  headers = new Headers({ "Content-Type": "application/json" }),
): Response {
  return {
    status: 200,
    ok: true,
    redirected: false,
    headers,
    body: {
      locked: true,
      getReader: () => ({
        read,
        cancel: () => {
          onCancel();
          return new Promise(() => {});
        },
        releaseLock: onRelease,
      }),
    },
  } as any;
}
test("ignored body read and nonsettling cancel release promptly on caller abort and oversize", async () => {
  for (const oversize of [false, true]) {
    let cancelled = 0,
      released = 0;
    globalThis.fetch = async () =>
      hostileResponse(
        () =>
          oversize
            ? Promise.resolve({ done: false, value: new Uint8Array(2097153) })
            : new Promise(() => {}),
        () => {
          cancelled++;
        },
        () => {
          released++;
        },
      );
    const external = new AbortController();
    const pending = api("files", undefined, external.signal);
    const rejected = rejectCode(
      pending,
      oversize ? "files_size" : "connection_unknown",
    );
    await flush();
    if (!oversize) external.abort();
    await rejected;
    assert.ok(cancelled >= 1);
    assert.equal(released, 1);
  }
});

test("abort during response header access cancels held body and does not acquire reader", async () => {
  const external = new AbortController();
  let cancelled = 0,
    reads = 0;
  const h = new Headers({ "Content-Type": "application/json" });
  const get = h.get.bind(h);
  h.get = (name) => {
    external.abort();
    return get(name);
  };
  globalThis.fetch = async () =>
    ({
      status: 200,
      ok: true,
      redirected: false,
      headers: h,
      body: {
        locked: false,
        cancel: async () => {
          cancelled++;
        },
        getReader: () => {
          reads++;
          throw Error("must not read");
        },
      },
    }) as any;
  await rejectCode(
    api("files", undefined, external.signal),
    "connection_unknown",
  );
  assert.equal(reads, 0);
  assert.ok(cancelled >= 1);
});

test("pre-abort refuses dispatch, and all file settlements remove external listeners and clear deadline", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  for (const mode of ["preabort", "success", "invalid", "error", "network"]) {
    const external = new AbortController();
    let adds = 0,
      removes = 0,
      calls = 0,
      aborts = 0;
    const add = external.signal.addEventListener.bind(external.signal),
      remove = external.signal.removeEventListener.bind(external.signal);
    external.signal.addEventListener = (
      ...args: Parameters<AbortSignal["addEventListener"]>
    ) => {
      adds++;
      return add(...args);
    };
    external.signal.removeEventListener = (
      ...args: Parameters<AbortSignal["removeEventListener"]>
    ) => {
      removes++;
      return remove(...args);
    };
    globalThis.fetch = async (_url, init) => {
      calls++;
      init!.signal!.addEventListener("abort", () => {
        aborts++;
      });
      if (mode === "network") throw Error("synthetic disconnect");
      return response(
        mode === "invalid"
          ? "{"
          : mode === "error"
            ? '{"code":"files_busy"}'
            : JSON.stringify(snapshot),
        mode === "error" ? 429 : 200,
      );
    };
    if (mode === "preabort") external.abort();
    const pending = api("files", undefined, external.signal);
    if (mode === "success") await pending;
    else await assert.rejects(pending);
    assert.equal(calls, mode === "preabort" ? 0 : 1);
    assert.equal(adds, removes);
    const before = aborts;
    t.mock.timers.tick(8000);
    external.abort();
    assert.equal(aborts, before);
  }
});

test("shared API integration preserves controller closed-record validation and canonical header source", async () => {
  const transport = createFileTransport(
    <T>(path: string, body?: unknown, signal?: AbortSignal) => {
      if (!path.startsWith("/api/")) throw Error("files_invalid");
      return api<T>(path.slice(5), body, signal);
    },
    shared.managementHeaders,
  );
  await assert.rejects(async () => transport.json("files"), /files_invalid/);
  await assert.rejects(
    async () => transport.json("/wrong/files"),
    /files_invalid/,
  );
  const controller = new FileBrowserController(transport, () => {});
  controller.setAuthority("synthetic-session", 1);
  controller.configure(true, true, false);
  globalThis.fetch = async () => response();
  await controller.load();
  assert.equal(controller.error, "");
  assert.equal(controller.snapshot?.storeId, snapshot.storeId);
  globalThis.fetch = async () =>
    response(JSON.stringify({ ...snapshot, extra: "not allowed" }));
  await controller.load();
  assert.equal(controller.error, "files_invalid");
});

test("generic API and representative WoL proof retain their previous parsing and auth headers", async () => {
  setExpectedSession("a".repeat(64));
  globalThis.fetch = async (url, init) => {
    const h = new Headers(init?.headers);
    assert.equal(
      h.get("X-Happy-Session"),
      url === "/api/login" ? null : "a".repeat(64),
    );
    return new Response('{"generic":true}');
  };
  assert.deepEqual(await api("state"), { generic: true });
  assert.deepEqual(await api("login", { username: "synthetic" }), {
    generic: true,
  });
  globalThis.fetch = async () => response('{"job":1,"job":2}');
  await rejectCode(
    api("state", undefined, undefined, "wol-state"),
    "wol_receipt_invalid",
  );
  globalThis.fetch = async () => response("{}");
  assert.deepEqual(await api("state", undefined, undefined, "wol-state"), {});
});

test("file refusal covers URL-stripped controls and unsupported suffixes without canonicalizing into dispatch", async () => {
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return response();
  };
  for (const path of [
    "files ",
    "files;other",
    "files\t",
    "fi\nles",
    "\tfiles",
    "%46iles",
    "%2ffiles",
    "files%252fcancel",
  ]) {
    await rejectCode(api(path), "files_invalid");
  }
  assert.equal(calls, 0);
});

test("request 4096-byte boundary is grammar-checked while 4097 bytes is rejected by size", async () => {
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return response();
  };
  // There is no valid v1 request near this cap: names have a separate 240-byte
  // limit. Distinct grammar/size errors prove the exact raw transport boundary.
  for (const size of [4096, 4097]) {
    const body = { name: "x".repeat(size - 21), bytes: 0 };
    assert.equal(encoder.encode(JSON.stringify(body)).length, size);
    await rejectCode(
      api("files/stages", body),
      size === 4096 ? "files_invalid" : "files_size",
    );
  }
  assert.equal(calls, 0);
});

test("file POST snapshots caller body but reads session at actual dispatch after validation", async () => {
  const first = "a".repeat(64),
    second = "b".repeat(64);
  const body = { name: "original.txt", bytes: 1 };
  setExpectedSession(first);
  let calls = 0;
  globalThis.fetch = async (_url, init) => {
    calls++;
    assert.equal(new Headers(init?.headers).get("X-Happy-Session"), second);
    assert.equal(init?.body, '{"name":"original.txt","bytes":1}');
    return response(JSON.stringify(stage), 201);
  };
  const pending = api("files/stages", body);
  body.name = "later.txt";
  setExpectedSession(second);
  await pending;
  assert.equal(calls, 1);
});

test("an absolute eight-second deadline survives partial response progress and an ignored read", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let next!: (r: any) => void,
    cancelled = 0,
    released = 0,
    reads = 0;
  globalThis.fetch = async () =>
    hostileResponse(
      () => {
        reads++;
        return new Promise((resolve) => {
          next = resolve;
        });
      },
      () => {
        cancelled++;
      },
      () => {
        released++;
      },
    );
  const pending = api("files");
  const rejected = rejectCode(pending, "connection_unknown");
  await flush();
  t.mock.timers.tick(4000);
  next({ done: false, value: encoder.encode("{") });
  await flush();
  assert.equal(reads, 2);
  t.mock.timers.tick(3999);
  await flush();
  assert.equal(cancelled, 0);
  t.mock.timers.tick(1);
  await rejected;
  assert.equal(cancelled, 1);
  assert.equal(released, 1);
  // Rejected/late operations remain consumed after request settlement.
  next({ done: false, value: encoder.encode("ignored") });
  await flush();
});

test("malformed body, reader failure, missing body, redirect and invalid error headers clean up without retry", async () => {
  for (const mode of [
    "raw",
    "read",
    "empty",
    "missing",
    "redirect",
    "error-media",
    "error-encoding",
    "error-range",
  ]) {
    let cancelled = 0,
      released = 0,
      calls = 0;
    globalThis.fetch = async () => {
      calls++;
      if (mode === "empty") return response("");
      if (mode === "missing")
        return new Response(null, {
          headers: { "Content-Type": "application/json" },
        });
      if (mode === "raw" || mode === "read") {
        let read = false;
        return hostileResponse(
          async () => {
            if (mode === "read") throw Error("synthetic read failure");
            if (read) return { done: true };
            read = true;
            return { done: false, value: encoder.encode("{") };
          },
          () => {
            cancelled++;
          },
          () => {
            released++;
          },
        );
      }
      const r = new Response(
        new ReadableStream({
          cancel() {
            cancelled++;
          },
        }),
        {
          status: mode === "redirect" ? 200 : 429,
          headers: {
            "Content-Type":
              mode === "error-media" ? "text/plain" : "application/json",
            ...(mode === "error-encoding"
              ? { "Content-Encoding": "gzip" }
              : {}),
            ...(mode === "error-range"
              ? { "Content-Range": "bytes 0-1/2" }
              : {}),
          },
        },
      );
      if (mode === "redirect")
        Object.defineProperty(r, "redirected", { value: true });
      return r;
    };
    await rejectCode(
      api("files"),
      mode === "read" ? "connection_unknown" : "files_invalid",
    );
    assert.equal(calls, 1);
    if (mode !== "empty" && mode !== "missing") assert.equal(cancelled, 1);
    if (mode === "read" || mode === "raw") assert.equal(released, 1);
  }
});

test("successful file response releases reader and a late rejected fetch stays handled after abort", async () => {
  let released = 0,
    cancelled = 0,
    read = false;
  globalThis.fetch = async () =>
    hostileResponse(
      async () => {
        if (read) return { done: true };
        read = true;
        return { done: false, value: encoder.encode('{"cancelled":true}') };
      },
      () => {
        cancelled++;
      },
      () => {
        released++;
      },
    );
  await api("files/cancel", { planId });
  assert.equal(released, 1);
  assert.equal(cancelled, 0);
  let fail!: (e: Error) => void;
  globalThis.fetch = () =>
    new Promise((_resolve, reject) => {
      fail = reject;
    });
  const external = new AbortController();
  const pending = api("files", undefined, external.signal);
  const rejected = rejectCode(pending, "connection_unknown");
  external.abort();
  await rejected;
  fail(Error("synthetic late fetch failure"));
  await flush();
});

test("many empty and tiny chunks keep cancellation Promise registrations bounded", async (t) => {
  const originalThen = Promise.prototype.then;
  const registrations = new WeakMap<Promise<unknown>, number>();
  let maximum = 0;
  // Observe api's actual Promise subscriptions, without replacing parsing or
  // racing. Reusing one pending cancellation Promise once per chunk leaks its
  // reactions even when the accumulation buffer has a fixed byte cap.
  Promise.prototype.then = function (...args) {
    const count = (registrations.get(this) ?? 0) + 1;
    registrations.set(this, count);
    maximum = Math.max(maximum, count);
    return originalThen.apply(this, args);
  };
  try {
    for (const tiny of [false, true]) {
      let chunks = 0,
        cancelled = 0,
        released = 0;
      globalThis.fetch = async () =>
        hostileResponse(
          async () => {
            if (chunks++ < 12000)
              return {
                done: false,
                value: tiny ? encoder.encode(" ") : new Uint8Array(0),
              };
            if (chunks === 12001)
              return { done: false, value: encoder.encode("{") };
            if (chunks === 12002)
              return { done: false, value: encoder.encode("}") };
            return { done: true };
          },
          () => {
            cancelled++;
          },
          () => {
            released++;
          },
        );
      assert.deepEqual(await api("files"), {});
      assert.equal(chunks, 12003);
      assert.equal(cancelled, 0);
      assert.equal(released, 1);
      assert.ok(
        maximum <= 4,
        `one Promise accumulated ${maximum} registrations across completed chunk reads`,
      );
    }
    t.diagnostic(`maximum registrations on one Promise: ${maximum}`);
  } finally {
    Promise.prototype.then = originalThen;
  }
});

test("shared production API explicitly accepts exact v2 rename before and after serialization", async () => {
  const body = {
    operation: "rename",
    version: 0,
    fileId: "f-" + "1".repeat(32),
    revision: 1,
    name: "renamed.txt",
  };
  let calls = 0;
  globalThis.fetch = async (_url, init) => {
    calls++;
    assert.deepEqual(JSON.parse(String(init?.body)), body);
    return response("{}");
  };
  await api("files/preview", body);
  const disguised = { ...body, operation: "trash", toJSON: () => body };
  await rejectCode(api("files/preview", disguised), "files_invalid");
  await rejectCode(
    api("files/preview", { ...body, toJSON: () => ({ ...body, key }) }),
    "files_invalid",
  );
  assert.equal(calls, 1);
});

test("real shared transport and controller read schema1/schema2 and restore name-free rename recovery", async () => {
  const transport = createFileTransport(
    shared.fileManagementRequest,
    shared.managementHeaders,
  );
  const controller = new FileBrowserController(transport, () => {});
  controller.setAuthority("synthetic-session", 1);
  controller.configure(true, true, false);
  let current = { ...snapshot, schema: 1 };
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return response(JSON.stringify(current));
  };
  try {
    await controller.load();
    assert.deepEqual(controller.snapshot, current);
    current = { ...current, schema: 2 };
    await controller.load();
    assert.deepEqual(controller.snapshot, current);
    assert.equal(controller.error, "");
    const recovery: FileRecovery = {
      kind: "mutation",
      storeId: snapshot.storeId,
      planId,
      operation: "rename",
      planDigest: "a".repeat(64),
      fileId: "f-" + "1".repeat(32),
      baseVersion: 0,
      expectedRevision: 2,
      bytes: 1,
      sha256: "b".repeat(64),
    };
    controller.restoreRecovery(recovery);
    assert.deepEqual(controller.recovery, recovery);
    assert.equal(controller.unknown, true);
    assert.equal(controller.plan, null);
    assert.equal(controller.renameDraft, null);
    await controller.approve();
    assert.equal(calls, 2, "recovery never recreates execute authority");
  } finally {
    controller.dispose();
  }
});

test("rename through actual shared API rejects duplicate raw keys, unknown keys and oversized responses", async () => {
  const transport = createFileTransport(
    shared.fileManagementRequest,
    shared.managementHeaders,
  );
  const controller = new FileBrowserController(transport, () => {});
  controller.setAuthority("synthetic-session", 1);
  controller.configure(true, true, false);
  const before = {
    id: "f-" + "6".repeat(32),
    name: "original.txt",
    bytes: 1,
    sha256: "b".repeat(64),
    revision: 1,
    trashed: false,
  };
  const p = {
    id: planId,
    operation: "rename" as const,
    storeId: snapshot.storeId,
    identityVersion: 1,
    version: 0,
    before,
    after: { ...before, name: "renamed.txt", revision: 2 },
    stageId: null,
    expiresAt: new Date(Date.now() + 90000).toISOString(),
    digest: "",
  };
  p.digest = await filePlanDigest(p, 2);
  const raw = JSON.stringify(p);
  let reply = raw;
  let calls = 0;
  globalThis.fetch = async (url) => {
    calls++;
    return response(
      url === "/api/files"
        ? JSON.stringify({ ...snapshot, schema: 2, items: [before] })
        : reply,
    );
  };
  try {
    await controller.load();
    controller.startRename(before);
    controller.setRenameName("renamed.txt");
    for (const [value, code] of [
      [
        raw.replace(
          '"operation":"rename"',
          '"operation":"rename","operation":"rename"',
        ),
        "files_invalid",
      ],
      [JSON.stringify({ ...p, key }), "files_invalid"],
      [raw + " ".repeat(2097152), "files_size"],
    ]) {
      reply = value!;
      await controller.previewRename();
      assert.equal(controller.error, code);
      assert.equal(controller.plan, null);
      assert.equal(controller.renameDraft?.name, "renamed.txt");
    }
    reply = raw;
    await controller.previewRename();
    assert.deepEqual(controller.plan, p);
    assert.equal(calls, 5);
  } finally {
    controller.dispose();
  }
});
