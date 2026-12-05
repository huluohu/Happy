/* eslint-disable @typescript-eslint/no-explicit-any -- Malformed server DTO fixtures intentionally violate production types. */
import test from "node:test";
import assert from "node:assert/strict";
import { APIError, setExpectedSession } from "../src/api.ts";
import { clock, deferred, bounded, flush } from "./helpers/json-deadline.ts";
const module = await import("../src/service-config-export-api.ts").catch(
  () => null,
);
const encode = (s: string) => new TextEncoder().encode(s);
function document(names = ["alpha"], version = 7) {
  return {
    format: "happy-authorized-service-config",
    formatVersion: 1,
    generatedAt: "2026-11-16T12:00:00Z",
    version,
    names,
    services: names.map((name) => ({
      name,
      listen: "127.0.0.1:80",
      target: "",
      enabled: false,
    })),
    purpose: "review-and-migration-preparation",
    restorable: false,
    dependenciesIncluded: false,
  };
}
function response(
  bytes: Uint8Array,
  patch: Record<string, string> = {},
  status = 200,
) {
  return new Response(bytes, {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Content-Disposition": 'attachment; filename="happy-services-v7.json"',
      "Content-Length": String(bytes.length),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...patch,
    },
  });
}
const failed = (error: unknown) => error instanceof APIError;
test("configuration export transport exists", () => assert.ok(module));
test("frozen sorted request, exact JSON bytes and preview use shared session", async (t) => {
  assert.ok(module);
  clock(t);
  setExpectedSession("a".repeat(64));
  const doc = document(["alpha", "beta"]);
  Object.assign(doc.services[0]!, {
    httpText: { version: "v1", status: 200, body: "<script>終😀\u202e\u0001" },
  });
  const raw = JSON.stringify(doc) + "\n",
    bytes = encode(raw);
  globalThis.fetch = async (url, init) => {
    assert.equal(url, "/api/services/export");
    assert.equal(init?.method, "POST");
    assert.equal(init?.credentials, "same-origin");
    assert.equal(init?.redirect, "error");
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Session"),
      "a".repeat(64),
    );
    assert.deepEqual(JSON.parse(String(init?.body)), {
      version: 7,
      names: ["alpha", "beta"],
    });
    return response(bytes);
  };
  const names = ["beta", "alpha"];
  const result = await module.exportServiceConfiguration({ version: 7, names });
  assert.deepEqual(names, ["beta", "alpha"]);
  assert.ok(Object.isFrozen(result));
  assert.equal(result.text, raw);
  assert.equal(await result.blob.text(), raw);
  assert.deepEqual(new Uint8Array(await result.blob.arrayBuffer()), bytes);
  assert.equal(result.bytes, bytes.length);
  assert.equal(result.filename, "happy-services-v7.json");
});
test("strict envelope, order, full nested types and unknown keys fail completely", async (t) => {
  assert.ok(module);
  clock(t);
  const cases: ((d: ReturnType<typeof document>) => void)[] = [
    (d) => Object.assign(d, { future: true }),
    (d) => {
      delete (d as Partial<typeof d>).restorable;
    },
    (d) => {
      d.restorable = true;
    },
    (d) => {
      d.dependenciesIncluded = true;
    },
    (d) => {
      d.formatVersion = 2;
    },
    (d) => {
      d.version = 8;
    },
    (d) => {
      d.generatedAt = "2026-02-30T12:00:00Z";
    },
    (d) => {
      d.generatedAt = "2026-11-16T12:00:00+00:00";
    },
    (d) => {
      d.names = ["beta"];
    },
    (d) => {
      d.services = [];
    },
    (d) => Object.assign(d.services[0]!, { kind: "ddns" }),
    (d) => Object.assign(d.services[0]!, { tcpIdleSeconds: 1.5 }),
    (d) =>
      Object.assign(d.services[0]!, {
        tcpIdleSeconds: Number.MAX_SAFE_INTEGER + 1,
      }),
    (d) => Object.assign(d.services[0]!, { enabled: 1 }),
    (d) => Object.assign(d.services[0]!, { unknown: "private" }),
    (d) =>
      Object.assign(d.services[0]!, {
        network: {
          mode: "public",
          sourceCIDRs: [],
          targetCIDR: "",
          private: "no",
        },
      }),
    (d) =>
      Object.assign(d.services[0]!, {
        backendPool: {
          mode: "round_robin",
          healthPath: "/",
          intervalSeconds: 10,
          timeoutMillis: 100,
          targets: [
            { target: "x", backendDNS: { resolver: "x", addresses: [1] } },
          ],
        },
      }),
    (d) =>
      Object.assign(d.services[0]!, {
        httpAuth: { version: "v1", mode: "basic", verifier: "no" },
      }),
    (d) =>
      Object.assign(d.services[0]!, {
        httpText: { version: "v1", status: 200, body: null },
      }),
  ];
  for (const mutate of cases) {
    const d = document();
    mutate(d);
    globalThis.fetch = async () => response(encode(JSON.stringify(d)));
    await assert.rejects(
      module.exportServiceConfiguration({ version: 7, names: ["alpha"] }),
      failed,
    );
  }
});
test("every nested frozen DTO accepts exact scalar types and rejects new fields", async (t) => {
  assert.ok(module);
  clock(t);
  const nested = {
    network: {
      mode: "public",
      sourceCIDRs: null,
      targetCIDR: "",
      targetIPv6CIDR: "::/0",
      httpAuthority: "host",
    },
    httpAuth: { version: "v1", mode: "basic", excludedPaths: ["/"] },
    staticPolicy: {
      version: "v1",
      indexFiles: ["index.html"],
      notFoundFile: "404.html",
      spaFallback: "index.html",
      directoryListing: true,
      cacheMode: "no-store",
    },
    backendDNS: {
      family: "auto",
      preferIPv6: true,
      resolver: "127.0.0.1:53",
      addresses: null,
      cnameChain: ["host"],
    },
    backendPool: {
      mode: "round-robin",
      healthPath: "/",
      intervalSeconds: 2,
      timeoutMillis: 100,
      targets: [
        {
          target: "host:80",
          tlsServerName: "host",
          backendDNS: { resolver: "x", addresses: [] },
        },
      ],
    },
    httpPlaintext: { mode: "allow", query: "drop" },
    httpCORS: {
      origins: null,
      methods: [],
      requestHeaders: ["x"],
      exposeHeaders: ["x"],
    },
    httpResponseHeaders: [{ name: "X-Example", value: "終\u202e" }],
    httpText: { version: "v1", status: 200, body: "<b>text</b>" },
    httpTransfer: {
      version: "v1",
      totalSeconds: 1,
      uploadSeconds: 2,
      responseHeaderSeconds: 3,
    },
  };
  const d = document();
  Object.assign(d.services[0]!, nested);
  globalThis.fetch = async () => response(encode(JSON.stringify(d)));
  await module.exportServiceConfiguration({ version: 7, names: ["alpha"] });
  for (const [key, value] of Object.entries(nested)) {
    for (const field of Object.keys(Array.isArray(value) ? value[0]! : value)) {
      const bad = structuredClone(d),
        item = (bad.services[0] as unknown as Record<string, any>)[key];
      (Array.isArray(item) ? item[0] : item)[field] = {};
      globalThis.fetch = async () => response(encode(JSON.stringify(bad)));
      await assert.rejects(
        module.exportServiceConfiguration({ version: 7, names: ["alpha"] }),
        failed,
        key + "." + field,
      );
    }
    const bad = structuredClone(d),
      item = (bad.services[0] as unknown as Record<string, any>)[key];
    (Array.isArray(item) ? item[0] : item).futureSecret = "not approved";
    globalThis.fetch = async () => response(encode(JSON.stringify(bad)));
    await assert.rejects(
      module.exportServiceConfiguration({ version: 7, names: ["alpha"] }),
      failed,
    );
  }
});
test("strict attachment headers, length, UTF8 and complete JSON refuse artifacts", async (t) => {
  assert.ok(module);
  clock(t);
  const bytes = encode(JSON.stringify(document()));
  for (const make of [
    () => response(bytes, { "Content-Length": String(bytes.length + 1) }),
    () => response(bytes, { "Content-Length": String(bytes.length - 1) }),
    () => response(bytes, { "Content-Length": "01" }),
    () => response(bytes, { "Content-Type": "application/json" }),
    () =>
      response(bytes, {
        "Content-Disposition": 'attachment; filename="happy-services-v8.json"',
      }),
    () => response(bytes, { "Content-Range": "bytes 0-1/2" }),
    () => response(bytes, { "Content-Encoding": "gzip" }),
    () => response(bytes, { "Cache-Control": "public" }),
    () => response(bytes, { "X-Content-Type-Options": "" }),
    () => response(bytes, {}, 201),
    () => response(new Uint8Array([0xff])),
    () => response(encode(JSON.stringify(document()).slice(0, -1))),
    () => response(encode(JSON.stringify(document()) + "{}")),
  ]) {
    globalThis.fetch = async () => make();
    await assert.rejects(
      module.exportServiceConfiguration({ version: 7, names: ["alpha"] }),
      failed,
    );
  }
});
test("invalid request never fetches and safe error mapping never exposes raw server text", async (t) => {
  assert.ok(module);
  clock(t);
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return new Response('{"code":"private_failure"}', {
      status: 500,
      headers: { "Content-Type": "application/json" },
    });
  };
  for (const request of [
    { version: -1, names: ["alpha"] },
    { version: 1.5, names: ["alpha"] },
    { version: 7, names: [] },
    { version: 7, names: ["alpha", "alpha"] },
    { version: 7, names: ["../private"] },
    { version: 7, names: Array.from({ length: 129 }, (_, i) => `svc${i}`) },
  ])
    await assert.rejects(module.exportServiceConfiguration(request), failed);
  assert.equal(calls, 0);
  await assert.rejects(
    module.exportServiceConfiguration({ version: 7, names: ["alpha"] }),
    (e) => e instanceof APIError && e.code === "service_export_failed",
  );
  globalThis.fetch = async () =>
    new Response('{"code":"forbidden"}', {
      status: 403,
      headers: { "Content-Type": "application/json" },
    });
  await assert.rejects(
    module.exportServiceConfiguration({ version: 7, names: ["alpha"] }),
    (e) => e instanceof APIError && e.code === "forbidden",
  );
});
test("exact 8MiB succeeds and byte prefix splits do not replace UTF8", async (t) => {
  assert.ok(module);
  clock(t);
  const d = document();
  Object.assign(d.services[0]!, {
    httpText: { version: "v1", status: 200, body: "" },
  });
  const base = JSON.stringify(d);
  const raw = base + " ".repeat(8 * 1024 * 1024 - encode(base).length);
  globalThis.fetch = async () => response(encode(raw));
  const result = await module.exportServiceConfiguration({
    version: 7,
    names: ["alpha"],
  });
  assert.equal(result.bytes, 8388608);
  assert.ok(encode(result.preview).length <= 16384);
  globalThis.fetch = async () => response(encode(raw + " "));
  await assert.rejects(
    module.exportServiceConfiguration({ version: 7, names: ["alpha"] }),
    failed,
  );
  const long = JSON.stringify({
    ...d,
    services: [
      {
        ...d.services[0],
        httpText: {
          version: "v1",
          status: 200,
          body: "a".repeat(16383) + "😀終",
        },
      },
    ],
  });
  const bytes = encode(long);
  globalThis.fetch = async () =>
    new Response(
      new ReadableStream({
        start(c) {
          for (let i = 0; i < bytes.length; i += 37)
            c.enqueue(bytes.slice(i, i + 37));
          c.close();
        },
      }),
      { headers: response(bytes).headers },
    );
  const split = await module.exportServiceConfiguration({
    version: 7,
    names: ["alpha"],
  });
  assert.equal(await split.blob.text(), long);
  assert.ok(!split.preview.includes("�"));
  assert.ok(encode(split.preview).length <= 16384);
});
test("both clocks, stalled fetch/read and explicit abort settle without a late artifact", async (t) => {
  assert.ok(module);
  const time = clock(t);
  for (const advance of [() => time.move(8001, 0), () => time.move(0, 8001)]) {
    const late = deferred<Response>();
    globalThis.fetch = async () => late.promise;
    const pending = module.exportServiceConfiguration({
      version: 7,
      names: ["alpha"],
    });
    advance();
    late.resolve(response(encode(JSON.stringify(document()))));
    await assert.rejects(bounded(pending), failed);
  }
  let cancelled = 0;
  const bytes = encode(JSON.stringify(document()));
  globalThis.fetch = async () =>
    new Response(
      new ReadableStream({
        pull() {
          return new Promise(() => {});
        },
        cancel() {
          cancelled++;
        },
      }),
      { headers: response(bytes).headers },
    );
  const abort = new AbortController(),
    pending = module.exportServiceConfiguration(
      { version: 7, names: ["alpha"] },
      abort.signal,
    );
  await flush();
  abort.abort();
  await assert.rejects(bounded(pending), failed);
  assert.equal(cancelled, 1);
});
test("required fields retain false zero and nil while optional null is rejected", async (t) => {
  assert.ok(module);
  clock(t);
  const nested = {
    network: { mode: "", sourceCIDRs: null, targetCIDR: "" },
    backendDNS: { resolver: "", addresses: null },
    backendPool: {
      mode: "",
      healthPath: "",
      intervalSeconds: 0,
      timeoutMillis: 0,
      targets: null,
    },
    httpCORS: { origins: null, methods: null },
    httpText: { version: "", status: 0, body: "" },
    httpTransfer: {
      version: "",
      totalSeconds: 0,
      uploadSeconds: 0,
      responseHeaderSeconds: 0,
    },
    httpPlaintext: { mode: "", query: "" },
    httpAuth: { version: "", mode: "" },
    staticPolicy: { version: "", cacheMode: "" },
  };
  const d = document();
  Object.assign(d.services[0]!, nested);
  globalThis.fetch = async () => response(encode(JSON.stringify(d)));
  await module.exportServiceConfiguration({ version: 7, names: ["alpha"] });
  for (const [key, value] of Object.entries(nested))
    for (const field of Object.keys(value)) {
      const bad = structuredClone(d);
      delete (bad.services[0] as any)[key][field];
      globalThis.fetch = async () => response(encode(JSON.stringify(bad)));
      await assert.rejects(
        module.exportServiceConfiguration({ version: 7, names: ["alpha"] }),
        failed,
        key + "." + field,
      );
    }
  for (const [key, field] of [
    ["httpAuth", "excludedPaths"],
    ["staticPolicy", "indexFiles"],
    ["backendDNS", "cnameChain"],
    ["httpCORS", "requestHeaders"],
    ["httpCORS", "exposeHeaders"],
  ]) {
    const bad = structuredClone(d);
    (bad.services[0] as any)[key!][field!] = null;
    globalThis.fetch = async () => response(encode(JSON.stringify(bad)));
    await assert.rejects(
      module.exportServiceConfiguration({ version: 7, names: ["alpha"] }),
      failed,
    );
  }
});
test("timer deadlines settle hostile fetch and body even if cancellation never settles", async (t) => {
  assert.ok(module);
  const time = clock(t);
  globalThis.fetch = () => new Promise(() => {});
  const fetchPending = module.exportServiceConfiguration({
    version: 7,
    names: ["alpha"],
  });
  time.fire();
  await assert.rejects(bounded(fetchPending), failed);
  assert.equal(time.active, 0);
  let cancelled = 0;
  const bytes = encode(JSON.stringify(document()));
  globalThis.fetch = async () =>
    new Response(
      new ReadableStream({
        pull() {
          return new Promise(() => {});
        },
        cancel() {
          cancelled++;
          return new Promise(() => {});
        },
      }),
      { headers: response(bytes).headers },
    );
  const readPending = module.exportServiceConfiguration({
    version: 7,
    names: ["alpha"],
  });
  await flush();
  time.fire();
  await assert.rejects(bounded(readPending), failed);
  assert.equal(cancelled, 1);
  assert.equal(time.active, 0);
});
test("duplicate keys at envelope or nested levels are not a strict nine-key DTO", async (t) => {
  assert.ok(module);
  clock(t);
  for (const raw of [
    JSON.stringify(document()).replace(
      '"formatVersion":1',
      '"formatVersion":2,"formatVersion":1',
    ),
    JSON.stringify(document()).replace(
      '"enabled":false',
      '"enabled":true,"enabled":false',
    ),
  ]) {
    globalThis.fetch = async () => response(encode(raw));
    await assert.rejects(
      module.exportServiceConfiguration({ version: 7, names: ["alpha"] }),
      failed,
    );
  }
});
test("frozen actual Go projection renderer fixture passes unchanged including required nil/zero fields", async (t) => {
  assert.ok(module);
  clock(t);
  const { readFileSync } = await import("node:fs"),
    { createHash } = await import("node:crypto");
  const bytes = readFileSync(
    new URL(
      "./fixtures/service-config-projection.json.fixture",
      import.meta.url,
    ),
  );
  assert.equal(bytes.length, 5506);
  assert.equal(
    createHash("sha256").update(bytes).digest("hex"),
    "297b36217192bcd6ce90132a055106ac5ad706e070a68be0e651ee02ae342fa3",
  );
  globalThis.fetch = async () => response(bytes);
  const artifact = await module.exportServiceConfiguration({
    version: 7,
    names: ["beta", "alpha"],
  });
  assert.deepEqual(
    new Uint8Array(await artifact.blob.arrayBuffer()),
    new Uint8Array(bytes),
  );
  assert.equal(artifact.text, bytes.toString("utf8"));
});
test("control disclosure preview stays 16KiB after expansion without changing complete bytes", async (t) => {
  assert.ok(module);
  clock(t);
  const d = document();
  Object.assign(d.services[0]!, {
    httpText: {
      version: "v1",
      status: 200,
      body: "\u202e".repeat(7000) + "😀終",
    },
  });
  const raw = JSON.stringify(d),
    bytes = encode(raw);
  globalThis.fetch = async () => response(bytes);
  const artifact = await module.exportServiceConfiguration({
    version: 7,
    names: ["alpha"],
  });
  assert.ok(artifact.preview.includes("\\u202e"));
  assert.equal(artifact.preview.includes("\u202e"), false);
  assert.ok(encode(artifact.preview).length <= 16384);
  assert.ok(!artifact.preview.includes("�"));
  assert.equal(artifact.text, raw);
  assert.equal(await artifact.blob.text(), raw);
});
test("preview disclosure processing cannot publish after its dual-clock deadline", async (t) => {
  assert.ok(module);
  const time = clock(t),
    d = document();
  Object.assign(d.services[0]!, {
    httpText: { version: "v1", status: 200, body: "\u202e" },
  });
  const bytes = encode(JSON.stringify(d));
  globalThis.fetch = async () => response(bytes);
  const original = TextEncoder.prototype.encode;
  TextEncoder.prototype.encode = function (input?: string) {
    const bytes = original.call(this, input);
    if (input?.includes("\\u202e")) time.move(8001, 0);
    return bytes;
  };
  t.after(() => {
    TextEncoder.prototype.encode = original;
  });
  await assert.rejects(
    module.exportServiceConfiguration({ version: 7, names: ["alpha"] }),
    failed,
  );
});
test("raw numeric tokens cannot round or underflow into an accepted integer DTO", async (t) => {
  assert.ok(module);
  clock(t);
  const d = document();
  Object.assign(d.services[0]!, {
    httpText: { version: "v1", status: 200, body: "" },
  });
  const raw = JSON.stringify(d);
  // Deliberate raw JSON substitutions: JS numeric literals would round first
  // and would not reproduce F1 at the production transport boundary.
  const probes = [
    [
      "version rounds to request",
      '"version":7',
      '"version":7.0000000000000001',
    ],
    [
      "format version rounds to one",
      '"formatVersion":1',
      '"formatVersion":1.0000000000000001',
    ],
    [
      "nested status rounds to integer",
      '"status":200',
      '"status":200.00000000000000001',
    ],
    ["nested status underflows", '"status":200', '"status":1e-999'],
    ["negative underflow", '"status":200', '"status":-1e-999'],
    ["integral fraction", '"status":200', '"status":200.0'],
    ["integer exponent", '"status":200', '"status":2e2'],
    ["uppercase exponent", '"status":200', '"status":200E+0'],
    ["zero exponent", '"status":200', '"status":0e0'],
    ["negative zero", '"status":200', '"status":-0'],
    ["positive overflow", '"status":200', '"status":9007199254740992'],
    ["negative overflow", '"status":200', '"status":-9007199254740992'],
  ];
  for (const [label, source, replacement] of probes)
    await t.test(label!, async () => {
      const bytes = encode(raw.replace(source!, replacement!));
      globalThis.fetch = async () => response(bytes);
      await assert.rejects(
        module.exportServiceConfiguration({ version: 7, names: ["alpha"] }),
        failed,
      );
    });
});
test("canonical signed safe integers retain exact bytes without imposing new field ranges", async (t) => {
  assert.ok(module);
  clock(t);
  for (const token of [
    "-9007199254740991",
    "-1",
    "0",
    "1",
    "9007199254740991",
  ]) {
    const d = document();
    Object.assign(d.services[0]!, { tcpIdleSeconds: 0 });
    const raw = JSON.stringify(d).replace(
        '"tcpIdleSeconds":0',
        `"tcpIdleSeconds":${token}`,
      ),
      bytes = encode(raw);
    globalThis.fetch = async () => response(bytes);
    const artifact = await module.exportServiceConfiguration({
      version: 7,
      names: ["alpha"],
    });
    assert.equal(artifact.text, raw);
    assert.deepEqual(new Uint8Array(await artifact.blob.arrayBuffer()), bytes);
  }
  const max = Number.MAX_SAFE_INTEGER,
    raw = JSON.stringify(document(["alpha"], max)),
    bytes = encode(raw);
  globalThis.fetch = async () =>
    response(bytes, {
      "Content-Disposition": `attachment; filename="happy-services-v${max}.json"`,
    });
  assert.equal(
    (
      await module.exportServiceConfiguration({
        version: max,
        names: ["alpha"],
      })
    ).text,
    raw,
  );
});
test("numeric-looking configuration strings remain exact JSON bytes and data", async (t) => {
  assert.ok(module);
  clock(t);
  const value =
    '7.0000000000000001 1.0000000000000001 200.00000000000000001 1e-999 -1e-999 2e2 200E+0 -0 9007199254740992 "status":200.0 \\u0031e-999';
  const d = document();
  Object.assign(d.services[0]!, {
    httpText: { version: "v1", status: 200, body: value },
    httpResponseHeaders: [{ name: "X-Numeric", value }],
    target: "1e-999",
    listen: "-0",
  });
  const raw = JSON.stringify(d) + "\n",
    bytes = encode(raw);
  globalThis.fetch = async () => response(bytes);
  const artifact = await module.exportServiceConfiguration({
    version: 7,
    names: ["alpha"],
  });
  assert.equal(artifact.text, raw);
  assert.deepEqual(new Uint8Array(await artifact.blob.arrayBuffer()), bytes);
  assert.equal(JSON.parse(artifact.text).services[0].httpText.body, value);
});
