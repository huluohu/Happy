import test from "node:test";
import assert from "node:assert/strict";
import type { Spec } from "../src/api.ts";
import {
  textDraft,
  replaceTextDraft,
  textBodyBytes,
  textErrorField,
  textPolicy,
  textBodyDisclosure,
  replaceTextBody,
} from "../src/http-text-model.ts";
import { isHTTPProxy, isHTTPTextAction } from "../src/service-http-model.ts";
import {
  serviceDraft,
  replaceServiceDraft,
  servicePayload,
} from "../src/service-payload.ts";
import {
  networkDraft,
  networkPolicy,
  networkValidation,
  loopbackEndpointsValid,
} from "../src/service-network-model.ts";
import { backendDNSError } from "../src/backend-dns-model.ts";
import { backendPoolError } from "../src/backend-pool-model.ts";
import { configurationEvidence } from "../src/certificate-model.ts";
const policy = (body = "", status = 200) => ({
  version: "constant-v1" as const,
  status,
  body,
});
const base = (): Spec => ({
  name: "text-fixture",
  kind: "http",
  httpAction: "text",
  listen: "127.0.0.1:18080",
  target: "hidden invalid target",
  enabled: false,
  httpText: policy(),
});
const wire = (s: Spec, d = textDraft()) =>
  JSON.parse(
    JSON.stringify(servicePayload(s, undefined, undefined, undefined, d)),
  );
test("exact allowed status strings never coerce or replace raw invalid values", () => {
  for (const status of [200, 400, 403, 404, 410, 429, 500, 502, 503, 504])
    assert.equal(
      textPolicy({ status: String(status), body: "" })?.status,
      status,
    );
  for (const status of [
    "",
    "0200",
    "200 ",
    " 200",
    "2e2",
    "200.0",
    "+200",
    "201",
    "599",
    "NaN",
  ]) {
    const d = { status, body: "" };
    assert.equal(textErrorField(d), "http-text-status");
    assert.equal(textPolicy(d), undefined);
    assert.equal(d.status, status);
  }
});
test("LF-only exact Unicode and literal tokens roundtrip; every forbidden control, bidi, CR and surrogate is refused", () => {
  for (const body of [
    "",
    "\t\n",
    "line\nline\n",
    "汉😀é",
    "${HOST} {{x}} {PATH} <script>&</script>",
    "\u200b\ufeff",
  ]) {
    const d = textDraft(policy(body));
    assert.equal(textErrorField(d), null);
    assert.equal(textPolicy(d)?.body, body);
    assert.equal(wire(base(), d).httpText.body, body);
  }
  for (const cp of [
    ...Array.from({ length: 32 }, (_, i) => i).filter(
      (i) => i !== 9 && i !== 10,
    ),
    ...Array.from({ length: 33 }, (_, i) => 127 + i),
    0x061c,
    0x200e,
    0x200f,
    ...Array.from({ length: 5 }, (_, i) => 0x202a + i),
    ...Array.from({ length: 4 }, (_, i) => 0x2066 + i),
    0xd800,
    0xdfff,
  ]) {
    const d = { status: "200", body: String.fromCharCode(cp) };
    assert.equal(textErrorField(d), "http-text-body");
    assert.equal(textPolicy(d), undefined);
    assert.throws(() => wire(base(), d), /http_text_policy_invalid/);
  }
  for (const body of ["a\rb", "a\r\nb"]) {
    const d = textDraft(policy(body));
    assert.equal(d.body, body);
    assert.equal(textErrorField(d), "http-text-body");
    assert.throws(() => wire(base(), d));
  }
});
test("UTF-8 bounds count exact accepted bytes without truncation", () => {
  for (const body of ["a".repeat(8192), "😀".repeat(2048), "é".repeat(4096)]) {
    assert.equal(textBodyBytes(body), 8192);
    assert.equal(textErrorField(textDraft(policy(body))), null);
  }
  for (const body of [
    "a".repeat(8193),
    "😀".repeat(2048) + "a",
    "é".repeat(4096) + "a",
  ]) {
    const d = textDraft(policy(body));
    assert.equal(textErrorField(d), "http-text-body");
    assert.equal(d.body, body);
  }
});
test("draft replacement and loaded/copy policies are detached; no missing action selects text", () => {
  const s = base();
  s.httpText = policy("fixture\n", 404);
  const d = serviceDraft(s);
  assert.notEqual(d.httpText, s.httpText);
  d.httpText!.status = 500;
  assert.equal(s.httpText.status, 404);
  const copy = serviceDraft(s, "copy");
  assert.equal(copy.enabled, false);
  assert.equal(copy.name, "");
  assert.notEqual(copy.httpText, s.httpText);
  const raw = textDraft(s.httpText);
  replaceTextDraft(raw);
  assert.deepEqual(raw, { status: "200", body: "" });
  replaceServiceDraft(d);
  assert.equal(d.httpText, undefined);
  const legacy = { ...s, httpAction: undefined };
  assert.equal(isHTTPProxy(legacy), true);
  assert.equal(isHTTPTextAction(legacy), false);
  assert.equal(wire(legacy).httpText, undefined);
  assert.equal(wire(legacy).httpAction, "proxy");
  const loaded = servicePayload(s);
  assert.deepEqual(loaded.httpText, s.httpText);
  assert.notEqual(loaded.httpText, s.httpText);
});
test("selected text emits only targetless common policy and public headers, dropping every hidden backend policy", () => {
  const s = serviceDraft({
    ...base(),
    httpText: policy("exact\n", 503),
    httpHost: "text.example:18080",
    httpPathPrefix: "/status",
    httpStripPrefix: true,
    httpPreserveHost: true,
    httpForwardHeaders: "socket-v1",
    upstreamScheme: "https",
    tlsRootPEM: "hidden",
    tlsServerName: "hidden",
    webSocket: true,
    webSocketMaxSeconds: 100,
    httpRedirectURL: "hidden",
    httpRedirectStatus: 302,
    httpRedirectQuery: "preserve",
    site: "hidden",
    siteDigest: "hidden",
    staticPolicy: { cacheMode: "no-store" },
    backendDNS: { resolver: "bad", addresses: [], family: "dual" },
    backendPool: {
      mode: "primary",
      healthPath: "bad",
      intervalSeconds: 0,
      timeoutMillis: 0,
      targets: [],
    },
    httpTransfer: {
      version: "bounded-v1",
      totalSeconds: 0,
      uploadSeconds: 0,
      responseHeaderSeconds: 0,
    },
    httpCORS: {
      version: "bounded-v1",
      origins: [],
      methods: [],
      requestHeaders: [],
    },
    httpAuth: {
      version: "rebuild-v1",
      mode: "session",
      excludedPaths: ["/public"],
    },
    frontendProtocol: "https",
    httpPlaintext: { mode: "deny", query: "preserve" },
    httpResponseHeaders: [{ name: "X-Public", value: "fixed" }],
  });
  const n = networkDraft({
    mode: "private-v1",
    sourceCIDRs: ["10.77.0.0/24"],
    targetCIDR: "bad",
    targetIPv6CIDR: "bad",
    httpAuthority: "10.77.0.2:18080",
  });
  const p = JSON.parse(
    JSON.stringify(
      servicePayload(s, n, undefined, undefined, textDraft(s.httpText)),
    ),
  );
  assert.deepEqual(p, {
    name: s.name,
    kind: "http",
    httpAction: "text",
    listen: s.listen,
    target: "",
    enabled: false,
    httpText: policy("exact\n", 503),
    httpHost: s.httpHost,
    httpPathPrefix: "/status",
    httpPreserveHost: false,
    httpForwardHeaders: "strip",
    httpStripPrefix: false,
    httpAuth: s.httpAuth,
    frontendProtocol: "https",
    httpPlaintext: { mode: "deny", query: "" },
    httpResponseHeaders: s.httpResponseHeaders,
    network: {
      mode: "private-v1",
      sourceCIDRs: ["10.77.0.0/24"],
      targetCIDR: "",
    },
    webSocket: false,
    webSocketMaxSeconds: 0,
  });
  assert.equal(backendDNSError(s, n), null);
  assert.equal(backendPoolError(s, n), null);
  for (const [kind, action] of [
    ["tcp", undefined],
    ["udp", undefined],
    ["static", undefined],
    ["http", "proxy"],
    ["http", "redirect"],
  ] as const)
    assert.equal(wire({ ...s, kind, httpAction: action }).httpText, undefined);
});
test("text shares targetless network validation without changing ordinary proxy or redirect requirements", () => {
  const n = networkDraft({
    mode: "private-v1",
    sourceCIDRs: ["10.77.0.0/24"],
    targetCIDR: "bad",
    targetIPv6CIDR: "bad",
    httpAuthority: "10.77.0.2:18080",
  });
  assert.deepEqual(networkPolicy(n, "http", "", undefined, "text"), {
    mode: "private-v1",
    sourceCIDRs: ["10.77.0.0/24"],
    targetCIDR: "",
    httpAuthority: "10.77.0.2:18080",
  });
  assert.equal(
    networkValidation(
      n,
      "http",
      "10.77.0.2:18080",
      "bad",
      "",
      undefined,
      "text",
    ),
    null,
  );
  assert.equal(
    networkValidation(
      n,
      "http",
      "10.77.0.2:18080",
      "bad",
      "",
      undefined,
      "proxy",
    ),
    "target",
  );
  assert.equal(
    networkValidation(
      n,
      "http",
      "10.77.0.2:18080",
      "bad",
      "",
      undefined,
      "redirect",
    ),
    "target",
  );
  assert.equal(
    loopbackEndpointsValid("http", "127.0.0.1:18080", "bad", "text"),
    true,
  );
});
test("generic configuration evidence projects detached text metadata and never duplicates raw body", () => {
  const s = { ...base(), httpText: policy("private synthetic fixture\n", 410) };
  const before = structuredClone(s);
  const e = configurationEvidence(s);
  assert.deepEqual(e.httpText, {
    version: "constant-v1",
    status: 410,
    bodyBytes: textBodyBytes(s.httpText.body),
  });
  assert.deepEqual(s, before);
  assert.notEqual(e.httpText, s.httpText);
  assert.equal(JSON.stringify(e).includes(s.httpText.body), false);
});

test("schema20 file capability is explicit and complete WoL proof retains every owner/job/envelope guard", async () => {
  const { fileBrowserCapability } = await import("../src/login-model.ts");
  const { wolCancellationOwner, wolReadContext, wolCancellationJobs } =
    await import("../src/wol-model.ts");
  const { readFileSync } = await import("node:fs");
  const f = JSON.parse(
    readFileSync(
      new URL("./fixtures/wol-cancel-state.json", import.meta.url),
      "utf8",
    ),
  );
  const owner = wolCancellationOwner(f.state)!;
  const context = wolReadContext(f.plan, f.state.identityVersion)!;
  const check = (value: unknown) =>
    wolCancellationJobs(context, owner, value, []);
  const capability = { available: true, initialized: false, blocked: false };
  for (const schema of [20, 26, 27, 28, 31, 32, 33])
    for (const initialized of [false, true]) {
      const cap = { ...capability, initialized };
      const value = { ...f.state, schema, fileBrowser: cap };
      assert.deepEqual(fileBrowserCapability(cap, schema), cap);
      assert.deepEqual(check(value), f.state.jobs);
      for (const key of Object.keys(f.state)) {
        if (key === "httpDiagnostics") continue;
        const missing = { ...value };
        delete missing[key];
        assert.equal(check(missing), null);
      }
      for (const patch of [
        { writeBlocked: true },
        { canWrite: false },
        { canManageAccounts: false },
        { sessionStamp: "c".repeat(64) },
        { ownerStamp: "c".repeat(64) },
        { identityVersion: 99 },
        { jobs: [{}] },
        { jobs: [...f.state.jobs, f.state.jobs[0]] },
        { foreignGuard: true },
      ])
        assert.equal(check({ ...value, ...patch }), null);
    }
  for (const cap of [
    undefined,
    null,
    {},
    false,
    { ...capability, extra: true },
    { ...capability, available: 1 },
  ]) {
    assert.equal(fileBrowserCapability(cap, 20), null);
    assert.equal(
      check({
        ...f.state,
        schema: 20,
        ...(cap === undefined ? {} : { fileBrowser: cap }),
      }),
      null,
    );
  }
  for (const schema of [13, 14, 15, 29])
    assert.equal(check({ ...f.state, schema, fileBrowser: capability }), null);
});

test("malformed loaded policies never gain missing status/body/version defaults", () => {
  for (const p of [
    { version: "constant-v1", body: "" },
    { version: "constant-v1", status: 200 },
    { version: "future", status: 200, body: "" },
    { version: "constant-v1", status: 200, body: null },
  ]) {
    const s = { ...base(), httpText: p } as Spec;
    assert.equal(textPolicy(textDraft(s.httpText)), undefined);
    assert.throws(() => servicePayload(s), /http_text_policy_invalid/);
  }
});

test("retained ServiceReceipt is detached IDs/digest/version evidence without content or executable authority", async () => {
  const { serviceReceipt } = await import("../src/service-receipt.ts");
  const plan = {
    id: "original",
    actor: "owner",
    version: 3,
    digest: "d".repeat(64),
    before: null,
    after: { ...base(), httpText: policy("receipt fixture\n") },
    expires: "2099-01-01T00:00:00Z",
    cancelled: false,
  };
  const r = serviceReceipt(plan);
  assert.deepEqual(
    Object.keys(r).sort(),
    [
      "planId",
      "service",
      "digest",
      "version",
      "operation",
      "restoreVersion",
      "jobId",
      "jobAt",
    ].sort(),
  );
  assert.ok(!JSON.stringify(r).includes(plan.after.httpText.body));
});

test("public text headers retain proxy reserved-name, nosniff and CORS boundaries", async () => {
  const { responseHeaderError } = await import(
    "../src/service-response-headers.ts"
  );
  const { corsDraft, corsError } = await import("../src/service-cors.ts");
  for (const name of [
    "Content-Type",
    "Cache-Control",
    "Content-Length",
    "Set-Cookie",
    "X-Happy-Session",
    "X-Forwarded-For",
    "Access-Control-Allow-Origin",
  ])
    assert.equal(
      responseHeaderError({
        ...base(),
        httpResponseHeaders: [{ name, value: "public" }],
      }),
      "response-header-name-0",
    );
  assert.equal(
    responseHeaderError({
      ...base(),
      httpResponseHeaders: [
        { name: "X-Content-Type-Options", value: "unsafe" },
      ],
    }),
    "response-header-value-0",
  );
  assert.equal(
    responseHeaderError({
      ...base(),
      httpResponseHeaders: [
        { name: "X-Content-Type-Options", value: "nosniff" },
      ],
    }),
    null,
  );
  const d = corsDraft({ origins: ["bad"], methods: [] });
  assert.equal(corsError(d, "http", "text"), null);
  assert.equal(corsError(d, "http", "proxy"), "cors-origins");
});

test("malformed loaded body stays invalid after unrelated status edits and cannot serialize until replacement", () => {
  for (const raw of [null, undefined, false, 17, { value: "not text" }]) {
    const loaded = {
      version: "constant-v1",
      status: 200,
      ...(raw === undefined ? {} : { body: raw }),
    } as unknown as NonNullable<Spec["httpText"]>;
    const d = textDraft(loaded);
    for (const status of ["404", "503", "200"]) {
      d.status = status;
      assert.equal(textErrorField(d), "http-text-body");
      assert.equal(textPolicy(d), undefined);
      assert.throws(
        () => servicePayload(base(), undefined, undefined, undefined, d),
        /http_text_policy_invalid/,
      );
    }
    replaceTextDraft(d, policy("valid\n字\n", 410));
    assert.deepEqual(textPolicy(d), policy("valid\n字\n", 410));
    replaceTextDraft(d, loaded);
    replaceTextDraft(d);
    assert.deepEqual(d, { status: "200", body: "" });
    assert.deepEqual(textPolicy(d), policy());
  }
});

test("fresh empty drafts differ from missing loaded policies and explicit replacement clears only invalid body state", () => {
  assert.deepEqual(textDraft(), { status: "200", body: "" });
  const missing = textDraft(undefined, true);
  missing.status = "404";
  assert.equal(textErrorField(missing), "http-text-body");
  assert.equal(textBodyDisclosure(missing), "undefined");
  missing.body = "programmatic body alone is not replacement";
  assert.equal(textPolicy(missing), undefined);
  replaceTextBody(missing);
  assert.deepEqual(textPolicy(missing), policy("", 404));
  assert.equal(Object.hasOwn(missing, "invalidBody"), false);
  const source = { nested: "original" };
  const loaded = {
    version: "constant-v1",
    status: 200,
    body: source,
  } as unknown as NonNullable<Spec["httpText"]>;
  const d = textDraft(loaded);
  source.nested = "changed";
  assert.equal(textBodyDisclosure(d), '{"nested":"original"}');
  assert.equal(textPolicy(d), undefined);
  replaceTextDraft(d, policy("valid\n字\n", 410), true);
  assert.deepEqual(textPolicy(d), policy("valid\n字\n", 410));
  replaceTextDraft(d, undefined, true);
  d.status = "200";
  assert.equal(textPolicy(d), undefined);
  replaceTextDraft(d);
  assert.deepEqual(d, { status: "200", body: "" });
});
