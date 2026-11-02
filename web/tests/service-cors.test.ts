import test from "node:test";
import assert from "node:assert/strict";
import {
  serviceDraft,
  servicePayload,
  replaceServiceDraft,
} from "../src/service-payload.ts";
test("CORS policy is detached across load, copy, payload and hidden modes", () => {
  const source = {
    ...serviceDraft(),
    kind: "http" as const,
    httpCORS: {
      origins: ["https://reader.example"],
      methods: ["GET"],
      requestHeaders: ["x-public"],
    },
  };
  const draft = serviceDraft(source);
  draft.httpCORS!.origins[0] = "https://changed.example";
  assert.equal(source.httpCORS.origins[0], "https://reader.example");
  const copy = serviceDraft(source, "copy");
  copy.httpCORS!.methods.push("POST");
  assert.deepEqual(source.httpCORS.methods, ["GET"]);
  const payload = servicePayload(draft);
  draft.httpCORS!.requestHeaders!.push("content-type");
  assert.deepEqual(payload.httpCORS!.requestHeaders, ["x-public"]);
  draft.httpAction = "redirect";
  assert.equal(servicePayload(draft).httpCORS, undefined);
  draft.kind = "tcp";
  assert.equal(servicePayload(draft).httpCORS, undefined);
  replaceServiceDraft(draft);
  assert.equal(draft.httpCORS, undefined);
});
const { corsDraft, corsPolicy, corsError } = await import(
  "../src/service-cors.ts"
);
test("exact serialized origin and bounded preflight fields have first-field feedback", () => {
  const d = corsDraft();
  d.enabled = true;
  d.origins = "https://reader.example";
  d.requestHeaders = "Content-Type, X-Public";
  assert.equal(corsError(d, "http"), null);
  assert.deepEqual(corsPolicy(d), {
    origins: ["https://reader.example"],
    methods: ["GET", "HEAD"],
    requestHeaders: ["Content-Type", "X-Public"],
  });
  for (const origin of [
    "https://xn--a.example",
    "https://xn--bcher-kva.example",
    "*",
    "null",
    "https://reader.example/",
    "https://reader.example:443",
    "https://Reader.example",
    "http://127.1",
    "http://2130706433",
    "http://0x7f000001",
    "http://[::ffff:7f00:1]",
    "http://[::1%25lo]:1234",
    "https://a_b.example",
    "https://reader.example,https://other.example",
  ]) {
    d.origins = origin;
    assert.equal(corsError(d, "http"), "cors-origins", origin);
  }
  d.origins = "https://reader.example\nhttps://reader.example";
  assert.equal(corsError(d, "http"), "cors-origins");
  d.origins = "https://reader.example";
  for (const methods of ["*", "get", "TRACE", "GET, GET", "GET,"]) {
    d.methods = methods;
    assert.equal(corsError(d, "http"), "cors-methods");
  }
  d.methods = "GET, POST";
  for (const requestHeaders of [
    "Authorization",
    "Cookie",
    "X-Happy-Session",
    "X-Key, x-key",
    "X-Key",
    "\u00a0X-Key\u00a0",
    "X-Frame-Options",
    "Content-Type,",
  ]) {
    d.requestHeaders = requestHeaders;
    assert.equal(corsError(d, "http"), "cors-request-headers", requestHeaders);
  }
  d.enabled = false;
  assert.equal(corsPolicy(d), undefined);
  assert.equal(corsError(d, "http"), null);
  d.enabled = true;
  assert.equal(corsError(d, "http", "redirect"), null);
});

test("public response exposure is detached and validates before preview", () => {
  const source = {
    ...serviceDraft(),
    kind: "http" as const,
    httpCORS: {
      origins: ["https://reader.example"],
      methods: ["GET"],
      requestHeaders: [],
      exposeHeaders: ["X-Public", "ETag"],
    },
  };
  const draft = serviceDraft(source);
  assert.deepEqual(draft.httpCORS?.exposeHeaders, ["X-Public", "ETag"]);
  draft.httpCORS!.exposeHeaders![0] = "X-Changed";
  assert.equal(source.httpCORS.exposeHeaders[0], "X-Public");
  const payload = servicePayload(draft);
  draft.httpCORS!.exposeHeaders!.push("X-Later");
  assert.deepEqual(payload.httpCORS!.exposeHeaders, ["X-Changed", "ETag"]);
  const d = {
    ...corsDraft(),
    enabled: true,
    origins: "https://reader.example",
    exposeHeaders: "*",
  };
  assert.equal(corsError(d, "http"), "cors-expose-headers");
  for (const value of [
    "Set-Cookie",
    "Authorization",
    "Content-Length",
    "X-Happy-Session",
    "X-Api-Key",
    "X-Access-Token",
    "X-Refresh-Token",
    "X-Client-Secret",
    "X-Encryption-Key",
    "X-User-Password",
    "X-Secret",
    "X-Token",
    "X-Session",
    "X-Key",
    "X-Credential",
    "X-Frame-Options",
    "Access-Control-Allow-Origin",
    "X-Public-Kind",
    "X-Key",
    "X-Public, x-public",
    "X-Public,",
  ]) {
    d.exposeHeaders = value;
    assert.equal(corsError(d, "http"), "cors-expose-headers", value);
  }
  d.exposeHeaders = "ETag, X-Public, Content-Disposition";
  assert.equal(corsError(d, "http"), null);
  assert.deepEqual(corsPolicy(d)?.exposeHeaders, [
    "ETag",
    "X-Public",
    "Content-Disposition",
  ]);
  d.exposeHeaders = Array.from({ length: 9 }, (_, i) => `X-Public-${i}`).join(
    ",",
  );
  assert.equal(corsError(d, "http"), "cors-expose-headers");
  d.enabled = false;
  assert.equal(corsPolicy(d), undefined);
});
