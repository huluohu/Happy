import test from "node:test";
import assert from "node:assert/strict";
import {
  serviceDraft,
  servicePayload,
  replaceServiceDraft,
} from "../src/service-payload.ts";

test("fixed response header rows are detached across load, copy, payload and reset", () => {
  const source = {
    ...serviceDraft(),
    kind: "http" as const,
    httpResponseHeaders: [{ name: "X-Demo", value: "public" }],
  };
  const draft = serviceDraft(source);
  draft.httpResponseHeaders![0]!.value = "draft";
  assert.equal(source.httpResponseHeaders[0]!.value, "public");
  const copy = serviceDraft(source, "copy");
  copy.httpResponseHeaders![0]!.value = "copied";
  assert.equal(source.httpResponseHeaders[0]!.value, "public");
  const payload = servicePayload(draft);
  draft.httpResponseHeaders![0]!.value = "later";
  assert.equal(payload.httpResponseHeaders![0]!.value, "draft");
  draft.httpAction = "redirect";
  assert.equal(servicePayload(draft).httpResponseHeaders, undefined);
  draft.kind = "tcp";
  assert.equal(servicePayload(draft).httpResponseHeaders, undefined);
  replaceServiceDraft(draft);
  assert.deepEqual(draft.httpResponseHeaders, []);
});

const { responseHeaderError } = await import(
  "../src/service-response-headers.ts"
);
test("bounded public fixed headers reject reserved, duplicate and unsafe rows", () => {
  const draft = {
    ...serviceDraft(),
    kind: "http" as const,
    httpResponseHeaders: [{ name: "X-Demo", value: "public" }],
  };
  assert.equal(responseHeaderError(draft), null);
  for (const name of [
    "Content-Length",
    "Connection",
    "Set-Cookie",
    "Authorization",
    "X-Forwarded-For",
    "X-Happy-Session",
    "X-Accel-Redirect",
    "Access-Control-Allow-Origin",
    "X-Key",
    "X-A\r\n",
    "X--A",
  ]) {
    draft.httpResponseHeaders = [{ name, value: "public" }];
    assert.equal(responseHeaderError(draft), "response-header-name-0", name);
  }
  for (const value of [
    " public",
    "public ",
    "a\nb",
    "a\tb",
    "汉",
    "a".repeat(1025),
  ]) {
    draft.httpResponseHeaders = [{ name: "X-Demo", value }];
    assert.equal(responseHeaderError(draft), "response-header-value-0");
  }
  draft.httpResponseHeaders = [
    { name: "X-Demo", value: "" },
    { name: "x-demo", value: "other" },
  ];
  assert.equal(responseHeaderError(draft), "response-header-name-1");
  draft.httpResponseHeaders = [{ name: "X-Frame-Options", value: "ALLOWALL" }];
  assert.equal(responseHeaderError(draft), "response-header-value-0");
  draft.httpResponseHeaders = [
    { name: "X-Frame-Options", value: "DENY" },
    { name: "Referrer-Policy", value: "same-origin" },
    { name: "X-Content-Type-Options", value: "nosniff" },
  ];
  assert.equal(responseHeaderError(draft), null);
  draft.httpResponseHeaders = Array.from({ length: 9 }, (_, i) => ({
    name: `X-Test-${i}`,
    value: "",
  }));
  assert.equal(responseHeaderError(draft), "response-header-add");
  draft.httpResponseHeaders = Array.from({ length: 4 }, (_, i) => ({
    name: `X-Test-${i}`,
    value: "a".repeat(1024),
  }));
  assert.equal(responseHeaderError(draft), "response-header-value-3");
  draft.httpAction = "redirect";
  assert.equal(responseHeaderError(draft), null); // hidden fields excluded by payload
});
