import test from "node:test";
import assert from "node:assert/strict";
import { httpPathValid, diagnosticMessage } from "../src/service-http-model.ts";
import { servicePayload } from "../src/service-payload.ts";
test("HTTP rule validation and detached approval payload", () => {
  for (const prefix of ["", "/", "/app", "/应用"])
    assert.equal(httpPathValid(prefix, false), true);
  for (const prefix of [
    "bad",
    "/app/",
    "/a/../b",
    "/a%2fb",
    "/a\\b",
    "/a b",
    "/a\u0085b",
  ])
    assert.equal(httpPathValid(prefix, false), false);
  assert.equal(httpPathValid("", true), false);
  const draft = {
    kind: "tcp" as const,
    name: "fixture",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:80",
    enabled: false,
    httpPathPrefix: "/app",
    httpStripPrefix: true,
  };
  assert.equal(servicePayload(draft).httpPathPrefix, undefined);
  assert.equal(servicePayload(draft).httpStripPrefix, undefined);
  assert.equal(
    servicePayload({ ...draft, kind: "http" }).httpPathPrefix,
    "/app",
  );
  assert.equal(draft.httpPathPrefix, "/app");
});
test("diagnostics have an allowlisted message, never render a raw error", () => {
  assert.equal(diagnosticMessage("no_traffic"), "proxyNoTraffic");
  assert.equal(diagnosticMessage("upstream_response"), "proxyResponse");
  assert.equal(
    diagnosticMessage("secret=https://password@host"),
    "proxyObservationUnknown",
  );
});

test("plaintext transport refusal uses safe keyed diagnostic", () => {
  for (const code of ["plaintext_not_approved", "wss_required"])
    assert.equal(diagnosticMessage(code), "proxyRequestRejected");
});

test("proxy 503 causes distinguish a stopped pool from a stopped listener", () => {
  assert.equal(
    diagnosticMessage("backend_pool_unavailable"),
    "proxyPoolUnavailable",
  );
  assert.equal(diagnosticMessage("backend_pool_stopped"), "proxyPoolStopped");
  assert.equal(
    diagnosticMessage("backend_dns_requires_stop"),
    "backend_dns_requires_stop",
  );
});
