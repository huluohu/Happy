import test from "node:test";
import assert from "node:assert/strict";
import { domainASCII, domainAuthorityASCII } from "../src/domain-name.ts";
import { httpHostValid } from "../src/service-http-model.ts";
import {
  frontendTLSSetEntries,
  frontendHTTPHosts,
} from "../src/frontend-tls-model.ts";
import type { Spec } from "../src/api.ts";

test("domain advisory exposes ASCII authority without mutating original draft", () => {
  for (const [raw, want] of [
    ["Example.TEST.", "example.test"],
    ["例.test", "xn--fsq.test"],
    ["faß.test", "xn--fa-hia.test"],
    ["e\u0301.test", "xn--9ca.test"],
  ])
    assert.equal(domainASCII(raw!), want);
  assert.equal(domainAuthorityASCII("例.TEST.:18080"), "xn--fsq.test:18080");
  assert.equal(httpHostValid("例.TEST.:18080", "127.0.0.1:18080"), true);
  for (const raw of [
    "*.example.test",
    "a.*.test",
    "a.test..",
    "ａ.test",
    "a。test",
    "a\u200d.test",
    "127.1",
    "[::1]",
    "::ffff:127.0.0.1",
    "a.localhost",
  ])
    assert.throws(() => domainASCII(raw));
  for (const raw of ["例.test:018080", "例.test:18081", "[::1]:18080"])
    assert.equal(httpHostValid(raw, "127.0.0.1:18080"), false);
});

test("TLS lists canonicalize all aliases before coverage and duplicate checks", () => {
  const services: Spec[] = [
    {
      name: "idna",
      kind: "http",
      listen: "127.0.0.1:18080",
      target: "127.0.0.1:19090",
      enabled: false,
      httpHost: "xn--fsq.test:18080",
    },
  ];
  assert.deepEqual(
    frontendHTTPHosts("例.TEST.", services, services[0]!.listen),
    ["xn--fsq.test"],
  );
  assert.deepEqual(
    frontendTLSSetEntries(
      [{ certificate: "public", hosts: "例.TEST." }],
      services,
      services[0]!.listen,
    ),
    [{ certificate: "public", hosts: ["xn--fsq.test"] }],
  );
  assert.throws(() =>
    frontendHTTPHosts("例.test xn--fsq.test", services, services[0]!.listen),
  );
  assert.throws(() =>
    frontendTLSSetEntries(
      [{ certificate: "public", hosts: "例.test XN--FSQ.TEST." }],
      services,
      services[0]!.listen,
    ),
  );
  assert.throws(() =>
    frontendHTTPHosts("*.test", services, services[0]!.listen),
  );
  const legacy = [{ ...services[0]!, httpHost: "xn--a.test:18080" }];
  assert.deepEqual(
    frontendHTTPHosts("xn--a.test", legacy, services[0]!.listen),
    ["xn--a.test"],
  );
  // A browser URL estimate is not authoritative ACE validation; raw request
  // spelling must survive to the server instead (covered below and in Go).
});

test("TLS request preserves raw input separately from advisory approval estimate", async () => {
  const { frontendTLSRawDomainDraft } = await import(
    "../src/frontend-tls-model.ts"
  );
  const canonical = {
    listen: "127.0.0.1:18080",
    version: 1,
    enabled: true,
    lock: false,
    certificate: "",
    httpHosts: [],
    redirectHosts: ["xn--fsq.test"],
    certificates: [{ certificate: "public", hosts: ["xn--fsq.test"] }],
  };
  const request = frontendTLSRawDomainDraft(canonical, {
    httpHosts: "ignored unchecked draft",
    redirectHosts: "例.TEST.",
    certificates: ["例.TEST."],
  });
  assert.deepEqual(request.redirectHosts, ["例.TEST."]);
  assert.deepEqual(request.certificates?.[0]?.hosts, ["例.TEST."]);
  assert.deepEqual(request.httpHosts, []);
  request.certificates![0]!.hosts[0] = "changed";
  assert.deepEqual(canonical.certificates[0]!.hosts, ["xn--fsq.test"]);
  const legacy = {
    ...canonical,
    redirectHosts: ["ab--kd.test"],
    certificates: [{ certificate: "public", hosts: ["ab--kd.test"] }],
  };
  assert.deepEqual(
    frontendTLSRawDomainDraft(legacy, {
      httpHosts: "",
      redirectHosts: "ab--Kd.test",
      certificates: ["ab--Kd.test"],
    }).redirectHosts,
    ["ab--Kd.test"],
  );
});
