import test from "node:test";
import assert from "node:assert/strict";
import {
  domainPatternASCII,
  domainASCII,
  domainAuthorityASCII,
} from "../src/domain-name.ts";
import { httpHostValid } from "../src/service-http-model.ts";
import {
  frontendHTTPHosts,
  frontendTLSSetEntries,
  frontendTLSRawDomainDraft,
  FrontendTLSApproval,
  type FrontendTLSPlan,
} from "../src/frontend-tls-model.ts";
import type { Spec } from "../src/api.ts";

test("wildcard advisory is a separate expression, never a concrete DNS name", () => {
  assert.equal(domainPatternASCII("*.例.TEST."), "*.xn--fsq.test");
  assert.equal(
    domainAuthorityASCII("*.例.TEST.:18080"),
    "*.xn--fsq.test:18080",
  );
  assert.equal(httpHostValid("*.例.TEST.:18080", "127.0.0.1:18080"), true);
  assert.throws(() => domainASCII("*.example.test"));
  for (const input of [
    "*",
    "*.test",
    "*.*.example.test",
    "foo*.example.test",
    "api.*.test",
    "*.127.1",
    "*.a.localhost",
  ])
    assert.throws(() => domainPatternASCII(input));
});

test("wildcard and exact expressions are separately reviewed and raw spellings reach server", () => {
  const listen = "127.0.0.1:18080";
  const services: Spec[] = [
    {
      name: "wild",
      kind: "http",
      listen,
      target: "127.0.0.1:19090",
      httpHost: "*.xn--fsq.test:18080",
      enabled: false,
    },
    {
      name: "exact",
      kind: "http",
      listen,
      target: "127.0.0.1:19090",
      httpHost: "api.xn--fsq.test:18080",
      enabled: false,
    },
  ];
  assert.deepEqual(frontendHTTPHosts("*.例.TEST.", services, listen), [
    "*.xn--fsq.test",
  ]);
  assert.throws(() =>
    frontendHTTPHosts("*.例.test,*.xn--fsq.test", services, listen),
  );
  assert.throws(() => frontendHTTPHosts("foo.xn--fsq.test", services, listen));
  const rows = frontendTLSSetEntries(
    [{ certificate: "public", hosts: "*.例.TEST. api.例.test" }],
    services,
    listen,
  );
  assert.deepEqual(rows[0]?.hosts, ["*.xn--fsq.test", "api.xn--fsq.test"]);
  const expected = {
    listen,
    version: 8,
    enabled: true,
    lock: false,
    certificate: "",
    certificates: rows,
    httpHosts: [],
    redirectHosts: ["*.xn--fsq.test"],
  };
  assert.deepEqual(
    frontendTLSRawDomainDraft(expected, {
      httpHosts: "",
      redirectHosts: "*.例.TEST.",
      certificates: ["*.例.TEST. api.例.test"],
    }).redirectHosts,
    ["*.例.TEST."],
  );
  const plan: FrontendTLSPlan = {
    id: "wild-plan",
    actor: "owner",
    version: 8,
    before: null,
    after: services[0]!,
    expires: "2099-01-01T00:00:00Z",
    digest: "a".repeat(64),
    cancelled: false,
    operation: "http.frontend_tls",
    tls: {
      listen,
      certificate: "public",
      fingerprint: "b".repeat(64),
      previousCertificate: "",
      previousFingerprint: "",
      previousMode: "http",
      hosts: ["*.xn--fsq.test", "api.xn--fsq.test"],
      services: ["wild", "exact"],
      enabled: true,
      lock: false,
      materialLifetime: "process-only",
      certificates: [
        {
          certificate: "public",
          fingerprint: "b".repeat(64),
          hosts: rows[0]!.hosts,
        },
      ],
      httpHosts: [],
      redirectHosts: ["*.xn--fsq.test"],
    },
  };
  const approval = new FrontendTLSApproval();
  approval.review(plan, "wild-key", expected);
  assert.deepEqual(approval.plan?.tls.redirectHosts, ["*.xn--fsq.test"]);
});
