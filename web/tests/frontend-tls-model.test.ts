import type { FrontendTLSPlan } from "../src/frontend-tls-model.ts";
import test from "node:test";
import assert from "node:assert/strict";
import {
  FrontendTLSApproval,
  frontendHTTPHosts,
  listenerGroups,
} from "../src/frontend-tls-model.ts";
const plan: FrontendTLSPlan = {
  id: "approval",
  actor: "owner",
  version: 7,
  before: null,
  after: {
    name: "web",
    kind: "http",
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    enabled: false,
  },
  expires: "2099-01-01T00:00:00Z",
  digest: "a".repeat(64),
  cancelled: false,
  operation: "http.frontend_tls",
  tls: {
    listen: "127.0.0.1:18080",
    certificate: "public",
    fingerprint: "b".repeat(64),
    previousCertificate: "",
    previousFingerprint: "",
    previousMode: "http",
    hosts: ["business.test"],
    services: ["web"],
    enabled: true,
    lock: false,
    materialLifetime: "process-only",
  },
};
test("TLS approval is bound to reviewed listener/action and recovery cannot execute", () => {
  const a = new FrontendTLSApproval();
  assert.throws(
    () =>
      a.review(plan, "key", {
        listen: "127.0.0.1:18081",
        certificate: "public",
        enabled: true,
        lock: false,
        version: 7,
      }),
    /approval_binding/,
  );
  a.review(plan, "key", {
    listen: plan.tls.listen,
    certificate: "public",
    enabled: true,
    lock: false,
    version: 7,
  });
  const evidence = a.recovery();
  assert.ok(evidence);
  evidence.plan.tls.hosts.push("foreign.test");
  assert.deepEqual(a.plan?.tls.hosts, ["business.test"]);
  const restored = new FrontendTLSApproval();
  restored.restore(a.recovery()!);
  assert.throws(() => restored.execution(), /outcome_unknown/);
  assert.equal(JSON.stringify(restored.recovery()).includes("keyPEM"), false);
});
test("only exact original terminal TLS receipt can release a submitted fence", () => {
  const a = new FrontendTLSApproval();
  a.review(plan, "key");
  a.submit();
  const receipt = {
    id: "job",
    planId: plan.id,
    operation: "http.frontend_tls",
    digest: plan.digest,
    service: "web",
    version: 8,
    status: "succeeded",
    actor: "owner",
    at: "2026-11-02T00:00:00Z",
  };
  for (const change of [
    { id: "" },
    { operation: "configure" },
    { digest: "wrong" },
    { service: "foreign" },
    { version: 7 },
    { planId: "foreign" },
    { status: "unknown" },
  ])
    assert.equal(a.resolve({ ...receipt, ...change }), false);
  assert.throws(() => a.execution(), /outcome_unknown/);
  assert.equal(a.resolve(receipt), true);
  assert.equal(a.plan, null);
});
test("submitted receipt ID cannot be swapped and failed original receipts remain terminal", () => {
  const a = new FrontendTLSApproval();
  a.review(plan, "key");
  a.submit();
  a.jobId = "accepted";
  const receipt = {
    id: "other",
    planId: plan.id,
    operation: "http.frontend_tls",
    digest: plan.digest,
    service: "web",
    version: 8,
    status: "failed",
    actor: "owner",
    at: "2026-11-02T00:00:00Z",
  };
  assert.equal(a.resolve(receipt), false);
  assert.equal(a.resolve({ ...receipt, id: "accepted" }), true);
});
test("listener groups include stopped HTTP rules only, retaining HTTPS intent on copied service drafts", async () => {
  assert.deepEqual(
    listenerGroups([
      plan.after,
      { ...plan.after, name: "sibling" },
      { ...plan.after, name: "tcp", kind: "tcp" },
    ]),
    [{ listen: plan.after.listen, services: ["web", "sibling"] }],
  );
  const { serviceDraft, servicePayload } = await import(
    "../src/service-payload.ts"
  );
  const source = {
    ...plan.after,
    kind: "http" as const,
    frontendProtocol: "https" as const,
  };
  assert.equal(serviceDraft(source, "copy").frontendProtocol, "https");
  assert.equal(servicePayload(source).frontendProtocol, "https");
  assert.equal(
    servicePayload({ ...source, kind: "tcp" }).frontendProtocol,
    undefined,
  );
});

test("explicit SNI entries bind all exact hosts and detached recovery preserves every certificate", async () => {
  const { frontendTLSSetEntries } = await import(
    "../src/frontend-tls-model.ts"
  );
  const services = [
    { ...plan.after, kind: "http" as const, httpHost: "business.test:18080" },
    {
      ...plan.after,
      name: "second",
      kind: "http" as const,
      httpHost: "second.test:18080",
    },
  ];
  const entries = frontendTLSSetEntries(
    [
      { certificate: "public", hosts: "business.test" },
      { certificate: "second", hosts: "second.test" },
    ],
    services,
    plan.tls.listen,
  );
  assert.equal(entries.length, 2);
  assert.throws(
    () =>
      frontendTLSSetEntries(
        [
          { certificate: "public", hosts: "business.test, second.test" },
          { certificate: "second", hosts: "second.test" },
        ],
        services,
        plan.tls.listen,
      ),
    /frontendTLSSetInvalid/,
  );
  assert.throws(
    () =>
      frontendTLSSetEntries(
        [{ certificate: "public", hosts: "business.test" }],
        services,
        plan.tls.listen,
      ),
    /frontendTLSSetInvalid/,
  );
  const expanded = {
    ...plan,
    tls: {
      ...plan.tls,
      certificates: [
        {
          certificate: "public",
          fingerprint: "b".repeat(64),
          hosts: ["business.test"],
        },
        {
          certificate: "second",
          fingerprint: "c".repeat(64),
          hosts: ["second.test"],
        },
      ],
      previousCertificates: [],
    },
  };
  const a = new FrontendTLSApproval();
  assert.throws(
    () =>
      a.review(expanded, "key", {
        listen: plan.tls.listen,
        certificate: "",
        enabled: true,
        lock: false,
        version: 7,
        certificates: [entries[0]],
      }),
    /approval_binding/,
  );
  a.review(expanded, "key", {
    listen: plan.tls.listen,
    certificate: "",
    enabled: true,
    lock: false,
    version: 7,
    certificates: entries,
  });
  const recovery = a.recovery()!;
  recovery.plan.tls.certificates![1].hosts.push("foreign.test");
  assert.deepEqual(a.plan?.tls.certificates?.[1].hosts, ["second.test"]);
  const restored = new FrontendTLSApproval();
  restored.restore(a.recovery()!);
  assert.equal(restored.plan?.tls.certificates?.length, 2);
  assert.throws(() => restored.execution(), /outcome_unknown/);
});

test("mixed transport approval binds and detaches the complete plaintext host set", () => {
  const p = structuredClone(plan);
  p.tls.httpHosts = ["business.test"];
  p.tls.previousHTTPHosts = ["old.test"];
  const draft = {
    listen: p.tls.listen,
    certificate: "public",
    enabled: true,
    lock: false,
    version: 7,
    httpHosts: [] as string[],
  };
  assert.throws(
    () => new FrontendTLSApproval().review(p, "key", draft),
    /approval_binding/,
  );
  draft.httpHosts = ["business.test"];
  const a = new FrontendTLSApproval();
  a.review(p, "key", draft);
  p.tls.httpHosts[0] = "changed.test";
  p.tls.previousHTTPHosts[0] = "changed.test";
  const evidence = a.recovery()!;
  assert.deepEqual(evidence.plan.tls.httpHosts, ["business.test"]);
  assert.deepEqual(evidence.plan.tls.previousHTTPHosts, ["old.test"]);
  evidence.plan.tls.httpHosts![0] = "changed.test";
  assert.deepEqual(a.recovery()!.plan.tls.httpHosts, ["business.test"]);
});

test("plaintext domains are an explicit bounded subset of the selected listener", () => {
  const services = [
    { ...plan.after, httpHost: "business.test:18080", kind: "http" },
  ];
  assert.deepEqual(
    frontendHTTPHosts(" business.test ", services, plan.tls.listen),
    ["business.test"],
  );
  for (const input of [
    "",
    "business.test,business.test",
    "unknown.test",
    "Business.test,business.test.",
    "*",
  ])
    assert.throws(() => frontendHTTPHosts(input, services, plan.tls.listen));
});

test("HTTPS upgrade domains and effective route review are detached and exact", () => {
  const p = structuredClone(plan);
  p.tls.httpHosts = [];
  p.tls.redirectHosts = ["business.test"];
  p.tls.previousRedirectHosts = [];
  p.tls.routes = [
    {
      service: "web",
      host: "business.test:18080",
      prefix: "/",
      enabled: true,
      plaintext: "redirect",
      previousPlaintext: "allow",
      query: "preserve",
    },
  ];
  const a = new FrontendTLSApproval();
  a.review(p, "key", {
    listen: p.tls.listen,
    certificate: "public",
    version: 7,
    enabled: true,
    lock: false,
    httpHosts: [],
    redirectHosts: ["business.test"],
  });
  p.tls.redirectHosts[0] = "changed.test";
  p.tls.routes[0].plaintext = "deny";
  assert.deepEqual(a.recovery()!.plan.tls.redirectHosts, ["business.test"]);
  assert.equal(a.recovery()!.plan.tls.routes![0].plaintext, "redirect");
  const bad = structuredClone(plan);
  bad.tls.httpHosts = ["business.test"];
  bad.tls.redirectHosts = ["business.test"];
  assert.throws(() => new FrontendTLSApproval().review(bad, "key"));
});
