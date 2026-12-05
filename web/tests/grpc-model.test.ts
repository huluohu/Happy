import test from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
const path = new URL("../src/grpc-model.ts", import.meta.url);
test("M20 has a dedicated strict boundary, detached drafts and bound plans", async () => {
  assert.ok(existsSync(path), "dedicated grpc-model boundary must exist");
  const m = await import(path.href);
  const d = m.grpcDraft();
  assert.deepEqual(
    [d.enabled, d.maxRPCSeconds, d.maxConcurrentRPCs, d.serverName],
    [false, 60, 8, ""],
  );
  assert.equal(m.grpcField(d), "name");
  d.name = "local";
  d.serverName = "localhost";
  const s = m.grpcPayload(d);
  assert.deepEqual(Object.keys(s).sort(), [
    "enabled",
    "grpc",
    "kind",
    "listen",
    "name",
    "target",
  ]);
  assert.ok(m.decodeGrpcSpec(s));
  for (const bad of [
    { ...s, tlsRootPEM: "" },
    { ...s, grpc: null },
    { ...s, kind: "tcp" },
    { ...s, grpc: { ...s.grpc, maxRPCSeconds: 0 } },
    { ...s, grpc: { ...s.grpc, rootPEM: null } },
    { ...s, listen: "127.0.0.1:023001" },
  ])
    assert.equal(m.decodeGrpcSpec(bad), null);
  const copy = m.grpcDraft(s);
  copy.serverName = "other";
  assert.equal(s.grpc.serverName, "localhost");
  assert.throws(() =>
    m.assertGrpcStateBoundary({
      services: [{ ...s, grpc: null }],
      snapshots: [],
    }),
  );
  assert.throws(() =>
    m.assertGrpcStateBoundary({
      services: [],
      snapshots: [{ services: [{ ...s, GRPC: s.grpc }] }],
    }),
  );
  assert.doesNotThrow(() =>
    m.assertGrpcStateBoundary({
      services: [{ kind: "wol", wol: {} }],
      snapshots: [{ services: [s] }],
    }),
  );
  const p = {
    id: "a".repeat(48),
    digest: "b".repeat(64),
    actor: "owner",
    version: 2,
    identityVersion: 3,
    before: null,
    after: s,
    expires: "2099-01-01T00:00:00Z",
    cancelled: false,
  };
  assert.ok(m.decodeGrpcPlan(p, s, undefined, 2, 3));
  assert.equal(m.decodeGrpcPlan({ ...p, before: s }, s, undefined, 2, 3), null);
  assert.equal(
    m.decodeGrpcPlan({ ...p, operation: "grpc.configure" }, s, undefined, 2, 3),
    null,
  );
  assert.equal(
    m.decodeGrpcPlan(
      { ...p, after: { ...s, enabled: true } },
      s,
      undefined,
      2,
      3,
    ),
    null,
  );
});
test("M20 rejects special review metadata and ordinary policy conversion without modifying an existing draft", async () => {
  const m = await import(path.href);
  const { serviceDraft, servicePayload, replaceServiceDraft } = await import(
    "../src/service-payload.ts"
  );
  const d = m.grpcDraft();
  d.name = "local";
  d.serverName = "localhost";
  const s = m.grpcPayload(d);
  const ordinary = serviceDraft();
  const previous = structuredClone(ordinary);
  assert.throws(() => serviceDraft(s));
  assert.throws(() => servicePayload(s));
  assert.throws(() => replaceServiceDraft(ordinary, s));
  assert.deepEqual(ordinary, previous);
  assert.throws(() => serviceDraft({ ...ordinary, grpc: undefined }));
  const p = {
    id: "a".repeat(48),
    digest: "b".repeat(64),
    actor: "owner",
    version: 2,
    identityVersion: 3,
    before: null,
    after: s,
    expires: "2099-01-01T00:00:00Z",
    cancelled: false,
    wol: {},
  };
  assert.equal(
    m.decodeGrpcPlan(p, s, undefined, 2, 3),
    null,
    "unrelated special review metadata rejected",
  );
});
test("M20 bounds, aliases, public PEM and historical-only state preserve explicit contracts", async () => {
  const m = await import(path.href);
  const d = { ...m.grpcDraft(), name: "local", serverName: "127.0.0.1" };
  assert.equal(m.grpcField(d), null);
  for (const [key, values] of Object.entries({
    listen: [
      "localhost:23001",
      "127.0.0.2:23001",
      "127.0.0.1:1023",
      "127.0.0.1:65536",
    ],
    target: [d.listen],
    serverName: ["UPPER", "-name", "name.", "a".repeat(64), "a:443"],
    maxRPCSeconds: [0, 301, 1.1, "60"],
    maxConcurrentRPCs: [0, 17, Infinity],
    rootPEM: [
      null,
      "-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----",
      "x".repeat(16385),
    ],
  })) {
    for (const value of values)
      assert.equal(m.grpcField({ ...d, [key]: value }), key);
  }
  const s = m.grpcPayload(d);
  for (const key of Object.keys(s.grpc)) {
    const p = { ...s.grpc };
    delete p[key];
    if (key !== "rootPEM")
      assert.equal(m.decodeGrpcSpec({ ...s, grpc: p }), null);
  }
  for (const obj of [
    { ...s, GRPC: s.grpc },
    { ...s, grpc: { ...s.grpc, Version: "loopback-h2-v1" } },
    { ...s, kind: "GRPC" },
    { ...s, network: {} },
    { kind: "tcp", grpc: null },
  ])
    assert.throws(() =>
      m.assertGrpcStateBoundary({
        services: [],
        snapshots: [{ services: [obj] }],
      }),
    );
  assert.doesNotThrow(() =>
    m.assertGrpcStateBoundary({
      services: [{ kind: "future", custom: 1 }],
      snapshots: [{ services: [s] }],
    }),
  );
  const pem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----";
  assert.equal(
    m.grpcField({ ...d, rootPEM: pem }),
    null,
    "bounded syntax only, not x509 validation",
  );
  assert.equal(
    m.grpcField({ ...d, rootPEM: Array(9).fill(pem).join("\n") }),
    "rootPEM",
  );
});
test("state decoder never normalizes malformed required wire fields through draft defaults", async () => {
  const m = await import(path.href);
  const s = m.grpcPayload({
    ...m.grpcDraft(),
    name: "local",
    serverName: "localhost",
  });
  for (const key of ["name", "listen", "target", "enabled", "kind", "grpc"]) {
    const missing = { ...s };
    delete missing[key];
    assert.equal(m.decodeGrpcSpec(missing), null, key + " missing");
    assert.equal(m.decodeGrpcSpec({ ...s, [key]: null }), null, key + " null");
  }
  for (const key of [
    "version",
    "maxRPCSeconds",
    "maxConcurrentRPCs",
    "serverName",
  ]) {
    const p = { ...s.grpc };
    delete p[key];
    assert.equal(m.decodeGrpcSpec({ ...s, grpc: p }), null, key + " missing");
    assert.equal(
      m.decodeGrpcSpec({ ...s, grpc: { ...s.grpc, [key]: null } }),
      null,
      key + " null",
    );
  }
  assert.equal(
    m.decodeGrpcSpec({ ...s, grpc: { ...s.grpc, version: "foreign" } }),
    null,
  );
  assert.equal(m.decodeGrpcSpec({ ...s, enabled: "false" }), null);
});
test("approval expiry is a public timestamp string, never a coercible array or year-only value", async () => {
  const m = await import(path.href);
  const s = m.grpcPayload({
    ...m.grpcDraft(),
    name: "local",
    serverName: "localhost",
  });
  const p = {
    id: "a".repeat(48),
    digest: "b".repeat(64),
    actor: "owner",
    version: 2,
    identityVersion: 3,
    before: null,
    after: s,
    expires: "2099-01-01T00:00:00Z",
    cancelled: false,
  };
  for (const expires of [["2099-01-01T00:00:00Z"], "2099", "2099-01-01"])
    assert.equal(m.decodeGrpcPlan({ ...p, expires }, s, undefined, 2, 3), null);
});

// Reconstructed after cloud interruption. Raw discriminator checks must not default null.
for (const field of ["operation", "restoreVersion"] as const) {
  test(`M20 rejects malformed raw optional plan ${field}`, async () => {
    const m = await import(path.href);
    const draft = m.grpcDraft();
    draft.name = "local";
    draft.serverName = "localhost";
    const spec = m.grpcPayload(draft);
    const plan = {
      id: "a".repeat(48),
      digest: "b".repeat(64),
      actor: "owner",
      version: 2,
      identityVersion: 3,
      before: null,
      after: spec,
      expires: "2099-01-01T00:00:00Z",
      cancelled: false,
    };
    assert.ok(m.decodeGrpcPlan(plan, spec, undefined, 2, 3));
    assert.ok(
      m.decodeGrpcPlan(
        { ...plan, [field]: field === "operation" ? "" : 0 },
        spec,
        undefined,
        2,
        3,
      ),
    );
    for (const value of [
      null,
      false,
      [],
      {},
      field === "operation" ? 0 : "0",
    ]) {
      assert.equal(
        m.decodeGrpcPlan({ ...plan, [field]: value }, spec, undefined, 2, 3),
        null,
      );
    }
  });
}

test("TLS grpc public pairs survive read, draft and approval without plaintext downgrade", async () => {
  const m = await import(path.href);
  const plain = m.grpcPayload({
    ...m.grpcDraft(),
    name: "tls-local",
    serverName: "upstream.test",
  });
  const tls = {
    ...plain,
    frontendProtocol: "https",
    httpHost: "front.test:23001",
  };
  assert.deepEqual(m.decodeGrpcSpec(tls), tls);
  assert.doesNotThrow(() =>
    m.assertGrpcStateBoundary({
      services: [tls],
      snapshots: [{ services: [tls] }],
    }),
  );
  const draft = m.grpcDraft(m.decodeGrpcSpec(tls)!);
  assert.deepEqual(m.grpcPayload(draft), tls);
  draft.target = "127.0.0.1:23003";
  assert.equal(m.grpcPayload(draft).frontendProtocol, "https");
  assert.equal(m.grpcPayload(draft).httpHost, "front.test:23001");
  draft.listen = "127.0.0.1:23004";
  assert.equal(
    m.grpcField(draft),
    "httpHost",
    "readonly TLS authority cannot silently follow port edits",
  );
  Object.assign(draft, m.grpcDraft());
  draft.name = "new-plain";
  draft.serverName = "upstream.test";
  assert.equal(
    m.grpcPayload(draft).frontendProtocol,
    undefined,
    "new draft clears previous readonly TLS binding",
  );
  for (const value of [
    { ...tls, httpHost: "Front.test:23001" },
    { ...tls, httpHost: "front.test:23002" },
    { ...tls, httpHost: "front.test.:23001" },
    { ...tls, httpHost: "127.0.0.1:23001" },
    { ...tls, httpHost: "*.front.test:23001" },
    { ...tls, frontendProtocol: null },
    { ...tls, httpHost: null },
    { ...plain, frontendProtocol: "https" },
    { ...plain, httpHost: tls.httpHost },
  ])
    assert.equal(m.decodeGrpcSpec(value), null);
});

test("named gRPC routing is validated and carried through an isolated copied draft", async () => {
  const { grpcDraft, grpcPayload, grpcField, decodeGrpcSpec, grpcCopyDraft } =
    await import(path.href);
  const draft = grpcDraft();
  Object.assign(draft, {
    name: "routes",
    serverName: "primary.local",
    primaryService: "vendor.Primary",
  });
  draft.serviceRoutes = [
    {
      service: "vendor.Other",
      target: "127.0.0.1:23456",
      serverName: "other.local",
    },
  ];
  const payload = grpcPayload(draft);
  assert.equal(payload.grpc.primaryService, "vendor.Primary");
  assert.deepEqual(payload.grpc.serviceRoutes, draft.serviceRoutes);
  assert.deepEqual(decodeGrpcSpec(payload), payload);
  assert.equal(
    decodeGrpcSpec({
      ...payload,
      grpc: {
        ...payload.grpc,
        serviceRoutes: [{ ...draft.serviceRoutes[0], hidden: true }],
      },
    }),
    null,
  );
  const copy = grpcCopyDraft(payload)!;
  assert.equal(copy.primaryService, "vendor.Primary");
  copy.serviceRoutes[0].target = payload.listen;
  assert.equal(
    grpcField({ ...copy, name: "copy", listen: payload.listen }),
    "serviceRoutes",
  );
  assert.equal(payload.grpc.serviceRoutes?.[0].target, "127.0.0.1:23456");
});

test("private gRPC upstream scope accepts only the approved canonical range and never changes the listener scope", async () => {
  const m = await import(path.href);
  const draft = m.grpcDraft();
  Object.assign(draft, {
    name: "office",
    serverName: "office.example",
    version: "private-upstream-h2-v1",
    upstreamCIDR: "192.168.8.0/24",
    target: "192.168.8.20:4001",
  });
  const spec = m.grpcPayload(draft);
  assert.equal(spec.grpc.upstreamCIDR, "192.168.8.0/24");
  assert.deepEqual(m.decodeGrpcSpec(spec), spec);
  assert.equal(
    m.grpcField({ ...draft, target: "192.168.9.20:4001" }),
    "target",
  );
  assert.equal(
    m.grpcField({ ...draft, listen: "192.168.8.20:4001" }),
    "listen",
  );
  assert.equal(
    m.grpcField({ ...draft, upstreamCIDR: "192.168.8.20/24" }),
    "upstreamCIDR",
  );
  assert.equal(
    m.grpcField({ ...draft, upstreamCIDR: "0.0.0.0/0" }),
    "upstreamCIDR",
  );
  assert.equal(
    m.decodeGrpcSpec({
      ...spec,
      grpc: { ...spec.grpc, version: "loopback-h2-v1" },
    }),
    null,
  );
});

test("private gRPC client ingress always requires an explicit TLS host and source ranges", async () => {
  const m = await import(path.href);
  const draft = m.grpcDraft();
  Object.assign(draft, {
    name: "remote-clients",
    serverName: "upstream.local",
    listen: "192.168.88.21:24420",
    frontendProtocol: "https",
    httpHost: "front.fixture:24420",
    frontendSourceCIDRs: ["192.168.88.22/32"],
  });
  const spec = m.grpcPayload(draft);
  assert.deepEqual(m.decodeGrpcSpec(spec), spec);
  assert.deepEqual(m.grpcCopyDraft(spec)?.frontendSourceCIDRs, []);
  assert.equal(
    m.grpcField({ ...draft, frontendProtocol: "" }),
    "frontendProtocol",
  );
  assert.equal(
    m.grpcField({ ...draft, frontendSourceCIDRs: ["0.0.0.0/0"] }),
    "frontendSourceCIDRs",
  );
  assert.equal(m.grpcField({ ...draft, frontendSourceCIDRs: [] }), "listen");
});
