import test from "node:test";
import assert from "node:assert/strict";
import {
  decodeWebDAVSpec,
  webdavPayload,
  webdavDraft,
  webdavField,
  parseWebDAVResources,
  parseWebDAVInitPlan,
  parseWebDAVReaderAliases,
  parseWebDAVConfigurationPlan,
  webdavReceipt,
  webdavReceiptJob,
  parseWebDAVJob,
} from "../src/webdav-model.ts";
import { businessAuthError } from "../src/business-auth-model.ts";
import { serviceDraft, servicePayload } from "../src/service-payload.ts";
const copy = <T>(x: T): T => JSON.parse(JSON.stringify(x));
const subject = {
  username: "alice",
  subjectID: "davsub-" + "1".repeat(32),
  retired: false,
};
const limits = {
  MaxFileBytes: 67108864,
  MaxTotalBytes: 268435456,
  MaxEntries: 1024,
};
const context = {
  sessionStamp: "a".repeat(64),
  ownerStamp: "b".repeat(64),
  identityVersion: 4,
};
const resource = {
  resourceID: "dav-" + "2".repeat(32),
  service: "private-dav",
  phase: "ready",
  status: "succeeded",
  code: "",
  planID: "3".repeat(48),
  subjects: [subject],
  limits,
  blocked: false,
};
const plan = {
  id: "4".repeat(48),
  operation: "webdav.initialize",
  version: 0,
  identityVersion: 4,
  resourceID: resource.resourceID,
  service: resource.service,
  subjects: [subject],
  limits,
  schemaFloor: 22,
  expiresAt: new Date(Date.now() + 60000).toISOString(),
  digest: "5".repeat(64),
};
const spec = {
  kind: "webdav",
  name: "private-dav",
  listen: "127.0.0.1:23001",
  target: "",
  enabled: false,
  frontendProtocol: "https",
  httpHost: "dav.test:23001",
  httpPathPrefix: "/dav",
  httpAuth: { version: "rebuild-v1", mode: "basic" },
  webdav: {
    version: "private-dav-v1",
    resourceID: resource.resourceID,
    maxRequestBytes: 1048576,
    requestTimeoutSeconds: 120,
  },
};
test("WebDAV resources and preview bind exact subjects fixed limits and main/identity version", () => {
  assert.deepEqual(parseWebDAVResources([resource]), [resource]);
  assert.deepEqual(
    parseWebDAVInitPlan(plan, "private-dav", ["alice"], 0, 4),
    plan,
  );
  for (const change of [
    { ...resource, limits: { ...limits, MaxEntries: 2048 } },
    { ...resource, subjects: [subject, subject] },
    { ...resource, blocked: "false" },
    { ...resource, path: "/tmp" },
    { ...resource, phase: "ready", status: "unknown" },
  ])
    assert.throws(() => parseWebDAVResources([change]));
  for (const change of [
    { ...plan, version: 1 },
    { ...plan, identityVersion: 5 },
    { ...plan, service: "other" },
    { ...plan, subjects: [{ ...subject, username: "other" }] },
    { ...plan, schemaFloor: 21 },
    { ...plan, extra: true },
  ])
    assert.throws(() =>
      parseWebDAVInitPlan(change, "private-dav", ["alice"], 0, 4),
    );
  assert.throws(() => parseWebDAVResources([resource, resource]));
});
test("WebDAV reader plans cannot widen to another writer or an independent writable account", () => {
  const reader = {
    username: "reader",
    subjectID: "davsub-" + "8".repeat(32),
    readOnlyFor: "alice",
    retired: false,
  };
  const approved = [{ username: "reader", owner: "alice" }];
  assert.deepEqual(
    parseWebDAVReaderAliases("reader=alice", ["alice"]),
    approved,
  );
  for (const value of [
    "reader=unknown",
    "alice=alice",
    "reader=alice\nreader=alice",
  ])
    assert.equal(parseWebDAVReaderAliases(value, ["alice"]), null);
  const preview = { ...plan, subjects: [subject, reader] };
  assert.deepEqual(
    parseWebDAVInitPlan(preview, "private-dav", ["alice"], 0, 4, approved),
    preview,
  );
  for (const change of [
    { ...reader, readOnlyFor: undefined },
    { ...reader, readOnlyFor: "unknown" },
    { ...reader, readOnlyFor: "reader" },
  ]) {
    assert.throws(() =>
      parseWebDAVInitPlan(
        { ...preview, subjects: [subject, JSON.parse(JSON.stringify(change))] },
        "private-dav",
        ["alice"],
        0,
        4,
        approved,
      ),
    );
  }
  assert.throws(() =>
    parseWebDAVResources([
      { ...resource, subjects: [{ ...subject, retired: true }, reader] },
    ]),
  );
  assert.deepEqual(
    parseWebDAVResources([
      {
        ...resource,
        subjects: [
          { ...subject, retired: true },
          { ...reader, retired: true },
        ],
      },
    ])[0]?.subjects.length,
    2,
  );
});
test("WebDAV dedicated Spec is detached strict TLS Basic targetless config, ordinary editor refuses it", () => {
  const decoded = decodeWebDAVSpec(spec);
  assert.deepEqual(decoded, spec);
  assert.ok(decoded);
  decoded.webdav.maxRequestBytes = 2;
  assert.equal(spec.webdav.maxRequestBytes, 1048576);
  const draft = webdavDraft(spec as never);
  assert.deepEqual(webdavPayload(draft, resource as never), spec);
  for (const change of [
    { ...spec, target: "127.0.0.1:23002" },
    { ...spec, frontendProtocol: undefined },
    { ...spec, httpPathPrefix: "/" },
    { ...spec, httpHost: "dav.test:23002" },
    { ...spec, httpAuth: { version: "rebuild-v1", mode: "session" } },
    {
      ...spec,
      httpAuth: {
        version: "rebuild-v1",
        mode: "basic",
        excludedPaths: ["/free"],
      },
    },
    { ...spec, httpStripPrefix: true },
    { ...spec, webdav: { ...spec.webdav, ResourceID: resource.resourceID } },
    { ...spec, network: { mode: "private-v1" } },
  ])
    assert.equal(decodeWebDAVSpec(change), null);
  assert.throws(() => serviceDraft(spec as never), /webdav_dedicated/);
  assert.throws(() => servicePayload(spec as never), /webdav_dedicated/);
  assert.equal(
    businessAuthError({ version: "rebuild-v1", mode: "basic" }, "webdav"),
    null,
  );
  assert.equal(
    businessAuthError({ version: "rebuild-v1", mode: "session" }, "webdav"),
    "business-auth-mode",
  );
  assert.equal(
    businessAuthError(
      { version: "rebuild-v1", mode: "basic", excludedPaths: ["/free"] },
      "webdav",
    ),
    "business-auth-excluded",
  );
});
test("WebDAV generic config review is exact before/after and never upgrades create to update", () => {
  const config = {
    id: "6".repeat(48),
    actor: "7".repeat(64),
    version: 2,
    identityVersion: 4,
    before: null,
    after: spec,
    expires: new Date(Date.now() + 60000).toISOString(),
    digest: "8".repeat(64),
    cancelled: false,
  };
  assert.deepEqual(
    parseWebDAVConfigurationPlan(config, spec as never, undefined, 2, 4),
    config,
  );
  for (const change of [
    { ...config, before: spec },
    { ...config, after: { ...spec, enabled: true } },
    { ...config, version: 3 },
    { ...config, cancelled: true },
    { ...config, secret: "never" },
  ])
    assert.throws(() =>
      parseWebDAVConfigurationPlan(change, spec as never, undefined, 2, 4),
    );
});
test("WebDAV typed receipt accepts version zero initializer and rejects wrong/double/malformed proof", () => {
  const evidence = webdavReceipt(plan as never, context, "initialization");
  const job = {
    id: "9".repeat(48),
    planId: plan.id,
    operation: plan.operation,
    service: plan.service,
    actor: "actor-" + "a".repeat(24),
    digest: plan.digest,
    status: "succeeded",
    version: 0,
    at: new Date().toISOString(),
  };
  assert.deepEqual(webdavReceiptJob(evidence, [job]), job);
  for (const change of [
    { ...job, digest: "b".repeat(64) },
    { ...job, operation: "" },
    { ...job, version: 1 },
    { ...job, status: "succeeded", code: "interrupted" },
    { ...job, actor: "owner" },
    { ...job, key: "forbidden" },
  ])
    assert.equal(webdavReceiptJob(evidence, [change]), null);
  assert.equal(webdavReceiptJob(evidence, [job, job]), null);
  assert.equal(
    parseWebDAVJob({ ...job, status: "failed", code: "listen_failed" }),
    null,
  );
  assert.ok(
    parseWebDAVJob({
      ...job,
      status: "unknown",
      code: "initialization_unconfirmed",
    }),
  );
  assert.ok(!JSON.stringify(evidence).includes("subjects"));
  assert.ok(!JSON.stringify(evidence).includes("resourceID"));
  assert.ok(!JSON.stringify(evidence).includes("key"));
  const config = { ...plan, operation: undefined, after: spec, version: 2 };
  assert.equal(
    webdavReceipt(config as never, context, "configuration").version,
    3,
  );
  assert.deepEqual(copy(evidence), evidence);
});

test("WebDAV closed receipt rejects explicit null instead of treating it as omitted", () => {
  const job = {
    id: "9".repeat(48),
    planId: plan.id,
    operation: "",
    service: plan.service,
    actor: "actor-" + "a".repeat(24),
    digest: plan.digest,
    status: "succeeded",
    version: 1,
    at: new Date().toISOString(),
  };
  assert.equal(parseWebDAVJob({ ...job, operation: null }), null);
  assert.equal(parseWebDAVJob({ ...job, code: null }), null);
});

test("WebDAV recovery is closed bounded detached and refuses duplicate or contradictory plan evidence", async () => {
  const { parseWebDAVRecovery } = await import("../src/webdav-model.ts");
  const e = webdavReceipt(plan as never, context, "initialization");
  const decoded = parseWebDAVRecovery([e]);
  assert.deepEqual(decoded, [e]);
  decoded[0]!.service = "changed";
  assert.equal(e.service, "private-dav");
  for (const value of [
    null,
    {},
    [e, e],
    Array(65).fill(e),
    [{ ...e, operation: null }],
    [{ ...e, version: null }],
    [{ ...e, identityVersion: 0 }],
    [{ ...e, ownerStamp: "owner" }],
    [{ ...e, planId: "nothex" }],
    [{ ...e, key: "not-allowed" }],
    [{ ...e, subjects: [] }],
    [e, { ...e, digest: "f".repeat(64) }],
  ])
    assert.throws(() => parseWebDAVRecovery(value));
});

test("WebDAV rejects invalid HTTP endpoints before staging credentials", () => {
  const draft = { ...webdavDraft(spec as never), enabled: true };
  const suffix = ":23001";
  const domain = [
    "a".repeat(63),
    "b".repeat(63),
    "c".repeat(63),
    "d".repeat(61),
  ].join(".");
  for (const host of [
    "nas",
    "dav.localhost",
    "127.0.0.1",
    "192.168.1.25",
    domain + "x",
  ]) {
    const bad = { ...draft, httpHost: host + suffix };
    assert.equal(webdavField(bad), "httpHost", host);
    assert.throws(() => webdavPayload(bad, resource as never));
  }
  for (const host of ["nas.lan", "nas-2.home.arpa", "xn--bcher-kva.test"]) {
    assert.equal(webdavField({ ...draft, httpHost: host + suffix }), null);
  }
  const good = {
    ...draft,
    httpHost: domain + suffix,
    httpPathPrefix: "/" + "a".repeat(255),
  };
  assert.equal(webdavField(good), null);
  assert.equal(
    webdavPayload(good, resource as never).httpPathPrefix,
    good.httpPathPrefix,
  );
  const long = { ...good, httpPathPrefix: good.httpPathPrefix + "a" };
  assert.equal(webdavField(long), "httpPathPrefix");
  assert.throws(() => webdavPayload(long, resource as never));
});
