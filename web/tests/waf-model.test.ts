import test from "node:test";
import assert from "node:assert/strict";
import {
  wafPolicyDraft,
  parseWAFPolicy,
  parseWAFView,
  parseWAFStage,
  parseWAFPlan,
  wafEligibleService,
  wafSame,
  wafDetachedReceipt,
  wafReceiptKey,
  wafReceiptJob,
  restoreWAFRecovery,
  wafContextSame,
  canPrepareRestartRecovery,
  wafDefiniteRejection,
} from "../src/waf-model.ts";
export const context = () => ({
  session: "a".repeat(64),
  owner: "b".repeat(64),
  identity: 3,
  version: 7,
  active: true,
  current: true,
  allowed: true,
  blocked: false,
});
export const spec = () => ({
  name: "protected-http",
  kind: "http",
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  enabled: true,
});
export const view = () => ({
  service: "protected-http",
  version: 7,
  enabled: false,
  status: "unconfigured",
  digest: "",
  engine: "coraza-v3.8.1",
  revision: 0,
  historyLimit: 8,
  versions: [],
  requests: 0,
  blocked: 0,
  last: { digest: "", mode: "", blocked: false, matches: null },
  restartLocked: false,
  ledgerRemaining: 16,
});
export const stage = () => ({
  id: "1".repeat(48),
  service: "protected-http",
  digest: "d".repeat(64),
  version: 7,
  expires: new Date(Date.now() + 100000).toISOString(),
});
export const plan = () => ({
  id: "2".repeat(48),
  actor: "e".repeat(64),
  operation: "http.waf",
  identityVersion: 3,
  version: 7,
  before: spec(),
  after: spec(),
  expires: new Date(Date.now() + 100000).toISOString(),
  digest: "c".repeat(64),
  cancelled: false,
  waf: {
    service: "protected-http",
    enabled: true,
    digest: "d".repeat(64),
    engine: "coraza-v3.8.1",
    mode: "detect",
    rules: 1,
    exceptions: 0,
    specDigest: "f".repeat(64),
    restartRestore: false,
    policy: wafPolicyDraft(),
  },
});
export const job = () => ({
  id: "3".repeat(48),
  planId: "2".repeat(48),
  actor: "actor-" + "e".repeat(24),
  operation: "http.waf",
  service: "protected-http",
  digest: "c".repeat(64),
  status: "succeeded",
  version: 8,
  at: "2026-11-17T10:20:30Z",
});
test("typed policy guards exact rules, exceptions and budgets without directive ingress", () => {
  const p = parseWAFPolicy(wafPolicyDraft());
  assert.equal(p.mode, "detect");
  for (const patch of [
    { version: "future" },
    { mode: "off" },
    { rules: [] },
    { maxConcurrent: 17 },
    { maxHeaderBytes: 1023 },
    { timeoutMillis: 5001 },
    { include: "/etc/passwd" },
  ])
    assert.throws(() => parseWAFPolicy({ ...p, ...patch }));
  for (const pattern of [
    'x" "id:2,exec:/tmp/x',
    "x\\n",
    "x\nSecRuleEngine Off",
    "%{REQUEST_HEADERS}",
  ])
    assert.throws(() =>
      parseWAFPolicy({
        ...p,
        rules: [
          { id: 1001, phase: 2, variable: "ARGS", operator: "rx", pattern },
        ],
      }),
    );
  assert.throws(() =>
    parseWAFPolicy({
      ...p,
      rules: [
        {
          id: 1001,
          phase: 1,
          variable: "REQUEST_BODY",
          operator: "detectSQLi",
        },
      ],
    }),
  );
  const withException = {
    ...p,
    exceptions: [
      {
        method: "POST",
        path: "/exact",
        ruleIDs: [1001],
        reason: "specific endpoint",
      },
    ],
  };
  assert.ok(parseWAFPolicy(withException));
  assert.throws(() =>
    parseWAFPolicy({
      ...p,
      exceptions: [{ ...withException.exceptions[0], path: "/%65xact" }],
    }),
  );
  assert.throws(() =>
    parseWAFPolicy({
      ...p,
      exceptions: [{ ...withException.exceptions[0], ruleIDs: [9999] }],
    }),
  );
});
test("only actual HTTP proxy services are eligible, not future protocols or sidecars", () => {
  assert.ok(wafEligibleService(spec()));
  for (const patch of [
    { kind: "grpc" },
    { kind: "webdav" },
    { kind: "rclone" },
    { kind: "static" },
    { httpAction: "text" },
    { httpAction: "redirect" },
    { webSocket: true },
    { httpTransfer: {} },
    { grpc: {} },
    { httpText: {} },
    { httpRedirectURL: "https://other.test" },
  ])
    assert.equal(wafEligibleService({ ...spec(), ...patch }), false);
});
test("read/stage/review are exact, version and policy bound, detached", () => {
  const v = parseWAFView(view(), "protected-http", 7);
  assert.deepEqual(v.last.matches, []);
  assert.equal(
    parseWAFStage(stage(), "protected-http", 7).digest,
    "d".repeat(64),
  );
  const expected = {
    service: spec(),
    version: 7,
    identityVersion: 3,
    enabled: true,
    policy: wafPolicyDraft(),
    policyDigest: "d".repeat(64),
    restartRestore: false,
    rollbackRevision: 0,
  };
  const p = parseWAFPlan(plan(), expected);
  assert.ok(wafSame(p.waf.policy, parseWAFPolicy(wafPolicyDraft())));
  for (const patch of [
    { version: 8 },
    { operation: "waf.configure" },
    { after: { ...spec(), target: "127.0.0.1:19999" } },
    { restoreVersion: 0 },
    { wol: {} },
    { cancelled: true },
  ])
    assert.throws(() => parseWAFPlan({ ...plan(), ...patch }, expected));
  assert.throws(() =>
    parseWAFView({ ...view(), engine: "coraza-v4" }, "protected-http", 7),
  );
  assert.throws(() =>
    parseWAFView({ ...view(), service: "other" }, "protected-http", 7),
  );
  assert.throws(() =>
    parseWAFView({ ...view(), secret: "header" }, "protected-http", 7),
  );
  assert.throws(() =>
    parseWAFStage({ ...stage(), version: 8 }, "protected-http", 7),
  );
});
test("receipt recovery cannot rebase authority, carry keys/plans or settle foreign proof", () => {
  const r = wafDetachedReceipt(
    parseWAFPlan(plan(), {
      service: spec(),
      version: 7,
      identityVersion: 3,
      enabled: true,
      policy: wafPolicyDraft(),
      policyDigest: "d".repeat(64),
      restartRestore: false,
      rollbackRevision: 0,
    }),
    context(),
  );
  assert.equal(wafReceiptJob(r, job(), context())?.status, "succeeded");
  assert.equal(
    wafReceiptJob(r, { ...job(), service: "other" }, context()),
    null,
  );
  assert.equal(
    wafReceiptJob(r, job(), { ...context(), owner: "c".repeat(64) }),
    null,
  );
  assert.equal(wafReceiptJob(r, job(), { ...context(), identity: 2 }), null);
  assert.ok(wafReceiptJob(r, job(), { ...context(), identity: 4 }));
  const key = wafReceiptKey(r);
  assert.equal(key.identityVersion, 3);
  const restored = restoreWAFRecovery({ receipts: [r] });
  assert.equal(restored?.[0]?.state, "unknown");
  for (const extra of [
    { key: "secret" },
    { plan: plan() },
    { actor: "e".repeat(64) },
  ])
    assert.equal(restoreWAFRecovery({ receipts: [{ ...r, ...extra }] }), null);
  assert.equal(restoreWAFRecovery({ receipts: [r, r] }), null);
});
test("restart recovery proof is explicit current owner service read and never generic ignoreBlocked", () => {
  const old = wafDetachedReceipt(
    parseWAFPlan(plan(), {
      service: spec(),
      version: 7,
      identityVersion: 3,
      enabled: true,
      policy: wafPolicyDraft(),
      policyDigest: "d".repeat(64),
      restartRestore: false,
      rollbackRevision: 0,
    }),
    context(),
  );
  const read = parseWAFView(
    { ...view(), status: "unknown", restartLocked: true },
    "protected-http",
    7,
  );
  const proof = {
    read,
    service: spec(),
    readContext: context(),
    context: context(),
    receipts: [old],
    fresh: true,
  };
  assert.ok(canPrepareRestartRecovery(proof));
  for (const patch of [
    { fresh: false },
    { read: { ...read, restartLocked: false } },
    { read: { ...read, ledgerRemaining: 0 } },
    { service: { ...spec(), kind: "grpc" } },
    { context: { ...context(), blocked: true } },
    { context: { ...context(), owner: "c".repeat(64) } },
    { context: { ...context(), version: 8 } },
  ])
    assert.equal(canPrepareRestartRecovery({ ...proof, ...patch }), false);
  assert.ok(wafContextSame(context(), context()));
  assert.equal(wafContextSame(context(), { ...context(), identity: 4 }), false);
  assert.ok(wafDefiniteRejection("approval_expired", 400));
  for (const code of [
    "outcome_unknown",
    "connection_unknown",
    "storage_failed",
    "persistence_uncertain",
    "redacted",
  ])
    assert.equal(wafDefiniteRejection(code), false);
});

test("Go-generated wire types, including ruleIDs and ruleID, are the UI contract", async () => {
  const { readFileSync } = await import("node:fs");
  const wire = JSON.parse(
    readFileSync(new URL("./fixtures/waf-wire.json", import.meta.url), "utf8"),
  );
  assert.ok(parseWAFPolicy(wire.policy));
  assert.ok(parseWAFView(wire.view, "protected-http", 7));
  assert.ok(parseWAFStage(wire.stage, "protected-http", 7));
  assert.ok(
    parseWAFPlan(wire.plan, {
      service: spec(),
      version: 7,
      identityVersion: 3,
      enabled: true,
      policy: wire.policy,
      policyDigest: wire.stage.digest,
      restartRestore: false,
      rollbackRevision: 0,
    }),
  );
});

test("WAF definite rejection binds exact transport HTTP status, including execute storage_limit", () => {
  for (const [code, status] of [
    ["unauthorized", 401],
    ["forbidden", 403],
    ["approval_binding", 403],
    ["config_conflict", 409],
    ["storage_limit", 400],
    ["approval_expired", 400],
  ] as const) {
    assert.equal(wafDefiniteRejection(code, status), true);
    for (const wrong of [undefined, 200, 500, 503, status === 400 ? 401 : 400])
      assert.equal(
        wafDefiniteRejection(code, wrong),
        false,
        code + ":" + wrong,
      );
  }
  for (const code of [
    "storage_failed",
    "outcome_unknown",
    "approval_consumed",
    "plan_missing",
    "idempotency_conflict",
  ])
    assert.equal(wafDefiniteRejection(code, 400), false);
});

test("Go stage/review expiry permits canonical numeric offsets without normalizing impossible dates", () => {
  const expires = "2099-01-01T08:00:00.123456789+08:00";
  assert.equal(
    parseWAFStage({ ...stage(), expires }, "protected-http", 7).expires,
    expires,
  );
  for (const bad of [
    "2099-02-31T08:00:00+08:00",
    "2099-01-01T08:00:00+24:00",
    "2099-01-01T25:00:00+08:00",
    "2099-01-01T08:00:60Z",
    "2099-01-01T08:00:00+0800",
  ])
    assert.throws(() =>
      parseWAFStage({ ...stage(), expires: bad }, "protected-http", 7),
    );
  const r = wafDetachedReceipt(plan(), context());
  assert.equal(
    restoreWAFRecovery({
      receipts: [
        { ...r, jobId: "8".repeat(48), jobAt: "2026-11-17T18:00:00+08:00" },
      ],
    }),
    null,
    "Job time grammar stays UTC only",
  );
});
