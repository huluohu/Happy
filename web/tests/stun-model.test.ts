import assert from "node:assert/strict";
import test from "node:test";
import {
  stunDraft,
  stunPayload,
  stunField,
  stunError,
  StunApproval,
} from "../src/stun-model.ts";
import { localeKeys, messages } from "../src/locales.ts";
import { observationHistoryPage } from "../src/job-history-model.ts";
import type { Plan, Job } from "../src/api.ts";
test("passive STUN payload is exact, detached and disabled by default", () => {
  const d = stunDraft();
  d.name = "local";
  const p = stunPayload(d);
  assert.deepEqual(Object.keys(p).sort(), ["enabled", "kind", "name", "stun"]);
  assert.equal(p.enabled, false);
  d.server = "[::1]:16675";
  assert.equal(p.stun?.server, "127.0.0.1:16675");
});
test("STUN canonical local endpoints and bounded numeric fields", () => {
  const d = { ...stunDraft(), name: "local" };
  assert.equal(stunField(d), null);
  for (const server of [
    "localhost:16675",
    "127.0.0.2:16675",
    "127.0.0.1:80",
    "127.0.0.1:016675",
    "[0:0:0:0:0:0:0:1]:16675",
    "8.8.8.8:3478",
  ])
    assert.equal(stunField({ ...d, server }), "server");
  assert.equal(stunField({ ...d, server: "[::1]:65535" }), null);
  for (const timeoutMs of [499, 3001, NaN, 500.5])
    assert.equal(stunField({ ...d, timeoutMs }), "timeoutMs");
  for (const attempts of [0, 4, 1.5])
    assert.equal(stunField({ ...d, attempts }), "attempts");
});
const plan = {
  id: "p",
  version: 2,
  operation: "stun.binding",
  after: stunPayload({ ...stunDraft(), name: "local", enabled: true }),
  before: null,
  expires: "2030-01-01T00:00:00Z",
  digest: "digest",
} as Plan;
test("single approved submission becomes read-only while running or unknown; strict original receipt required", () => {
  const a = new StunApproval();
  a.review(plan, "key");
  assert.deepEqual(a.execution(0), { planId: "p", key: "key", confirm: true });
  a.submitted = true;
  assert.throws(() => a.execution(0));
  assert.equal(
    a.resolve({ id: "j", planId: "other", status: "succeeded" } as Job),
    false,
  );
  assert.equal(
    a.resolve({ id: "", planId: "p", status: "succeeded" } as Job),
    false,
  );
  assert.equal(
    a.resolve({
      id: "j",
      planId: "p",
      operation: "stun.binding",
      status: "running",
    } as Job),
    false,
  );
  assert.equal(a.jobId, "j");
  assert.ok(a.plan);
  const b = new StunApproval();
  b.restore(a.recovery()!);
  assert.throws(() => b.execution(0));
  assert.equal(
    b.resolve({
      id: "j",
      planId: "p",
      operation: "stun.binding",
      status: "unknown",
    } as Job),
    false,
  );
  assert.equal(
    b.resolve({
      id: "j",
      planId: "p",
      operation: "stun.binding",
      status: "failed",
    } as Job),
    true,
  );
  assert.equal(b.plan, null);
});
test("expired plans never execute, and configuration receipts require the exact successor version", () => {
  const a = new StunApproval();
  a.review({ ...plan, expires: "2020-01-01T00:00:00Z" }, "key");
  assert.throws(() => a.execution(), /plan_expired/);
  a.review({ ...plan, operation: undefined }, "config-key");
  a.submitted = true;
  assert.equal(
    a.resolve({
      id: "config-job",
      planId: "p",
      status: "succeeded",
      version: 4,
    } as Job),
    false,
  );
  assert.equal(
    a.resolve({
      id: "other-job",
      planId: "p",
      status: "succeeded",
      version: 3,
    } as Job),
    false,
  );
  assert.equal(
    a.resolve({
      id: "config-job",
      planId: "p",
      status: "succeeded",
      version: 3,
    } as Job),
    true,
  );
});
test("RAM recovery detaches mutable plan and observation identity without restoring execution", () => {
  const a = new StunApproval();
  a.review(plan, "original-key");
  a.submitted = true;
  const recovery = a.recovery()!;
  recovery.plan!.after.stun!.server = "[::1]:65535";
  assert.equal(a.plan!.after.stun!.server, "127.0.0.1:16675");
  const b = new StunApproval();
  b.restore(recovery);
  recovery.plan!.after.name = "changed";
  assert.equal(b.plan!.after.name, "local");
  assert.throws(() => b.execution(0), /outcome_unknown/);
});
test("only a freshly verified exact persisted unknown may be acknowledged, and old approval stays consumed", () => {
  const a = new StunApproval();
  a.review(plan, "old-key");
  a.submitted = true;
  a.jobId = "j";
  const original = {
    id: "j",
    planId: "p",
    service: "local",
    operation: "stun.binding",
    status: "unknown",
    code: "interrupted",
  } as Job;
  for (const change of [
    { id: "wrong" },
    { planId: "wrong" },
    { service: "wrong" },
    { service: undefined },
    { operation: "other" },
    { status: "running" },
    { code: "persistence_uncertain" },
    { code: undefined },
  ]) {
    a.verifyUnknown(original, { ...original, ...change });
    assert.equal(a.canAcknowledge(original, false), false);
  }
  a.verifyUnknown(original, null);
  assert.equal(a.canAcknowledge(original, false), false);
  a.verifyUnknown(original, original);
  assert.equal(a.canAcknowledge(original, true), false);
  assert.equal(a.acknowledgeUnknown(original, true), false);
  assert.equal(
    a.acknowledgeUnknown({ ...original, status: "running" }, false),
    false,
  );
  a.verifyUnknown(original, original);
  assert.equal(a.acknowledgeUnknown(original, false), true);
  assert.equal(a.plan, null);
  assert.equal(original.status, "unknown");
  assert.equal(a.acknowledged(original), true);
  assert.throws(() => a.execution(0));
  assert.throws(() => a.review(plan, "new-key"), /approval_binding/);
  const restored = new StunApproval();
  restored.restore(a.recovery()!);
  assert.equal(restored.acknowledged(original), true);
  assert.equal(restored.canAcknowledge(original, false), false);
  restored.review({ ...plan, id: "fresh-plan" }, "fresh-key");
  assert.equal(restored.execution(0).planId, "fresh-plan");
});
test("history alone cannot authorize acknowledgement or clear another current receipt", () => {
  const historical = {
    id: "old-job",
    planId: "old-plan",
    service: "local",
    operation: "stun.binding",
    status: "unknown",
    code: "interrupted",
  } as Job;
  const a = new StunApproval();
  a.verifyUnknown(historical, historical);
  assert.equal(a.acknowledgeUnknown(historical, false), false);
  a.review(plan, "current-key");
  a.submitted = true;
  a.jobId = "current-job";
  a.verifyUnknown(historical, historical);
  assert.equal(a.acknowledgeUnknown(historical, false), false);
  assert.equal(a.plan?.id, "p");
  assert.equal(a.key, "current-key");
});
test("bound original interrupted receipt remains visible beyond the recent twenty jobs", () => {
  const bound = {
    id: "original",
    planId: "bound",
    operation: "stun.binding",
    status: "unknown",
    code: "interrupted",
  } as Job;
  const history = [
    bound,
    ...Array.from(
      { length: 30 },
      (_, i) =>
        ({
          id: "new-" + i,
          planId: "p-" + i,
          operation: "stun.binding",
          status: "succeeded",
        }) as Job,
    ),
  ];
  const page = observationHistoryPage(history, "stun.binding", "", 1, "bound");
  assert.equal(page.rows.length, 20);
  assert.deepEqual(page.pinned, [bound]);
  assert.equal(page.rows[0]?.id, "new-29");
  assert.equal(page.rows[19]?.id, "new-10");
  const next = observationHistoryPage(history, "stun.binding", "", 2);
  assert.deepEqual(next.pinned, [bound]);
  assert.equal(next.rows.length, 10);
  assert.equal(next.rows[9]?.id, "new-0");
});

test("TCP STUN is explicit and capped at one send without changing legacy UDP payload", () => {
  const udp = { ...stunDraft(), name: "local" };
  assert.equal(stunPayload(udp).stun?.transport, undefined);
  const tcp = { ...udp, transport: "tcp" as const };
  assert.equal(stunField(tcp), null);
  assert.equal(stunPayload(tcp).stun?.transport, "tcp");
  assert.equal(stunField({ ...tcp, attempts: 2 }), "attempts");
});

test("unknown STUN history explains interruption and persistence uncertainty without implying retry", () => {
  assert.equal(stunError("interrupted"), "stunInterrupted");
  assert.equal(stunError("persistence_uncertain"), "stunPersistenceUncertain");
  for (const locale of localeKeys) {
    const interrupted = messages[locale][stunError("interrupted")];
    const uncertain = messages[locale][stunError("persistence_uncertain")];
    assert.ok(interrupted && uncertain);
    assert.notEqual(interrupted, uncertain);
    assert.notEqual(uncertain, messages[locale].stunFailed);
  }
  assert.match(
    messages.en[stunError("interrupted")],
    /outcome is unknown.*will not replay/i,
  );
  assert.match(
    messages.en[stunError("persistence_uncertain")],
    /durable outcome.*check status/i,
  );
  assert.equal(stunError("unexpected-response"), "stunFailed");
});

test("an explicit UDP profile belongs only to its original service", () => {
  const draft = { ...stunDraft(), name: "original" };
  const saved = stunPayload(draft);
  saved.stun!.transport = "udp";
  assert.equal(stunPayload(draft, saved).stun?.transport, "udp");
  assert.equal(
    stunPayload({ ...draft, name: "new" }, saved).stun?.transport,
    undefined,
  );
  assert.equal(stunPayload(draft).stun?.transport, undefined);
  assert.equal(saved.stun!.transport, "udp");
});
