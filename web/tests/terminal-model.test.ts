import test from "node:test";
import assert from "node:assert/strict";
import {
  decodeTerminalStatus,
  decodeTerminalReview,
  decodeTerminalTicket,
  terminalInputFrame,
  terminalResizeFrame,
  terminalTicketFrame,
} from "../src/terminal-model.ts";
const profile = {
  name: "upper",
  programSHA256: "a".repeat(64),
  binding: "b".repeat(64),
};
test("terminal closed status rejects aliases, unknowns, duplicate profiles and future runtime", () => {
  const valid = {
    available: true,
    version: 0,
    profiles: [profile],
    sessions: [],
    remaining: 64,
    isolation: "fixed-profile-service-uid-not-os-sandbox",
  };
  assert.equal(decodeTerminalStatus(valid).profiles[0].name, "upper");
  for (const bad of [
    { ...valid, version: null },
    { ...valid, extra: true },
    { ...valid, profiles: [profile, profile] },
    { ...valid, isolation: "sandbox" },
  ])
    assert.throws(() => decodeTerminalStatus(bad));
});
test("terminal review binds exact approved command identity and operation", () => {
  const valid = {
    id: "c".repeat(48),
    operation: "terminal.start",
    sessionId: "d".repeat(48),
    profile,
    version: 0,
    configVersion: 1,
    identityVersion: 1,
    rows: 24,
    cols: 80,
    expires: "2026-11-17T00:00:00Z",
    digest: "e".repeat(64),
  };
  assert.equal(decodeTerminalReview(valid).profile.binding, profile.binding);
  for (const bad of [
    { ...valid, rows: 0 },
    { ...valid, profile: { ...profile, args: [] } },
    { ...valid, operation: "terminal.shell" },
    { ...valid, expires: "tomorrow" },
    { ...valid, version: null },
  ])
    assert.throws(() => decodeTerminalReview(bad));
});
test("terminal ticket is exact and frames never place ticket in URL", () => {
  const ticket = decodeTerminalTicket({
    token: "a".repeat(64),
    sessionId: "b".repeat(48),
    expires: "2026-11-17T00:00:00Z",
  });
  assert.equal(terminalTicketFrame(ticket.token).length, 65);
  assert.deepEqual([...terminalResizeFrame(24, 80)], [1, 0, 24, 0, 80]);
  assert.equal(terminalInputFrame("hello\n")[0], 0);
  for (const input of ["", "x".repeat(4097)])
    assert.throws(() => terminalInputFrame(input));
  assert.throws(() => terminalResizeFrame(1, 80));
  assert.throws(() => terminalTicketFrame("X".repeat(64)));
  assert.throws(() => decodeTerminalTicket({ ...ticket, token: null }));
});

test("terminal receipt binds original plan and does not treat unknown as success", async () => {
  const { decodeTerminalJob } = await import("../src/terminal-model.ts");
  const review = decodeTerminalReview({
    id: "c".repeat(48),
    operation: "terminal.start",
    sessionId: "d".repeat(48),
    profile,
    version: 0,
    configVersion: 1,
    identityVersion: 1,
    rows: 24,
    cols: 80,
    expires: "2026-11-17T00:00:00Z",
    digest: "e".repeat(64),
  });
  const job = {
    operation: review.operation,
    service: review.sessionId,
    planId: review.id,
    id: "f".repeat(48),
    actor: "actor-" + "1".repeat(24),
    digest: review.digest,
    status: "unknown",
    version: 1,
    at: "2026-11-17T00:00:00Z",
    code: "persistence_uncertain",
  };
  assert.equal(decodeTerminalJob(job, review).status, "unknown");
  for (const bad of [
    { ...job, planId: "a".repeat(48) },
    { ...job, status: "succeeded" },
    { ...job, actor: "raw-private-owner" },
    { ...job, code: "arbitrary" },
  ])
    assert.throws(() => decodeTerminalJob(bad, review));
});

test("terminal actual HTTPS fixture decodes with schema31 without private state fields", async () => {
  const { readFileSync } = await import("node:fs");
  const { decodeTerminalJob } = await import("../src/terminal-model.ts");
  const fixture = JSON.parse(
    readFileSync(
      new URL("./fixtures/terminal-wire.json", import.meta.url),
      "utf8",
    ),
  );
  const review = decodeTerminalReview(fixture.review);
  assert.equal(
    decodeTerminalStatus(fixture.status).sessions[0].id,
    review.sessionId,
  );
  assert.deepEqual(
    decodeTerminalJob(fixture.receipt, review),
    decodeTerminalJob(fixture.state.jobs[0], review),
  );
  assert.equal(fixture.state.schema, 31);
  assert.equal(Object.hasOwn(fixture.state, "terminal"), false);
  assert.equal(Object.hasOwn(fixture.receipt, "key"), false);
});

test("terminal detached recovery never carries execution material or clears unrelated evidence", async () => {
  const m = await import("../src/terminal-model.ts");
  const review = m.decodeTerminalReview({
    id: "c".repeat(48),
    operation: "terminal.start",
    sessionId: "d".repeat(48),
    profile,
    version: 0,
    configVersion: 1,
    identityVersion: 1,
    rows: 24,
    cols: 80,
    expires: "2026-11-17T00:00:00Z",
    digest: "e".repeat(64),
  });
  const e = m.terminalEvidence(review, {
    ownerStamp: "1".repeat(64),
    sessionStamp: "2".repeat(64),
    identityVersion: 1,
    configVersion: 1,
  });
  assert.ok(!Object.hasOwn(e, "review") && !Object.hasOwn(e, "key"));
  assert.throws(() =>
    m.decodeTerminalEvidence({ ...e, key: "k-" + "3".repeat(32) }),
  );
  const other = m.decodeTerminalEvidence({
    ...e,
    planId: "f".repeat(48),
    sessionId: "a".repeat(48),
  });
  const combined = m.mergeTerminalRecovery([e], { receipts: [other] });
  assert.equal(combined.length, 2);
  assert.equal(m.mergeTerminalRecovery(combined, { receipts: [] }).length, 2);
  assert.throws(() => m.mergeTerminalRecovery(combined, null));
  const job = m.decodeTerminalPublicJob({
    operation: e.operation,
    service: e.sessionId,
    planId: e.planId,
    id: "4".repeat(48),
    actor: "actor-" + "5".repeat(24),
    digest: e.digest,
    status: "succeeded",
    version: e.version,
    at: "2026-11-17T00:00:00Z",
  });
  const pinned = m.pinTerminalEvidence(e, job);
  assert.equal(m.terminalEvidenceKey(e), m.terminalEvidenceKey(pinned));
  assert.throws(() =>
    m.terminalReceiptJob({ ...job, id: "6".repeat(48) }, pinned),
  );
  assert.throws(() =>
    m.terminalReceiptJob({ ...job, actor: "actor-" + "6".repeat(24) }, pinned),
  );
  assert.throws(() =>
    m.terminalReceiptJob({ ...job, at: "2026-11-17T00:00:01Z" }, pinned),
  );
  assert.equal(
    m.mergeTerminalRecovery([pinned], { receipts: [e] })[0].jobId,
    pinned.jobId,
  );
});
