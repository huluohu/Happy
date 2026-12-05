import test from "node:test";
import assert from "node:assert/strict";
import { assistantServiceReviewMatches } from "../src/assistant-operation-model.ts";
const before = {
  name: "alpha",
  kind: "tcp" as const,
  enabled: true,
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
};
const intent = {
  kind: "service.set-enabled" as const,
  name: "alpha",
  enabled: false,
};
const plan = {
  id: "a".repeat(48),
  actor: "owner",
  version: 7,
  identityVersion: 3,
  before,
  after: { ...before, enabled: false },
  expires: "2026-11-18T18:00:00Z",
  digest: "b".repeat(64),
  cancelled: false,
};
test("explicit service review matches exactly one target and preserves full policy", () => {
  assert.equal(assistantServiceReviewMatches(plan, intent, before, 7, 3), true);
  for (const mutated of [
    { ...plan, version: 8 },
    { ...plan, id: "not-a-plan" },
    { ...plan, digest: "bad" },
    { ...plan, actor: null },
    { ...plan, expires: "tomorrow" },
    { ...plan, wol: { target: "other" } },
    { ...plan, identityVersion: 4 },
    { ...plan, cancelled: true },
    { ...plan, before: null },
    { ...plan, operation: "restore" },
    { ...plan, restoreVersion: 1 },
    { ...plan, after: { ...plan.after, target: "127.0.0.1:22" } },
    { ...plan, after: { ...plan.after, extraPolicy: true } },
  ])
    assert.equal(
      assistantServiceReviewMatches(mutated, intent, before, 7, 3),
      false,
    );
  assert.equal(
    assistantServiceReviewMatches(
      plan,
      { ...intent, enabled: true },
      before,
      7,
      3,
    ),
    false,
  );
  assert.equal(
    assistantServiceReviewMatches(
      plan,
      intent,
      { ...before, target: "changed" },
      7,
      3,
    ),
    false,
  );
});
test("only established TCP UDP runtime defaults are equivalent; no field is discarded", () => {
  assert.equal(
    assistantServiceReviewMatches(
      {
        ...plan,
        after: { ...plan.after, tcpMaxConnections: 64, tcpIdleSeconds: 60 },
      },
      intent,
      before,
      7,
      3,
    ),
    true,
  );
  const udp = { ...before, kind: "udp" as const };
  assert.equal(
    assistantServiceReviewMatches(
      {
        ...plan,
        before: udp,
        after: {
          ...udp,
          enabled: false,
          udpIdleSeconds: 30,
          udpMaxSessions: 32,
        },
      },
      intent,
      udp,
      7,
      3,
    ),
    true,
  );
  assert.equal(
    assistantServiceReviewMatches(
      { ...plan, after: { ...plan.after, tcpMaxConnections: 32 } },
      intent,
      before,
      7,
      3,
    ),
    false,
  );
  assert.equal(
    assistantServiceReviewMatches(
      { ...plan, operation: null },
      intent,
      before,
      7,
      3,
    ),
    false,
  );
});

test("captured native 1f UDP preview preserves nondefault limits and RFC3339Nano offset", async () => {
  const { readFile } = await import("node:fs/promises");
  const captured = JSON.parse(
    await readFile(
      new URL("./fixtures/assistant-native-udp-review.json", import.meta.url),
      "utf8",
    ),
  );
  assert.equal(
    assistantServiceReviewMatches(
      captured,
      { kind: "service.set-enabled", name: captured.after.name, enabled: true },
      captured.before,
      captured.version,
      captured.identityVersion,
    ),
    true,
  );
  assert.equal(
    assistantServiceReviewMatches(
      { ...captured, after: { ...captured.after, udpMaxSessions: 32 } },
      { kind: "service.set-enabled", name: captured.after.name, enabled: true },
      captured.before,
      captured.version,
      captured.identityVersion,
    ),
    false,
  );
});

test("core omitempty zero identity is allowed only for matching zero context, never null", () => {
  const zero = { ...plan } as Record<string, unknown>;
  delete zero.identityVersion;
  assert.equal(assistantServiceReviewMatches(zero, intent, before, 7, 0), true);
  assert.equal(
    assistantServiceReviewMatches(zero, intent, before, 7, 3),
    false,
  );
  assert.equal(
    assistantServiceReviewMatches(
      { ...zero, identityVersion: null },
      intent,
      before,
      7,
      0,
    ),
    false,
  );
});
