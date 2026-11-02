import test from "node:test";
import assert from "node:assert/strict";
import {
  fixturePayload,
  pendingFixtureJobs,
  fixtureOutcome,
  reviewImpact,
  reviewRecovery,
} from "../src/ddns-model.ts";

test("fixture payload contains only explicit simulated provider parameters", () => {
  const draft = {
    name: "local-ddns",
    endpoint: "127.0.0.1:16674",
    domain: "home.example.test",
    ipv4: "192.0.2.8",
    ipv6: "2001:db8::8",
    ttl: 300,
  };
  const payload = fixturePayload(draft);
  assert.deepEqual(payload, {
    kind: "ddns",
    name: draft.name,
    enabled: true,
    listen: "",
    target: "",
    ddns: {
      provider: "fixture-v1",
      endpoint: draft.endpoint,
      domain: draft.domain,
      ipv4: draft.ipv4,
      ipv6: draft.ipv6,
      ttl: 300,
    },
  });
  assert.equal(
    reviewImpact({ after: payload, operation: "ddns.fixture_sync" }),
    "ddnsSyncImpact",
  );
  assert.equal(reviewImpact({ after: payload }), "ddnsConfigImpact");
});
test("unknown HTTP200 jobs remain unresolved and survive fresh state projection", () => {
  const jobs = [
    {
      operation: "ddns.fixture_sync",
      id: "unknown",
      status: "unknown",
      planId: "plan-a",
    },
    {
      operation: "ddns.fixture_sync",
      id: "running",
      status: "running",
      planId: "plan-b",
    },
    {
      operation: "ddns.fixture_sync",
      id: "done",
      status: "succeeded",
      planId: "plan-c",
    },
    {
      operation: "tcp.configure",
      id: "other",
      status: "unknown",
      planId: "plan-d",
    },
  ];
  assert.deepEqual(
    pendingFixtureJobs(jobs).map((j) => j.id),
    ["unknown", "running"],
  );
  assert.equal(fixtureOutcome(jobs[0]), "unknown");
  assert.equal(fixtureOutcome(jobs[1]), "unknown");
  assert.equal(fixtureOutcome(jobs[2]), "succeeded");
  assert.equal(fixtureOutcome({ status: "failed" }), "failed");
  assert.equal(fixtureOutcome({ status: "future-status" }), "unknown");
});

test("simulated updates recover by readback, never by a configuration rollback hint", () => {
  assert.equal(
    reviewRecovery({ operation: "ddns.fixture_sync" }),
    "ddnsVerifyBoundary",
  );
  assert.equal(reviewRecovery({}), "recovery");
});
