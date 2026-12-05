import test from "node:test";
import assert from "node:assert/strict";
import { projectAssistantEvents } from "../src/assistant-event-model.ts";
const job = (n = 1) => ({
  id: n.toString(16).padStart(48, "0"),
  at: "2026-11-18T08:00:00Z",
  service: "alpha",
  operation: "",
  status: "succeeded",
});
test("allowlist excludes raw secrets and preserves uncertainty", () => {
  const rows = projectAssistantEvents([
    {
      ...job(),
      actor: "SECRET",
      digest: "SECRET",
      mcpGrant: { token: "SECRET" },
      operation: "SECRET",
      code: "SECRET",
      status: "unknown",
    },
  ]);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].operation, "other");
  assert.equal(rows[0].status, "unknown");
  assert.equal(rows[0].code, "other");
  assert.ok(!JSON.stringify(rows).includes("SECRET"));
  assert.deepEqual(Object.keys(rows[0]).sort(), [
    "at",
    "code",
    "id",
    "operation",
    "service",
    "status",
  ]);
});
test("strict fields, genuine event times, bounds and latest duplicate", () => {
  assert.equal(
    projectAssistantEvents([
      null,
      {},
      { ...job(), id: "x" },
      { ...job(), at: "2026-02-31T00:00:00Z" },
      { ...job(), status: "SECRET" },
    ]).length,
    0,
  );
  const badService = projectAssistantEvents([
    { ...job(), service: "/secret/path" },
  ]);
  assert.equal(badService[0].service, null);
  const rows = projectAssistantEvents([
    ...Array.from({ length: 30 }, (_, i) => job(i + 1)),
    { ...job(30), status: "unknown" },
  ]);
  assert.equal(rows.length, 20);
  assert.equal(rows.find((r) => r.id === job(30).id)?.status, "unknown");
  assert.equal(new Set(rows.map((r) => r.id)).size, 20);
});
test("canonical service names and actual config.restore operation remain readable", () => {
  const rows = projectAssistantEvents([
    { ...job(), service: "9-My_Service", operation: "config.restore" },
  ]);
  assert.equal(rows[0].service, "9-My_Service");
  assert.equal(rows[0].operation, "restore");
});
