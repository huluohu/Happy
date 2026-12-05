import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { projectAssistantEvents } from "../src/assistant-event-model.ts";
const actual = JSON.parse(
  readFileSync(
    new URL("./fixtures/assistant-events-04350-jobs.json", import.meta.url),
    "utf8",
  ),
);
test("independent actual 04350 PublicState job timestamps with RFC3339Nano offset are preserved", () => {
  const jobs = actual.jobs;
  const rows = projectAssistantEvents(jobs);
  assert.equal(rows.length, jobs.length);
  for (const j of jobs) assert.equal(rows.find((r) => r.id === j.id)?.at, j.at);
});
test("independent submillisecond timestamps sort newest first regardless of source ordering", () => {
  const newer = {
    id: "a".repeat(48),
    service: "alpha",
    status: "unknown",
    at: "2026-11-18T08:00:00.000000002Z",
  };
  const older = {
    ...newer,
    id: "b".repeat(48),
    at: "2026-11-18T08:00:00.000000001Z",
  };
  assert.deepEqual(
    projectAssistantEvents([newer, older]).map((r) => r.id),
    [newer.id, older.id],
  );
});
