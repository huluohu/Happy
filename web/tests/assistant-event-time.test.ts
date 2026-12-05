import test from "node:test";
import assert from "node:assert/strict";
import { projectAssistantEvents } from "../src/assistant-event-model.ts";
const job = (at: string, n = 1) => ({
  id: n.toString(16).padStart(48, "0"),
  at,
  status: "unknown",
});
test("event timestamps compare offsets and nanoseconds as exact instants", () => {
  const a = job("2026-11-18T08:00:00.000000002+08:00", 1);
  const b = job("2026-11-17T23:00:00.000000001-01:00", 2);
  assert.deepEqual(
    projectAssistantEvents([a, b]).map((x) => x.id),
    [a.id, b.id],
  );
});
test("event timestamp validation rejects invalid dates and numeric offsets", () => {
  for (const at of [
    "2026-02-29T00:00:00+08:00",
    "2026-04-31T00:00:00Z",
    "2026-11-18T24:00:00Z",
    "2026-11-18T00:00:60Z",
    "2026-11-18T00:00:00+24:00",
    "2026-11-18T00:00:00-08:60",
    "2026-11-18T00:00:00.0000000001Z",
    "2026-11-18T00:00:00+0800",
    "2026-11-18T00:00:00Z\n",
  ]) {
    assert.deepEqual(projectAssistantEvents([job(at)]), [], at);
  }
  for (const at of [
    "2024-02-29T23:59:59.1+23:59",
    "2026-01-01T00:00:00-23:59",
    "0001-01-01T00:00:00Z",
  ]) {
    assert.equal(projectAssistantEvents([job(at)])[0]?.at, at);
  }
});

test("event help discloses the bounded candidate subset in every locale", async () => {
  const { assistantEventText } = await import(
    "../src/assistant-event-locales.ts"
  );
  for (const text of Object.values(assistantEventText)) {
    assert.match(text.help, /256/);
    assert.match(text.help, /20/);
  }
});
