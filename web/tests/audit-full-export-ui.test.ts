import test from "node:test";
import assert from "node:assert/strict";
import {
  auditFullFilter,
  auditFullDraftMatches,
} from "../src/audit-full-export-ui.ts";
test("fresh full-export DTO excludes page ownership and matches applied filter timestamps", () => {
  const active = {
    service: "a",
    action: "save",
    status: "succeeded",
    from: "2026-11-16T00:00:00.000Z",
    until: "2026-11-17T00:00:00.000Z",
    cursor: "secret-cursor",
    limit: 100,
  };
  assert.deepEqual(auditFullFilter(active), {
    service: "a",
    action: "save",
    status: "succeeded",
    from: active.from,
    until: active.until,
  });
  assert.equal(
    auditFullDraftMatches(
      { ...active, from: "2026-11-16T00:00:00Z", limit: 25 },
      active,
    ),
    true,
  );
  assert.equal(
    auditFullDraftMatches({ ...active, from: "invalid" }, active),
    false,
  );
  assert.equal(
    auditFullDraftMatches({ ...active, status: "failed" }, active),
    false,
  );
  assert.equal(auditFullDraftMatches({}, null), false);
  assert.deepEqual(
    auditFullFilter({ cursor: "private", limit: 25, service: "" }),
    {},
  );
});
