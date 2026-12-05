import test from "node:test";
import assert from "node:assert/strict";
import { decodeMCPList } from "../src/mcp-model.ts";
const expiry = "2026-11-18T12:00:00.000000001Z";
const item = {
  id: "a".repeat(48),
  planId: "b".repeat(48),
  names: ["alpha"],
  expires: expiry,
  configVersion: 2,
  status: "active",
};
const list = {
  processId: "c".repeat(48),
  observedAt: "2026-11-18T12:00:00Z",
  available: true,
  configVersion: 2,
  items: [item],
};
test("independent conflicting grants for one consumed plan cannot become risk evidence", () => {
  assert.throws(() =>
    decodeMCPList({
      ...list,
      items: [
        { ...item, status: "revoked" },
        { ...item, id: "d".repeat(48) },
      ],
    }),
  );
});
test("independent active grant at observed expiry contradicts permanent-retirement evidence", () => {
  assert.throws(() => decodeMCPList({ ...list, observedAt: expiry }));
});
