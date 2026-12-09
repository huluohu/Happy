import assert from "node:assert/strict";
import test from "node:test";
import { projectBackendPoolObservation } from "../src/backend-pool-model.ts";

const primaryExpiry = "2026-12-09T10:00:02Z";
const backupExpiry = "2026-12-09T10:00:04Z";
const pool = {
  mode: "priority",
  code: "available",
  selected: 1,
  members: [
    {
      target: "127.0.0.1:18081",
      code: "healthy",
      status: 200,
      expiresAt: primaryExpiry,
    },
    {
      target: "127.0.0.1:18082",
      code: "healthy",
      status: 200,
      expiresAt: backupExpiry,
    },
  ],
};

test("expired HTTP pool observations retire only their own selected member", () => {
  const before = projectBackendPoolObservation(
    pool,
    Date.parse(primaryExpiry) - 1,
  );
  assert.equal(before.view.selected, 1);
  assert.equal(before.nextExpiry, Date.parse(primaryExpiry));
  const first = projectBackendPoolObservation(pool, Date.parse(primaryExpiry));
  assert.equal(first.nextExpiry, Date.parse(backupExpiry));
  assert.equal(first.view.selected, undefined);
  assert.equal(first.view.code, "available");
  assert.deepEqual(
    first.view.members.map((m) => m.code),
    ["stale", "healthy"],
  );
  const both = projectBackendPoolObservation(pool, Date.parse(backupExpiry));
  assert.deepEqual(
    both.view.members.map((m) => m.code),
    ["stale", "stale"],
  );
  assert.equal(both.view.code, "stale");
  assert.equal(both.nextExpiry, undefined);
  assert.equal(pool.selected, 1);
  assert.deepEqual(
    pool.members.map((m) => m.code),
    ["healthy", "healthy"],
  );
});

test("expired evidence does not promote backups in primary-only mode or override server failure", () => {
  const now = Date.parse(primaryExpiry);
  const primaryOnly = projectBackendPoolObservation(
    { ...pool, mode: "primary" },
    now,
  );
  assert.equal(primaryOnly.view.code, "stale");
  assert.equal(primaryOnly.view.selected, undefined);
  for (const code of ["unavailable", "stopped", "revoked"]) {
    const authoritative = projectBackendPoolObservation({ ...pool, code }, now);
    assert.equal(authoritative.view.code, code);
  }
});
