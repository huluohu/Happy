import test from "node:test";
import assert from "node:assert/strict";
import { AuditPager } from "../src/audit-model.ts";
const page = (service: string, nextCursor = "", cursor = "cursor-one") => ({
  cursor,
  entries: [
    {
      id: service,
      jobId: "job-fixture",
      actor: "actor-fixture",
      service,
      action: "tcp.configure",
      status: "succeeded",
      at: "2026-10-29T00:00:00Z",
    },
  ],
  snapshotAt: "2026-10-29T00:00:00Z",
  nextCursor,
});
test("a stale or logged-out audit response cannot replace the current authorized page", () => {
  const pager = new AuditPager();
  const old = pager.begin({ service: "alpha" });
  const latest = pager.begin({ service: "beta" });
  assert.equal(pager.accept(latest, page("beta")), true);
  assert.equal(pager.accept(old, page("alpha")), false);
  assert.equal(pager.page?.entries[0].service, "beta");
  const pending = pager.begin({ service: "beta" });
  pager.reset();
  assert.equal(pager.accept(pending, page("beta")), false);
  assert.equal(pager.page, null);
});
test("pagination and export use committed filters, preserve snapshot cursors and ignore edited drafts", () => {
  const pager = new AuditPager();
  const draft = { service: "alpha", limit: 25 };
  const first = pager.begin(draft);
  draft.service = "beta";
  assert.equal(pager.accept(first, page("alpha", "cursor-two")), true);
  assert.equal(pager.active?.service, "alpha");
  const next = pager.next();
  assert.equal(next.query.service, "alpha");
  assert.equal(next.query.cursor, "cursor-two");
  pager.accept(next, page("alpha", "", "cursor-two"));
  assert.equal(pager.history.length, 1);
  const previous = pager.previous();
  assert.equal(previous.query.cursor, "cursor-one");
  pager.accept(previous, page("alpha", "cursor-two"));
  assert.equal(pager.history.length, 0);
});
test("failed page requests retain the last page and do not corrupt its export identity", () => {
  const pager = new AuditPager();
  const first = pager.begin({ service: "alpha" });
  pager.accept(first, page("alpha", "cursor-two"));
  const next = pager.next();
  pager.reject(next, "invalid_audit_cursor");
  assert.equal(pager.page?.entries[0].service, "alpha");
  assert.equal(pager.active?.cursor, "cursor-one");
  assert.equal(pager.history.length, 0);
  assert.equal(pager.loading, false);
  assert.equal(pager.error, "invalid_audit_cursor");
});

test("a stale unauthorized error has no authority over a newer login", () => {
  const pager = new AuditPager();
  const old = pager.begin({ service: "alpha" });
  pager.reset();
  const current = pager.begin({ service: "beta" });
  pager.accept(current, page("beta"));
  assert.equal(pager.reject(old, "unauthorized"), false);
  assert.equal(pager.page?.entries[0].service, "beta");
  assert.equal(pager.error, "");
});
