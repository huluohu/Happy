import test from "node:test";
import assert from "node:assert/strict";
import {
  destinations,
  drawerTabBoundary,
  groups,
  readNavigation,
  pageSlice,
} from "../src/navigation-model.ts";
test("reference navigation covers seven groups and every module once", () => {
  assert.equal(groups.length, 7);
  assert.deepEqual(
    destinations
      .filter((d) => d.module)
      .map((d) => d.module)
      .sort(),
    Array.from({ length: 27 }, (_, i) => `M${String(i + 1).padStart(2, "0")}`),
  );
  assert.equal(
    new Set(destinations.map((d) => d.id)).size,
    destinations.length,
  );
});
test("file browser is represented as partial implementation", () => {
  const files = destinations.filter(
    (destination) => destination.id === "files",
  );
  assert.equal(files.length, 1);
  assert.equal(files[0]?.module, "M25");
  assert.equal(files[0]?.status, "partial");
});
test("storage has exactly one M12 destination with partial implementation", () => {
  const storage = destinations.filter(
    (destination) =>
      destination.id === "storage" || destination.module === "M12",
  );
  assert.equal(storage.length, 1);
  assert.equal(storage[0]?.id, "storage");
  assert.equal(storage[0]?.module, "M12");
  assert.equal(storage[0]?.status, "partial");
});
test("navigation persists only allowlisted presentation state", () => {
  assert.deepEqual(
    readNavigation(
      '{"version":1,"collapsed":true,"expanded":["system","bad","system"],"token":"secret"}',
    ),
    { version: 1, collapsed: true, expanded: ["system"] },
  );
});
test("list paging clamps after a smaller dataset and stays bounded", () => {
  assert.deepEqual(pageSlice([1, 2, 3, 4, 5], 99, 2), {
    rows: [5],
    page: 3,
    pages: 3,
    start: 5,
    end: 5,
    total: 5,
  });
  assert.deepEqual(pageSlice([], 2, 10), {
    rows: [],
    page: 1,
    pages: 1,
    start: 0,
    end: 0,
    total: 0,
  });
});

test("10000 retained jobs have exact terminal page bounds without mutating append order", () => {
  const source = Array.from({ length: 10000 }, (_, index) => ({
    id: `job-${String(index).padStart(8, "0")}-authorized`,
  }));
  const originalOrder = source.map((job) => job.id);
  const reversed = [...source].reverse();
  const terminal = pageSlice(reversed, 500, 20);
  assert.equal(terminal.start, 9981);
  assert.equal(terminal.end, 10000);
  assert.equal(terminal.total, 10000);
  assert.equal(terminal.page, 500);
  assert.equal(terminal.pages, 500);
  assert.equal(
    terminal.page === terminal.pages,
    true,
    "native next disabled condition; this is not a mounted-button assertion",
  );
  assert.equal(terminal.rows.length, 20);
  assert.deepEqual(terminal.rows, source.slice(0, 20).reverse());
  assert.equal(terminal.rows.at(-1)!.id, source[0]!.id);
  assert.deepEqual(pageSlice(reversed, 501, 20), terminal);
  assert.deepEqual(
    source.map((job) => job.id),
    originalOrder,
  );
});
test("owner-only management destinations are hidden without confusing self-service passkeys", async () => {
  const m = await import("../src/navigation-model.ts");
  for (const id of [
    "auth",
    "dlna",
    "webdav",
    "rclone",
    "ftp",
    "terminal",
    "identity",
    "docker",
  ])
    assert.equal(m.ownerManagementDestination(id), true);
  for (const id of ["passkey", "profile", "sessions", "overview"])
    assert.equal(m.ownerManagementDestination(id), false);
});

test("drawer Tab boundaries ignore roving controls outside sequential stops", () => {
  const stops = [true, true, true, false, false]; // drawer close, navigation, account trigger, account popup
  assert.equal(drawerTabBoundary(stops, 2, false), 0);
  assert.equal(drawerTabBoundary(stops, 4, false), 0);
  assert.equal(drawerTabBoundary(stops, 0, true), 2);
  assert.equal(drawerTabBoundary(stops, 3, true), null);
  assert.equal(drawerTabBoundary(stops, 1, false), null);
  assert.equal(drawerTabBoundary([false], 0, false), null);
});
