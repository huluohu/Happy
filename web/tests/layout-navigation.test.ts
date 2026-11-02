import test from "node:test";
import assert from "node:assert/strict";
import {
  destinations,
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
