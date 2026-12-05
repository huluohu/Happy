import test from "node:test";
import assert from "node:assert/strict";
import {
  jobHistoryPage,
  jobHistoryStatuses,
  type JobHistoryCriteria,
} from "../src/job-history-model.ts";

const all: JobHistoryCriteria = { service: "", status: "", idPrefix: "" };
const jobs = [
  { id: "run.[1]", service: "docs", status: "failed", actor: "other" },
  { id: "runX1", service: "docs", status: "succeeded", actor: "run.[" },
  { id: "run.[2]", service: "other", status: "failed", actor: "other" },
  { id: "RUN.[3]", service: "docs", status: "failed", actor: "other" },
  { id: "run.[4]", service: "docs", status: "failed", actor: "other" },
  { id: "unscoped", status: "future-status", actor: "other" },
];
const ids = (criteria: Partial<JobHistoryCriteria>) =>
  jobHistoryPage(jobs, { ...all, ...criteria }, 1).rows.map((j) => j.id);

test("empty criteria preserve copied reverse append order and twenty-row page contract", () => {
  assert.deepEqual(ids({}), [
    "unscoped",
    "run.[4]",
    "RUN.[3]",
    "run.[2]",
    "runX1",
    "run.[1]",
  ]);
  const page = jobHistoryPage([], all, 19);
  assert.deepEqual(page, {
    rows: [],
    page: 1,
    pages: 1,
    start: 0,
    end: 0,
    total: 0,
  });
});

test("service, status and literal ID prefix combine with AND before paging", () => {
  assert.deepEqual(
    ids({ service: "docs", status: "failed", idPrefix: "run.[" }),
    ["run.[4]", "run.[1]"],
  );
  assert.deepEqual(ids({ service: "other", status: "succeeded" }), []);
});

test("surrounding criteria whitespace trims without changing case or canonical IDs", () => {
  assert.deepEqual(
    ids({ service: " docs \t", status: " failed\n", idPrefix: " run.[ " }),
    ["run.[4]", "run.[1]"],
  );
  assert.deepEqual(ids({ service: "Docs" }), []);
  assert.deepEqual(ids({ status: "FAILED" }), []);
  assert.deepEqual(ids({ idPrefix: "RUN" }), ["RUN.[3]"]);
  assert.deepEqual(ids({ idPrefix: "run.[4]" }), ["run.[4]"]);
  assert.deepEqual(
    ids({ service: " \n", status: "\t", idPrefix: " " }),
    ids({}),
  );
});

test("regex metacharacters are literal prefixes, never patterns or substring search", () => {
  assert.deepEqual(ids({ idPrefix: "run.[" }), [
    "run.[4]",
    "run.[2]",
    "run.[1]",
  ]);
  for (const prefix of [".*", "^run", "[", "[4]", "run.+", "run\\"]) {
    assert.deepEqual(ids({ idPrefix: prefix }), [], prefix);
  }
});

test("ID search excludes actor, digest, plan, code, payload and nested values", () => {
  const row = {
    id: "real-id",
    status: "failed",
    actor: "needle",
    digest: "needle",
    planId: "needle",
    code: "needle",
    payload: { id: "needle" },
  };
  assert.equal(
    jobHistoryPage([row], { ...all, idPrefix: "needle" }, 1).total,
    0,
  );
  assert.equal(
    jobHistoryPage([row], { ...all, idPrefix: "real-id" }, 1).total,
    1,
  );
});

test("missing services match only all services; novel statuses match exactly", () => {
  assert.deepEqual(ids({ status: "future-status" }), ["unscoped"]);
  assert.deepEqual(ids({ service: "docs", status: "future-status" }), []);
  assert.deepEqual(ids({ service: "doc" }), []);
  assert.deepEqual(ids({ status: "fail" }), []);
});

for (const [field, limit] of [
  ["service", 48],
  ["status", 64],
  ["idPrefix", 128],
] as const) {
  test(`${field} accepts its exact UTF-16 bound and fails closed beyond it before trimming`, () => {
    const value = "x".repeat(limit);
    const row = {
      id: field === "idPrefix" ? value : "id",
      service: field === "service" ? value : "docs",
      status: field === "status" ? value : "failed",
    };
    assert.equal(jobHistoryPage([row], { ...all, [field]: value }, 1).total, 1);
    for (const excess of [
      value + "x",
      " ".repeat(limit + 1),
      " " + value + " ",
    ]) {
      assert.equal(
        jobHistoryPage([row], { ...all, [field]: excess }, 1).total,
        0,
      );
    }
  });
}

test("prefix bounds count UTF-16 code units rather than Unicode code points", () => {
  const id = "😀".repeat(64);
  const row = { id, status: "failed" };
  assert.equal(jobHistoryPage([row], { ...all, idPrefix: id }, 1).total, 1);
  assert.equal(
    jobHistoryPage([row], { ...all, idPrefix: id + "😀" }, 1).total,
    0,
  );
});

test("filtering precedes twenty-row paging and clamps empty and terminal ranges", () => {
  const loaded = Array.from({ length: 83 }, (_, i) => ({
    id: `id-${i}`,
    service: i % 2 ? "other" : "docs",
    status: "failed",
    at: i % 3,
  }));
  const criteria = { ...all, service: "docs" };
  assert.deepEqual(
    jobHistoryPage(loaded, criteria, 2).rows.map((j) => j.id),
    [
      "id-42",
      "id-40",
      "id-38",
      "id-36",
      "id-34",
      "id-32",
      "id-30",
      "id-28",
      "id-26",
      "id-24",
      "id-22",
      "id-20",
      "id-18",
      "id-16",
      "id-14",
      "id-12",
      "id-10",
      "id-8",
      "id-6",
      "id-4",
    ],
  );
  const last = jobHistoryPage(loaded, criteria, 99);
  assert.deepEqual(last, {
    rows: [loaded[2], loaded[0]],
    page: 3,
    pages: 3,
    start: 41,
    end: 42,
    total: 42,
  });
  assert.deepEqual(jobHistoryPage(loaded, { ...all, service: "absent" }, 9), {
    rows: [],
    page: 1,
    pages: 1,
    start: 0,
    end: 0,
    total: 0,
  });
});

test("10000 loaded jobs remain bounded and deterministic without timestamp sorting", () => {
  const loaded = Array.from({ length: 10000 }, (_, i) => ({
    id: `id-${i}`,
    service: i % 2 ? "odd" : "even",
    status: "failed",
    at: 10000 - i,
  }));
  const page = jobHistoryPage(loaded, all, 500);
  assert.equal(page.rows.length, 20);
  assert.equal(page.rows[0].id, "id-19");
  assert.equal(page.rows[19].id, "id-0");
  assert.deepEqual(
    [page.page, page.pages, page.start, page.end, page.total],
    [500, 500, 9981, 10000, 10000],
  );
  const filtered = jobHistoryPage(loaded, { ...all, service: "even" }, 500);
  assert.deepEqual(
    [
      filtered.page,
      filtered.pages,
      filtered.start,
      filtered.end,
      filtered.total,
    ],
    [250, 250, 4981, 5000, 5000],
  );
  assert.equal(filtered.rows[19].id, "id-0");
});

test("status options use the full loaded set and retain an absent explicit selection", () => {
  assert.deepEqual(jobHistoryStatuses(jobs), [
    "failed",
    "succeeded",
    "future-status",
  ]);
  assert.deepEqual(jobHistoryStatuses(jobs, "gone"), [
    "failed",
    "succeeded",
    "future-status",
    "gone",
  ]);
  assert.deepEqual(jobHistoryStatuses(jobs, "failed"), [
    "failed",
    "succeeded",
    "future-status",
  ]);
  assert.deepEqual(jobHistoryStatuses([], "gone"), ["gone"]);
  assert.deepEqual(jobHistoryStatuses([{ id: "empty", status: "" }]), []);
});

test("deeply frozen source rows and criteria stay untouched and projection arrays detach", () => {
  const source = Object.freeze(
    jobs.map((j) =>
      Object.freeze({ ...j, payload: Object.freeze({ id: "private" }) }),
    ),
  );
  const before = JSON.stringify(source);
  const criteria = Object.freeze({ ...all, service: "docs", status: "failed" });
  const page = jobHistoryPage(source, criteria, 1);
  assert.deepEqual(
    page.rows.map((j) => j.id),
    ["run.[4]", "RUN.[3]", "run.[1]"],
  );
  page.rows.pop();
  const options = jobHistoryStatuses(source, "gone");
  options.pop();
  assert.equal(JSON.stringify(source), before);
  assert.equal(criteria.service, "docs");
  assert.equal(jobHistoryPage(source, criteria, 1).total, 3);
});
