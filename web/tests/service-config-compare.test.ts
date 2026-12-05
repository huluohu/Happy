/* eslint-disable @typescript-eslint/no-explicit-any -- Structural JSON mutations exercise the comparison boundary. */
import test from "node:test";
import assert from "node:assert/strict";
import {
  goReportText,
  reportDocument,
} from "./helpers/service-config-report.ts";
const wire = await import("../src/service-config-wire.ts").catch(() => null);
const model = await import("../src/service-config-compare.ts").catch(
  () => null,
);
function parse(value: unknown) {
  assert.ok(wire, "shared strict decoder exists");
  return wire.parseServiceConfigReport(
    typeof value === "string" ? value : JSON.stringify(value),
  );
}
function compare(current: unknown, local: unknown) {
  assert.ok(model, "pure comparison exists");
  return model.compareServiceConfigReports(parse(current), parse(local));
}
test("structural object-key order and report metadata are not configuration drift", () => {
  const local = JSON.parse(goReportText);
  local.version = 0;
  local.generatedAt = "2001-01-01T00:00:00Z";
  function reverseKeys(value: any): any {
    if (Array.isArray(value)) return value.map(reverseKeys);
    if (value && typeof value === "object")
      return Object.fromEntries(
        Object.entries(value)
          .reverse()
          .map(([key, item]) => [key, reverseKeys(item)]),
      );
    return value;
  }
  assert.deepEqual(compare(goReportText, reverseKeys(local)), {
    rows: [
      { name: "alpha", status: "equal", fields: [] },
      { name: "beta", status: "equal", fields: [] },
    ],
  });
});
test("different JSON string escapes and whitespace compare as decoded values", () => {
  const text = JSON.stringify(reportDocument());
  const escaped = JSON.stringify(reportDocument(), null, 2).replaceAll(
    "alpha",
    "\\u0061lpha",
  );
  assert.notEqual(text, escaped);
  assert.deepEqual(compare(text, escaped).rows, [
    { name: "alpha", status: "equal", fields: [] },
  ]);
});
test("all public top-level and nested leaves produce only their top-level changed field name", () => {
  const document = JSON.parse(goReportText),
    paths: string[][] = [];
  function visit(value: any, path: string[]) {
    if (value && typeof value === "object") {
      for (const key of Object.keys(value)) visit(value[key], [...path, key]);
    } else if (path[0] !== "name" && path[0] !== "kind") paths.push(path);
  }
  visit(document.services[0], []);
  paths.push(["kind"]);
  for (const path of paths) {
    const local = structuredClone(document);
    let object = local.services[0];
    for (const key of path.slice(0, -1)) object = object[key];
    const key = path.at(-1)!,
      value = object[key];
    object[key] =
      path[0] === "kind"
        ? "tcp"
        : typeof value === "boolean"
          ? !value
          : typeof value === "number"
            ? value + 1
            : value + "changed";
    assert.deepEqual(
      compare(document, local),
      {
        rows: [
          { name: "alpha", status: "changed", fields: [path[0]] },
          { name: "beta", status: "equal", fields: [] },
        ],
      },
      path.join("."),
    );
  }
});
test("array order remains significant for nested objects and scalar lists", () => {
  for (const field of ["httpResponseHeaders", "backendPool", "httpCORS"]) {
    const current = JSON.parse(goReportText);
    if (field === "httpResponseHeaders")
      current.services[0][field][0].value = "first";
    if (field === "backendPool")
      current.services[0][field].targets[0].target = "first";
    if (field === "httpCORS") current.services[0][field].origins[0] = "first";
    const local = structuredClone(current),
      item = local.services[0][field];
    (Array.isArray(item)
      ? item
      : field === "backendPool"
        ? item.targets
        : item.origins
    ).reverse();
    assert.deepEqual(compare(current, local).rows[0], {
      name: "alpha",
      status: "changed",
      fields: [field],
    });
  }
});
test("both directions distinguish omitted, null, empty and explicit default representations", () => {
  const base = reportDocument(),
    variants = [
      [{}, { webSocket: false }, ["webSocket"]],
      [{}, { tcpIdleSeconds: 0 }, ["tcpIdleSeconds"]],
      [{}, { site: "" }, ["site"]],
      [{}, { httpResponseHeaders: [] }, ["httpResponseHeaders"]],
      [
        { backendDNS: { resolver: "", addresses: null } },
        { backendDNS: { resolver: "", addresses: [] } },
        ["backendDNS"],
      ],
      [
        { httpCORS: { origins: null, methods: null } },
        { httpCORS: { origins: [], methods: [] } },
        ["httpCORS"],
      ],
      [
        { staticPolicy: { version: "", cacheMode: "" } },
        { staticPolicy: { version: "", cacheMode: "", indexFiles: [] } },
        ["staticPolicy"],
      ],
      [
        {
          backendPool: {
            mode: "",
            healthPath: "",
            intervalSeconds: 0,
            timeoutMillis: 0,
            targets: null,
          },
        },
        {
          backendPool: {
            mode: "",
            healthPath: "",
            intervalSeconds: 0,
            timeoutMillis: 0,
            targets: [],
          },
        },
        ["backendPool"],
      ],
    ] as const;
  for (const [a, b, fields] of variants) {
    const left = structuredClone(base),
      right = structuredClone(base);
    Object.assign(left.services[0]!, a);
    Object.assign(right.services[0]!, b);
    for (const [current, local] of [
      [left, right],
      [right, left],
    ])
      assert.deepEqual(compare(current, local).rows, [
        { name: "alpha", status: "changed", fields },
      ]);
  }
});
test("case-sensitive Map membership, ASCII ordering and 256 disjoint report-only rows", () => {
  const current = reportDocument(["A", "alpha", "constructor"]),
    local = reportDocument(["a", "constructor", "z"]);
  assert.deepEqual(compare(current, local).rows, [
    { name: "A", status: "current-only", fields: [] },
    { name: "a", status: "local-only", fields: [] },
    { name: "alpha", status: "current-only", fields: [] },
    { name: "constructor", status: "equal", fields: [] },
    { name: "z", status: "local-only", fields: [] },
  ]);
  for (const [a, b, status] of [
    [["alpha"], ["constructor"], "local-only"],
    [["constructor"], ["alpha"], "current-only"],
  ] as const) {
    assert.deepEqual(
      compare(reportDocument([...a]), reportDocument([...b])).rows.find(
        (row) => row.name === "constructor",
      ),
      { name: "constructor", status, fields: [] },
    );
  }
  const names = (prefix: string) =>
    Array.from(
      { length: 128 },
      (_, i) => `${prefix}${String(i).padStart(3, "0")}`,
    );
  const result = compare(
    reportDocument(names("a")),
    reportDocument(names("b")),
  );
  assert.equal(result.rows.length, 256);
  assert.deepEqual(result.rows[0], {
    name: "a000",
    status: "current-only",
    fields: [],
  });
  assert.deepEqual(result.rows[127], {
    name: "a127",
    status: "current-only",
    fields: [],
  });
  assert.deepEqual(result.rows[128], {
    name: "b000",
    status: "local-only",
    fields: [],
  });
  assert.deepEqual(result.rows[255], {
    name: "b127",
    status: "local-only",
    fields: [],
  });
});
test("results omit before/after secrets, sort fields and leave inputs unchanged", () => {
  assert.ok(model);
  const local = JSON.parse(goReportText);
  local.services[0].httpText.body = "SECRET_NOT_FOR_RESULTS";
  local.services[0].target = "SECRET_TARGET";
  local.services[0].enabled = false;
  const a = parse(goReportText),
    b = parse(local),
    beforeA = JSON.stringify(a),
    beforeB = JSON.stringify(b);
  const result = model.compareServiceConfigReports(a, b);
  assert.deepEqual(result.rows[0], {
    name: "alpha",
    status: "changed",
    fields: ["enabled", "httpText", "target"],
  });
  assert.equal(JSON.stringify(result).includes("SECRET"), false);
  assert.equal(JSON.stringify(a), beforeA);
  assert.equal(JSON.stringify(b), beforeB);
});
test("comparison accepts only genuine immutable decoder-origin reports", () => {
  assert.ok(model);
  const report = parse(reportDocument());
  for (const forged of [
    null,
    {},
    JSON.parse(JSON.stringify(report)),
    { ...report },
    reportDocument(),
  ]) {
    assert.throws(() =>
      model.compareServiceConfigReports(forged as any, report),
    );
    assert.throws(() =>
      model.compareServiceConfigReports(report, forged as any),
    );
  }
});
