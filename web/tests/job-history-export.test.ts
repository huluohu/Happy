import test from "node:test";
import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import {
  renderJobPageCSV,
  type JobPageExportPage,
} from "../src/job-history-export.ts";
import { jobHistoryPage } from "../src/job-history-model.ts";

// Synthetic fixtures only. Literal snapshots and Buffer UTF-8 sizes are
// independent of the real renderer, not a second CSV implementation.
const capture = Date.parse("2026-11-11T14:30:45.123Z");
const header =
  "row_type,captured_at,page,pages,range_start,range_end,matching_count,entry_count,job_prefix,status,code,version,time\r\n";
const snapshot =
  header +
  "page,2026-11-11T14:30:45.123Z,1,1,1,1,1,1,,,,,\r\n" +
  "job,,,,,,,,abcdefghijkl,running,,7,2026-11-11T10:20:30Z\r\n";
const row = () => ({
  id: "abcdefghijkl-HIDDEN_SUFFIX",
  status: "running",
  version: 7,
  at: "2026-11-11T10:20:30Z",
});
const page = (rows: readonly unknown[] = [row()]): JobPageExportPage => ({
  rows,
  page: 1,
  pages: 1,
  start: rows.length ? 1 : 0,
  end: rows.length,
  total: rows.length,
});
const invalid = (value: unknown, clock: unknown = capture) =>
  assert.throws(
    () => renderJobPageCSV(value as JobPageExportPage, clock as number),
    { name: "Error", message: "job_export_invalid" },
  );
const limit = (value: JobPageExportPage) =>
  assert.throws(() => renderJobPageCSV(value, capture), {
    name: "Error",
    message: "job_export_limit",
  });

test("renders only the displayed five fields and loaded-page metadata in a fixed CSV snapshot", () => {
  assert.deepEqual(renderJobPageCSV(page(), capture), {
    content: snapshot,
    contentType: "text/csv; charset=utf-8",
    filename: "happy-jobs-20261111T143045.csv",
    entryCount: 1,
    capturedAt: "2026-11-11T14:30:45.123Z",
    page: 1,
    pages: 1,
    start: 1,
    end: 1,
    total: 1,
  });
});

test("exports an empty page with metadata and headers but no invented job", () => {
  const result = renderJobPageCSV(page([]), capture);
  assert.equal(
    result.content,
    header + "page,2026-11-11T14:30:45.123Z,1,1,0,0,0,0,,,,,\r\n",
  );
  assert.equal(result.entryCount, 0);
});

test("exports only the current filtered twenty rows in model order, never other loaded jobs", () => {
  const loaded = Array.from({ length: 83 }, (_, i) => ({
    ...row(),
    id: `id-${i}`,
    service: i % 2 ? "other" : "docs",
    at: "2026-11-11T10:20:30Z",
  }));
  const selected = jobHistoryPage(
    loaded,
    { service: "docs", status: "", idPrefix: "" },
    2,
  );
  const result = renderJobPageCSV(selected, capture);
  assert.equal(result.entryCount, 20);
  assert.deepEqual(
    [result.page, result.pages, result.start, result.end, result.total],
    [2, 3, 21, 40, 42],
  );
  assert.equal(
    result.content,
    header +
      "page,2026-11-11T14:30:45.123Z,2,3,21,40,42,20,,,,,\r\n" +
      [
        42, 40, 38, 36, 34, 32, 30, 28, 26, 24, 22, 20, 18, 16, 14, 12, 10, 8,
        6, 4,
      ]
        .map((i) => `job,,,,,,,,id-${i},running,,7,2026-11-11T10:20:30Z\r\n`)
        .join(""),
  );
  const last = jobHistoryPage(
    loaded,
    { service: "docs", status: "", idPrefix: "" },
    3,
  );
  assert.equal(
    renderJobPageCSV(last, capture).content,
    header +
      "page,2026-11-11T14:30:45.123Z,3,3,41,42,42,2,,,,,\r\n" +
      "job,,,,,,,,id-2,running,,7,2026-11-11T10:20:30Z\r\njob,,,,,,,,id-0,running,,7,2026-11-11T10:20:30Z\r\n",
  );
});

test("accepts frozen inputs and detaches every output primitive from later row/page mutation", () => {
  const original = row(),
    source = page([original]);
  const result = renderJobPageCSV(source, capture);
  original.id = "replacement";
  original.status = "failed";
  original.version = 8;
  original.at = "2000-01-01T00:00:00Z";
  source.total = 0;
  assert.equal(result.content, snapshot);
  assert.equal(result.total, 1);
  assert.equal(
    renderJobPageCSV(
      Object.freeze(page(Object.freeze([Object.freeze(row())]))),
      capture,
    ).content,
    snapshot,
  );
});

test("never enumerates, serializes or reads ignored hidden properties", () => {
  const selected = row();
  for (const name of [
    "service",
    "actor",
    "planId",
    "digest",
    "operation",
    "restoreVersion",
    "wol",
    "stun",
    "receipt",
    "recovery",
    "payload",
    "toJSON",
  ]) {
    Object.defineProperty(selected, name, {
      enumerable: true,
      get() {
        throw new Error(`hidden field read: ${name}`);
      },
    });
  }
  const guarded = new Proxy(selected, {
    ownKeys() {
      throw new Error("enumerated record");
    },
  });
  assert.equal(renderJobPageCSV(page([guarded]), capture).content, snapshot);
});

test("labels only the first twelve UTF-16 units and never exports the full job ID", () => {
  const result = renderJobPageCSV(
    page([{ ...row(), id: "😀😀😀😀😀😀SECRET" }]),
    capture,
  );
  assert.ok(result.content.includes("job,,,,,,,,😀😀😀😀😀😀,running"));
  assert.ok(!result.content.includes("SECRET"));
  const short = renderJobPageCSV(page([{ ...row(), id: "short" }]), capture);
  assert.ok(short.content.includes("job,,,,,,,,short,running"));
});

test("future status and code strings remain explicit without inventing an enum", () => {
  const result = renderJobPageCSV(
    page([{ ...row(), status: "future-status", code: "FUTURE_CODE" }]),
    capture,
  );
  assert.ok(
    result.content.endsWith(
      "job,,,,,,,,abcdefghijkl,future-status,FUTURE_CODE,7,2026-11-11T10:20:30Z\r\n",
    ),
  );
  assert.equal(
    renderJobPageCSV(page([{ ...row(), code: "" }]), capture).content,
    snapshot,
  );
});

test("rejects twenty-one rows before reading any row field", () => {
  const guarded = new Proxy(
    {},
    {
      get() {
        throw new Error("row read before page bound");
      },
    },
  );
  invalid({
    rows: Array(21).fill(guarded),
    page: 1,
    pages: 2,
    start: 1,
    end: 20,
    total: 21,
  });
});

for (const [name, changes] of [
  ["wrong pages", { pages: 2 }],
  ["out-of-range page", { page: 2 }],
  ["wrong start", { start: 0 }],
  ["wrong end", { end: 0 }],
  ["row-count mismatch", { total: 2, end: 2 }],
  ["fractional page", { page: 1.5 }],
  ["unsafe total", { total: Number.MAX_SAFE_INTEGER + 1 }],
  ["negative total", { total: -1 }],
  ["nonfinite total", { total: Infinity }],
  ["string page", { page: "1" }],
  ["non-array rows", { rows: { length: 1 } }],
  ["empty inconsistent page", { rows: [], total: 0, start: 1, end: 0 }],
] as const) {
  test(`rejects malformed metadata: ${name}`, () =>
    invalid({ ...page(), ...changes }));
}

test("rejects null, arrays, missing inputs and sparse rows rather than returning partial CSV", () => {
  for (const value of [
    null,
    undefined,
    [],
    {},
    { ...page(), rows: new Array(1) },
  ])
    invalid(value);
  for (const value of [null, undefined, [], 1, "job", true])
    invalid(page([row(), value]));
});

for (const [name, changes] of [
  ["empty ID", { id: "" }],
  ["numeric ID", { id: 7 }],
  ["empty status", { status: "" }],
  ["null status", { status: null }],
  ["null code", { code: null }],
  ["numeric code", { code: 7 }],
  ["negative version", { version: -1 }],
  ["fractional version", { version: 1.5 }],
  ["nonfinite version", { version: NaN }],
  ["unsafe version", { version: Number.MAX_SAFE_INTEGER + 1 }],
  ["string version", { version: "7" }],
  ["missing time", { at: undefined }],
] as const) {
  test(`rejects malformed selected field: ${name}`, () =>
    invalid(page([{ ...row(), ...changes }])));
}

test("accepts zero and the maximum safe integer version without rounding", () => {
  for (const version of [0, Number.MAX_SAFE_INTEGER]) {
    assert.ok(
      renderJobPageCSV(page([{ ...row(), version }]), capture).content.includes(
        `,,${version},2026-11-11T10:20:30Z`,
      ),
    );
  }
});

test("preserves exact valid RFC3339 offsets, leap days and one-to-nine fractional digits", () => {
  for (const at of [
    "2000-02-29T23:59:59Z",
    "0000-02-29T00:00:00Z",
    "0004-02-29T00:00:00Z",
    "0096-02-29T23:59:59.000000001-00:00",
    "0099-12-31T23:59:59+00:00",
    "2024-02-29T00:00:00.1+05:30",
    "2026-11-11T10:20:30.123456789-07:45",
    "2026-11-11T10:20:30.000000001+23:59",
    "2026-11-11T10:20:30-00:00",
  ]) {
    assert.ok(
      renderJobPageCSV(page([{ ...row(), at }]), capture).content.endsWith(
        `,${at}\r\n`,
      ),
      at,
    );
  }
});

test("rejects normalized impossible dates, malformed offsets and timestamps outside the source RFC3339 profile", () => {
  for (const at of [
    "0001-02-29T00:00:00Z",
    "0099-02-29T00:00:00Z",
    "1900-02-29T00:00:00Z",
    "2026-02-29T00:00:00Z",
    "2026-04-31T00:00:00Z",
    "2026-00-01T00:00:00Z",
    "2026-13-01T00:00:00Z",
    "2026-01-00T00:00:00Z",
    "2026-01-32T00:00:00Z",
    "2026-11-11T24:00:00Z",
    "2026-11-11T10:60:00Z",
    "2026-11-11T10:20:60Z",
    "2026-11-11T10:20:30+24:00",
    "2026-11-11T10:20:30+00:60",
    "2026-11-11T10:20:30+0530",
    "2026-11-11T10:20:30.1234567890Z",
    "2026-11-11T10:20:30.Z",
    "2026-11-11 10:20:30Z",
    "2026-11-11T10:20:30",
    "2026-11-11t10:20:30z",
    "2026-11-11T10:20:30Z\n",
    "not-time",
  ])
    invalid(page([{ ...row(), at }]));
});

test("defuses each spreadsheet marker behind Unicode whitespace and Cc/Cf formatting", () => {
  for (const [raw, safe] of [
    ["=1", "'=1"],
    ["+1", "'+1"],
    ["-1", "'-1"],
    ["@SUM(A1)", "'@SUM(A1)"],
    ["\u0085\u00a0\u2007\u202f\u3000\u202e=1", "' \u00a0\u2007\u202f\u3000 =1"],
    ["\t\r\n\ufeff\u200b+1", "'     +1"],
    ["\u2028\u2029\u205f-1", "'\u2028\u2029\u205f-1"],
    ["ok\u0000\u007f\u00ad\u2066value", "ok    value"],
  ]) {
    const result = renderJobPageCSV(
      page([{ ...row(), id: raw, status: raw, code: raw }]),
      capture,
    );
    assert.ok(
      result.content.endsWith(
        `job,,,,,,,,${safe},${safe},${safe},7,2026-11-11T10:20:30Z\r\n`,
      ),
      JSON.stringify(raw),
    );
  }
});

test("escapes comma and double quotes while removing embedded line controls and keeping CRLF without BOM", () => {
  const result = renderJobPageCSV(
    page([
      { ...row(), id: 'i,"d', status: 'ready,"yes"\r\nnext', code: 'E,"x"' },
    ]),
    capture,
  );
  assert.equal(
    result.content,
    header +
      "page,2026-11-11T14:30:45.123Z,1,1,1,1,1,1,,,,,\r\n" +
      'job,,,,,,,,"i,""d","ready,""yes""  next","E,""x""",7,2026-11-11T10:20:30Z\r\n',
  );
  assert.equal(result.content.charCodeAt(0), 114);
  assert.equal(result.content.split("\r\n").length, 4);
  assert.ok(!result.content.replaceAll("\r\n", "").includes("\n"));
});

for (const field of ["id", "status", "code", "at"] as const) {
  test(`bounds raw ${field} before processing even when projection or sanitizing could hide its size`, () => {
    limit(page([{ ...row(), [field]: " ".repeat(65537) }]));
  });
}

test("raw ID bound accepts exactly 65536 UTF-16 units before prefix projection", () => {
  assert.equal(
    renderJobPageCSV(
      page([{ ...row(), id: "abcdefghijkl" + "x".repeat(65524) }]),
      capture,
    ).content,
    snapshot,
  );
  limit(page([{ ...row(), id: "😀".repeat(32769) }]));
});

test("accepts exactly 65536 final UTF-8 bytes and rejects one byte over with no partial artifact", () => {
  const padding = 65536 - Buffer.byteLength(snapshot, "utf8");
  const result = renderJobPageCSV(
    page([{ ...row(), code: "x".repeat(padding) }]),
    capture,
  );
  assert.equal(Buffer.byteLength(result.content, "utf8"), 65536);
  assert.equal(
    result.content,
    snapshot.replace(",running,,7,", `,running,${"x".repeat(padding)},7,`),
  );
  limit(page([{ ...row(), code: "x".repeat(padding + 1) }]));
});

test("UTF-8 multibyte text and quote expansion count toward the final byte limit", () => {
  const padding = 65536 - Buffer.byteLength(snapshot, "utf8");
  const code = "界".repeat(Math.floor(padding / 3)) + "x".repeat(padding % 3);
  assert.equal(
    Buffer.byteLength(
      renderJobPageCSV(page([{ ...row(), code }]), capture).content,
    ),
    65536,
  );
  limit(page([{ ...row(), code: code + "x" }]));
  limit(page([{ ...row(), code: '"'.repeat(Math.floor(padding / 2)) }]));
});

test("rejects invalid capture clocks and filename years outside four digits", () => {
  for (const value of [
    NaN,
    Infinity,
    -Infinity,
    "2026",
    null,
    8640000000000001,
    Date.parse("+010000-01-01T00:00:00Z"),
    Date.parse("-000001-01-01T00:00:00Z"),
  ])
    invalid(page(), value);
  assert.equal(
    renderJobPageCSV(page(), 0).filename,
    "happy-jobs-19700101T000000.csv",
  );
});

test("uses Date.now only as the omitted capture clock and never performs browser or network work", (t) => {
  const now = Date.now,
    fetch = globalThis.fetch,
    create = URL.createObjectURL;
  let reads = 0;
  Date.now = () => {
    reads++;
    return capture;
  };
  globalThis.fetch = (() => {
    throw new Error("unexpected network");
  }) as typeof fetch;
  URL.createObjectURL = () => {
    throw new Error("unexpected Blob URL");
  };
  t.after(() => {
    Date.now = now;
    globalThis.fetch = fetch;
    URL.createObjectURL = create;
  });
  assert.equal(renderJobPageCSV(page()).content, snapshot);
  assert.equal(reads, 1);
  assert.equal(renderJobPageCSV(page(), capture).content, snapshot);
  assert.equal(reads, 1);
});

test("captures row count once so selected accessors cannot expand the visible page during rendering", () => {
  const rows: unknown[] = [];
  const selected = row();
  Object.defineProperty(selected, "id", {
    get() {
      rows.push(row());
      return "abcdefghijkl-HIDDEN_SUFFIX";
    },
  });
  rows.push(selected);
  const result = renderJobPageCSV(page(rows), capture);
  assert.equal(result.entryCount, 1);
  assert.equal(result.content, snapshot);
  assert.equal(rows.length, 2);
});

test("selected accessors that throw produce a keyed invalid error without reading hidden fields", () => {
  const selected = row();
  Object.defineProperty(selected, "status", {
    get() {
      throw new Error("source accessor");
    },
  });
  invalid(page([selected]));
  const source = page();
  Object.defineProperty(source, "rows", {
    get() {
      throw new Error("source page accessor");
    },
  });
  invalid(source);
});

test("prefix projection counts UTF-16 units even when the boundary bisects a surrogate pair", () => {
  const result = renderJobPageCSV(
    page([{ ...row(), id: "abcdefghijk😀SECRET" }]),
    capture,
  );
  assert.ok(result.content.includes("job,,,,,,,,abcdefghijk\ud83d,running"));
  assert.ok(!result.content.includes("SECRET"));
});

test("capture clocks in years zero through ninety-nine retain their four-digit filename and ISO year", () => {
  for (const [clock, filename, stamp] of [
    [
      -62167219200000,
      "happy-jobs-00000101T000000.csv",
      "0000-01-01T00:00:00.000Z",
    ],
    [
      -59042995200000,
      "happy-jobs-00990101T000000.csv",
      "0099-01-01T00:00:00.000Z",
    ],
  ] as const) {
    const result = renderJobPageCSV(page(), clock);
    assert.equal(result.filename, filename);
    assert.equal(result.capturedAt, stamp);
  }
});

// Review round 1: hostile input operations must not leak source errors or
// reinterpret a thrown input message as a genuine renderer-size failure.
for (const message of ["input index secret", "job_export_limit"]) {
  test(`normalizes ordinary array index accessor failure: ${message}`, () => {
    const rows = [row()];
    Object.defineProperty(rows, "0", {
      get() {
        throw new Error(message);
      },
    });
    invalid(page(rows));
  });
}

test("rejects a later throwing array index without returning a partial CSV", () => {
  const rows = [row(), row()];
  Object.defineProperty(rows, "1", {
    get() {
      throw new Error("later index secret");
    },
  });
  invalid(page(rows));
});

for (const message of ["input length secret", "job_export_limit"]) {
  test(`normalizes proxy array length accessor failure: ${message}`, () => {
    const rows = new Proxy([row()], {
      get(target, key, receiver) {
        if (key === "length") throw new Error(message);
        return Reflect.get(target, key, receiver);
      },
    });
    invalid({ ...page(), rows });
  });
}

for (const boundary of ["page", "rows", "row"] as const) {
  test(`normalizes native Array.isArray errors from a revoked ${boundary} proxy`, () => {
    const { proxy, revoke } = Proxy.revocable(
      boundary === "rows" ? [row()] : row(),
      {},
    );
    revoke();
    invalid(
      boundary === "page"
        ? proxy
        : boundary === "rows"
          ? { ...page(), rows: proxy }
          : page([proxy]),
    );
  });
}

for (const [name, length] of [
  ["string", "1"],
  ["bigint", 1n],
  ["symbol", Symbol("secret length")],
  [
    "coercion trap",
    {
      valueOf() {
        throw new Error("length coercion secret");
      },
    },
  ],
  ["undefined", undefined],
  ["null", null],
  ["fractional", 1.5],
  ["negative", -1],
  ["unsafe", Number.MAX_SAFE_INTEGER + 1],
  ["nonfinite", Infinity],
] as const) {
  test(`validates captured proxy length before numeric coercion: ${name}`, () => {
    const rows = new Proxy([row()], {
      get(target, key, receiver) {
        return key === "length" ? length : Reflect.get(target, key, receiver);
      },
    });
    invalid({ ...page(), rows });
  });
}

test("a valid array proxy length is captured exactly once before projection", () => {
  let reads = 0;
  const rows = new Proxy([row()], {
    get(target, key, receiver) {
      if (key === "length") {
        reads++;
        if (reads > 1) throw new Error("length re-read");
        return 1;
      }
      return Reflect.get(target, key, receiver);
    },
  });
  assert.equal(
    renderJobPageCSV({ ...page(), rows }, capture).content,
    snapshot,
  );
  assert.equal(reads, 1);
});
