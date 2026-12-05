/* eslint-disable @typescript-eslint/no-explicit-any -- Deliberately malformed wire DTOs. */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  goReportText,
  reportDocument,
} from "./helpers/service-config-report.ts";
const wire = await import("../src/service-config-wire.ts").catch(() => null);
function parse(text: string) {
  assert.ok(wire, "shared strict decoder exists");
  return wire.parseServiceConfigReport(text);
}
const raw = () => JSON.stringify(reportDocument());
test("shared decoder accepts the exact 5506-byte actual Go fixture and freezes all data", () => {
  assert.ok(wire);
  assert.equal(Buffer.byteLength(goReportText), 5506);
  assert.equal(
    createHash("sha256").update(goReportText).digest("hex"),
    "297b36217192bcd6ce90132a055106ac5ad706e070a68be0e651ee02ae342fa3",
  );
  const report = parse(goReportText);
  assert.equal(report.version, 7);
  assert.equal(report.generatedAt, "2026-11-16T00:00:00Z");
  assert.deepEqual(report.names, ["alpha", "beta"]);
  assert.deepEqual(report.services, JSON.parse(goReportText).services);
  function frozen(value: unknown) {
    if (!value || typeof value !== "object") return;
    assert.ok(Object.isFrozen(value));
    Object.values(value).forEach(frozen);
  }
  frozen(report);
});
test("local reports validate their own canonical version and 1-128 sorted unique matching names", () => {
  assert.ok(wire);
  for (const names of [
    ["constructor"],
    ["A", "a"],
    Array.from({ length: 128 }, (_, i) => `s${String(i).padStart(3, "0")}`),
  ]) {
    const report = parse(
      JSON.stringify(reportDocument(names, Number.MAX_SAFE_INTEGER)),
    );
    assert.deepEqual(report.names, names);
    assert.equal(report.version, Number.MAX_SAFE_INTEGER);
  }
  const cases: any[] = [
    reportDocument([], 0),
    reportDocument(["alpha", "alpha"]),
    reportDocument(["beta", "alpha"]),
    reportDocument(["invalid.name"]),
    reportDocument(["a".repeat(49)]),
    reportDocument(Array.from({ length: 129 }, (_, i) => `s${i}`)),
    reportDocument(["alpha"], -1),
    reportDocument(["alpha"], Number.MAX_SAFE_INTEGER + 1),
  ];
  const mismatch: any = reportDocument();
  mismatch.services[0].name = "beta";
  cases.push(mismatch, { ...reportDocument(), services: [] });
  for (const value of cases) assert.throws(() => parse(JSON.stringify(value)));
});
test("all exact envelope fields and ordinary service kinds are required", () => {
  assert.ok(wire);
  const document: any = reportDocument();
  for (const field of Object.keys(document)) {
    const missing = structuredClone(document);
    delete missing[field];
    assert.throws(() => parse(JSON.stringify(missing)), field);
  }
  for (const patch of [
    { format: "future" },
    { formatVersion: 2 },
    { purpose: "restore" },
    { restorable: true },
    { dependenciesIncluded: true },
    { future: true },
    { generatedAt: "2026-02-30T12:00:00Z" },
    { generatedAt: "2026-11-16T12:00:00+00:00" },
  ])
    assert.throws(() => parse(JSON.stringify({ ...document, ...patch })));
  for (const kind of ["", "tcp", "udp", "http", "static"]) {
    const value: any = reportDocument();
    value.services[0].kind = kind;
    parse(JSON.stringify(value));
  }
  for (const kind of ["ddns", null, 1]) {
    const value: any = reportDocument();
    value.services[0].kind = kind;
    assert.throws(() => parse(JSON.stringify(value)));
  }
});
test("complete public nested allowlist rejects unknown fields and wrong leaf types at every level", () => {
  assert.ok(wire);
  const document = JSON.parse(goReportText);
  const paths: string[][] = [];
  function visit(value: any, path: string[]) {
    if (!value || typeof value !== "object") return;
    if (!Array.isArray(value)) paths.push(path);
    for (const key of Object.keys(value)) visit(value[key], [...path, key]);
  }
  visit(document.services[0], ["services", "0"]);
  for (const path of paths) {
    const bad = structuredClone(document);
    let object = bad;
    for (const key of path) object = object[key];
    object.futureSecret = "not approved";
    assert.throws(() => parse(JSON.stringify(bad)), path.join("."));
    for (const field of Object.keys(object).filter(
      (key) => key !== "futureSecret",
    )) {
      const malformed = structuredClone(document);
      let item = malformed;
      for (const key of path) item = item[key];
      item[field] = {};
      assert.throws(
        () => parse(JSON.stringify(malformed)),
        [...path, field].join("."),
      );
    }
  }
  for (const field of ["__proto__", "constructor", "prototype"]) {
    assert.throws(() =>
      parse(raw().replace('"enabled":false', `"enabled":false,"${field}":{}`)),
    );
  }
});
test("duplicate decoded keys, excessive raw depth and noncanonical integers reject before object-graph JSON.parse", (t) => {
  assert.ok(wire);
  // If parsing is moved before the guard, this instrumentation observes the
  // hostile graph being allocated even though later validation still rejects.
  const original = JSON.parse;
  let graphParses = 0;
  JSON.parse = function (text: string, reviver?: any) {
    if (/^\s*[{[]/.test(text)) graphParses++;
    return original(text, reviver);
  };
  t.after(() => {
    JSON.parse = original;
  });
  const cases = [
    raw().replace('"version":7', '"version":8,"version":7'),
    raw().replace('"enabled":false', '"enabled":true,"enabl\\u0065d":false'),
    raw().replace(
      '"target":""',
      '"target":' + "[".repeat(20000) + "0" + "]".repeat(20000),
    ),
    ...[
      "7.0000000000000001",
      "1e-999",
      "-1e-999",
      "7.0",
      "7e0",
      "7E+0",
      "0e0",
      "-0",
      "9007199254740992",
      "-9007199254740992",
    ].map((token) => raw().replace('"version":7', `"version":${token}`)),
    raw().replace('"formatVersion":1', '"formatVersion":1.0000000000000001'),
    raw().replace(
      '"enabled":false',
      '"enabled":false,"httpText":{"version":"v1","status":200.00000000000000001,"body":""}',
    ),
  ];
  // Envelope + services array + service occupy three container levels.
  // At depth16 syntax may parse before the schema rejects the wrong target type;
  // at depth17 the raw guard must reject before allocation.
  for (const [depth, expectedParses] of [
    [16, 1],
    [17, 0],
  ]) {
    graphParses = 0;
    const text = raw().replace(
      '"target":""',
      '"target":' + "[".repeat(depth! - 3) + "0" + "]".repeat(depth! - 3),
    );
    assert.throws(() => parse(text));
    assert.equal(graphParses, expectedParses, `raw container depth ${depth}`);
  }
  for (const text of cases) {
    graphParses = 0;
    assert.throws(() => parse(text));
    assert.equal(graphParses, 0, "raw rejection precedes graph parse");
  }
});
test("final JSON syntax is validated and numeric-looking strings remain data", () => {
  assert.ok(wire);
  for (const text of [
    raw() + "x",
    raw() + raw(),
    raw().replace('"version":7', '"version":01'),
    raw().replace('"version":7,', '"version":7,,'),
  ]) {
    assert.throws(() => parse(text));
  }
  const value: any = reportDocument();
  value.services[0].target =
    '1e-999 -0 9007199254740992 { [ \\"status\\":200.0';
  assert.equal(
    parse(JSON.stringify(value)).services[0]?.target,
    value.services[0].target,
  );
  for (const token of [
    "-9007199254740991",
    "-1",
    "0",
    "1",
    "9007199254740991",
  ]) {
    const text = raw().replace(
      '"enabled":false',
      `"enabled":false,"tcpIdleSeconds":${token}`,
    );
    assert.equal(parse(text).services[0]?.tcpIdleSeconds, Number(token));
  }
});
test("8MiB limit counts UTF8 bytes including whitespace before parsing", () => {
  assert.ok(wire);
  const text = raw(),
    limit = 8 * 1024 * 1024;
  parse(text + " ".repeat(limit - Buffer.byteLength(text)));
  assert.throws(() =>
    parse(text + " ".repeat(limit - Buffer.byteLength(text) + 1)),
  );
  const value: any = reportDocument();
  value.services[0].target = "中".repeat(3 * 1024 * 1024);
  const multibyte = JSON.stringify(value);
  assert.ok(multibyte.length < limit);
  assert.throws(() => parse(multibyte));
});

test("unterminated escaped-quote strings reject in bounded subprocesses without suffix rescanning", async (t) => {
  assert.ok(wire);
  for (const repetitions of [65536, 131072, 1048576]) {
    await t.test(`${repetitions} escaped quotes`, (t) => {
      // The child owns the synchronous untrusted scan, so a regression cannot
      // block this test runner's timers or hang the complete frontend suite.
      const code = `
        import { createHash } from "node:crypto";
        import { parseServiceConfigReport } from ${JSON.stringify(new URL("../src/service-config-wire.ts", import.meta.url).href)};
        const text = String.fromCharCode(34) + String.fromCharCode(92, 34).repeat(${repetitions}) + String.fromCharCode(92);
        console.log(JSON.stringify({phase:"input",bytes:Buffer.byteLength(text),sha256:createHash("sha256").update(text).digest("hex")}));
        let parses = 0, rejected = false;
        const original = JSON.parse;
        JSON.parse = (...args) => { parses++; return original(...args); };
        const start = performance.now();
        try { parseServiceConfigReport(text); } catch { rejected = true; }
        console.log(JSON.stringify({phase:"result",elapsedMs:performance.now()-start,parses,rejected}));
      `;
      const start = performance.now();
      const child = spawnSync(
        process.execPath,
        ["--experimental-strip-types", "--input-type=module", "--eval", code],
        {
          timeout: 3000,
          killSignal: "SIGKILL",
          encoding: "utf8",
          maxBuffer: 16384,
        },
      );
      t.diagnostic(
        JSON.stringify({
          wallMs: performance.now() - start,
          status: child.status,
          signal: child.signal,
          error: child.error?.message,
          stdout: child.stdout,
          stderr: child.stderr,
        }),
      );
      assert.equal(
        child.error,
        undefined,
        "malformed scanner input must not exhaust the subprocess bound",
      );
      assert.equal(child.status, 0, child.stderr);
      const lines = child.stdout
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line));
      assert.equal(lines[0].bytes, repetitions * 2 + 2);
      assert.equal(lines[1].rejected, true);
      assert.equal(
        lines[1].parses,
        0,
        "unterminated token rejects before any JSON.parse",
      );
    });
  }
});
test("escaped characters and numeric-looking strings stay exact decoded configuration data", () => {
  assert.ok(wire);
  const token = String.raw`"quote:\" slash:\/ backslash:\\ controls:\b\f\n\r\t unicode:\u4e2d\uD83D\uDE00 numbers:-0 1e-999 9007199254740992"`;
  assert.equal(
    parse(raw().replace('"target":""', '"target":' + token)).services[0]
      ?.target,
    'quote:" slash:/ backslash:\\ controls:\b\f\n\r\t unicode:中😀 numbers:-0 1e-999 9007199254740992',
  );
  const value: any = reportDocument();
  value.services[0].target = '"'.repeat(131072);
  assert.equal(
    parse(JSON.stringify(value)).services[0]?.target,
    value.services[0].target,
  );
});
