/* eslint-disable @typescript-eslint/no-explicit-any -- Deliberately malformed protocol arguments and records. */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import corpus from "./fixtures/file-browser-contracts.json" with { type: "json" };
import {
  decodeFileRecord,
  validateFileRecord,
  filePlanCanonical,
  filePlanDigest,
  FILE_LIMITS,
  type FilePlan,
  type FileReceipt,
} from "../src/file-browser-model.ts";

const clone = <T>(v: T): T => structuredClone(v);
const renameVectors = corpus.digests.filter(
  (f) => f.plan.operation === "rename",
);
const plan = () => clone(renameVectors[0]!.plan) as FilePlan;
const receipt = (p: FilePlan, status: FileReceipt["status"] = "committed") => ({
  id: "r-" + "4".repeat(32),
  planId: p.id,
  operation: p.operation,
  storeId: p.storeId,
  identityVersion: p.identityVersion,
  stageId: p.stageId,
  planDigest: p.digest,
  fileId: p.after.id,
  baseVersion: p.version,
  resultVersion:
    status === "committed"
      ? p.version + 1
      : status === "not_applied"
        ? p.version
        : null,
  before: p.before,
  after: p.after,
  status,
  recordedAt: "2099-01-01T00:01:00Z",
});
const snapshot = (schema: number, receipts: unknown[] = []) => ({
  schema,
  storeId: plan().storeId,
  version: 2,
  blocked: false,
  observation: "current",
  items: [],
  stages: [],
  receipts,
  limits: FILE_LIMITS,
});
const request = () => ({
  operation: "rename",
  version: 1,
  fileId: plan().before!.id,
  revision: 1,
  name: "report.txt",
});
// Forge a self-consistent wire digest independently of the production bound
// validator. A correct hash must never authorize an invalid rename relation.
function reseal(p: FilePlan) {
  const raw = JSON.stringify({
    operation: p.operation,
    storeId: p.storeId,
    identityVersion: p.identityVersion,
    version: p.version,
    before: p.before,
    after: p.after,
    stageId: p.stageId,
  }).replace(
    /[<>&\u2028\u2029]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
  p.digest = createHash("sha256").update(raw).digest("hex");
  return p;
}
async function rejectsRecord(
  type: string,
  value: unknown,
  protocol: 1 | 2 = 2,
) {
  await assert.rejects(
    validateFileRecord(type, value, protocol),
    /files_invalid/,
  );
  await assert.rejects(
    decodeFileRecord(type, JSON.stringify(value), protocol),
    /files_invalid/,
  );
}

test("v2 accepts every appended rename vector and both exact canonical digests", async () => {
  const fixtures = corpus.json.filter((f) => f.name.startsWith("rename-"));
  assert.equal(fixtures.filter((f) => f.valid).length, 10);
  assert.equal(fixtures.filter((f) => !f.valid).length, 9);
  assert.equal(renameVectors.length, 2);
  for (const f of fixtures) {
    if (f.valid) {
      const decoded = await decodeFileRecord(f.type, f.raw, 2);
      assert.deepEqual(decoded, JSON.parse(f.raw), f.name);
      await validateFileRecord(f.type, decoded, 2);
    } else {
      await assert.rejects(
        decodeFileRecord(f.type, f.raw, 2),
        /files_invalid/,
        f.name,
      );
    }
  }
  for (const f of renameVectors) {
    assert.equal(filePlanCanonical(f.plan as FilePlan, 2), f.canonical, f.name);
    assert.equal(await filePlanDigest(f.plan as FilePlan, 2), f.digest, f.name);
  }
});

test("default and explicit v1 reject every rename vector and schema 2", async () => {
  for (const protocol of [undefined, 1] as const) {
    for (const f of corpus.json.filter((f) => f.name.startsWith("rename-"))) {
      await assert.rejects(
        decodeFileRecord(f.type, f.raw, protocol),
        /files_invalid/,
        f.name,
      );
      // Invalid raw duplicates remain a parser rejection, not object validation.
      if (f.valid)
        await assert.rejects(
          validateFileRecord(f.type, JSON.parse(f.raw), protocol),
          /files_invalid/,
        );
    }
    await assert.rejects(
      validateFileRecord("snapshot", snapshot(2), protocol),
      /files_invalid/,
    );
    await assert.rejects(
      decodeFileRecord("snapshot", JSON.stringify(snapshot(2)), protocol),
      /files_invalid/,
    );
    assert.throws(() => filePlanCanonical(plan(), protocol), /files_invalid/);
    await assert.rejects(
      async () => filePlanDigest(plan(), protocol),
      /files_invalid/,
    );
  }
});

test("v2 public snapshots accept schema 1 and empty schema 2 without disk migration evidence", async () => {
  for (const schema of [1, 2]) {
    const s = snapshot(schema);
    await validateFileRecord("snapshot", s, 2);
    assert.deepEqual(
      await decodeFileRecord("snapshot", JSON.stringify(s), 2),
      s,
    );
  }
  for (const schema of [0, 3, "2", null])
    await rejectsRecord("snapshot", { ...snapshot(2), schema });
});

for (const status of ["committed", "not_applied", "unknown"] as const) {
  test(`v2 propagates into nested ${status} rename receipts only under schema 2`, async () => {
    const r = receipt(plan(), status);
    await validateFileRecord("receipt", r, 2);
    const s = snapshot(2, [r]);
    await validateFileRecord("snapshot", s, 2);
    assert.deepEqual(
      await decodeFileRecord("snapshot", JSON.stringify(s), 2),
      s,
    );
    await rejectsRecord("snapshot", snapshot(1, [r]));
    await rejectsRecord("receipt", r, 1);
    await rejectsRecord("snapshot", s, 1);
  });
}

test("both rename names remain authenticated instead of being normalized or inferred", async () => {
  for (const side of ["before", "after"] as const) {
    const changed = plan();
    changed[side]!.name = side === "before" ? "Original.txt" : "Different.txt";
    // Retained digest belongs to different exact names.
    await rejectsRecord("plan", changed);
    await rejectsRecord("receipt", receipt(changed));
    await rejectsRecord("snapshot", snapshot(2, [receipt(changed)]));
    assert.notEqual(await filePlanDigest(changed, 2), plan().digest);
    const sealed = reseal(changed);
    await validateFileRecord("plan", sealed, 2);
    await validateFileRecord("receipt", receipt(sealed), 2);
  }
});

const invalidRelations: [string, (p: FilePlan) => void][] = [
  [
    "missing before",
    (p) => {
      p.before = null;
    },
  ],
  [
    "changed file ID",
    (p) => {
      p.after.id = "f-" + "9".repeat(32);
    },
  ],
  [
    "changed bytes",
    (p) => {
      p.after.bytes++;
    },
  ],
  [
    "changed SHA",
    (p) => {
      p.after.sha256 = "a".repeat(64);
    },
  ],
  [
    "unchanged revision",
    (p) => {
      p.after.revision = p.before!.revision;
    },
  ],
  [
    "skipped revision",
    (p) => {
      p.after.revision = p.before!.revision + 2;
    },
  ],
  [
    "decreased revision",
    (p) => {
      p.before!.revision = 3;
      p.after.revision = 2;
    },
  ],
  [
    "exhausted revision",
    (p) => {
      p.before!.revision = Number.MAX_SAFE_INTEGER;
      p.after.revision = Number.MAX_SAFE_INTEGER;
    },
  ],
  [
    "trashed source",
    (p) => {
      p.before!.trashed = true;
    },
  ],
  [
    "trashed result",
    (p) => {
      p.after.trashed = true;
    },
  ],
  [
    "both trashed",
    (p) => {
      p.before!.trashed = p.after.trashed = true;
    },
  ],
  [
    "unchanged name",
    (p) => {
      p.after.name = p.before!.name;
    },
  ],
  [
    "non-null stage",
    (p) => {
      p.stageId = "s-" + "5".repeat(32);
    },
  ],
  [
    "unknown operation",
    (p) => {
      (p as any).operation = "move";
    },
  ],
];
for (const [name, change] of invalidRelations) {
  test(`v2 rejects self-consistent rename digest with ${name} through every envelope`, async () => {
    const p = plan();
    change(p);
    reseal(p);
    assert.throws(() => filePlanCanonical(p, 2), /files_invalid/);
    await assert.rejects(async () => filePlanDigest(p, 2), /files_invalid/);
    await rejectsRecord("plan", p);
    const r = receipt(p);
    await rejectsRecord("receipt", r);
    await rejectsRecord("snapshot", snapshot(2, [r]));
  });
}

test("v2 rename rejects invalid names and unknown fields without weakening nested records", async () => {
  for (const name of [
    "",
    "e\u0301.txt",
    "../name",
    "NUL.txt",
    "trailing.",
    " leading",
    "a\u0000b",
    "a".repeat(121),
  ]) {
    await rejectsRecord("mutation", { ...request(), name });
    for (const side of ["before", "after"] as const) {
      const p = plan();
      p[side]!.name = name;
      reseal(p);
      await rejectsRecord("plan", p);
      await rejectsRecord("receipt", receipt(p));
      await rejectsRecord("snapshot", snapshot(2, [receipt(p)]));
    }
  }
  const p = plan();
  await rejectsRecord("mutation", { ...request(), extra: true });
  await rejectsRecord("mutation", { ...request(), stageId: p.id });
  await rejectsRecord("plan", { ...p, extra: true });
  await rejectsRecord("receipt", { ...receipt(p), extra: true });
  await rejectsRecord("snapshot", { ...snapshot(2), extra: true });
  for (const side of ["before", "after"] as const) {
    const changed = plan();
    (changed[side] as any).extra = true;
    reseal(changed);
    await rejectsRecord("plan", changed);
    await rejectsRecord("receipt", receipt(changed));
    await rejectsRecord("snapshot", snapshot(2, [receipt(changed)]));
  }
});

test("v2 five-field rename requests retain strict IDs, revisions and catalog versions", async () => {
  await validateFileRecord("mutation", request(), 2);
  assert.deepEqual(
    await decodeFileRecord("mutation", JSON.stringify(request()), 2),
    request(),
  );
  for (const changed of [
    { fileId: "s-" + "1".repeat(32) },
    { fileId: null },
    { revision: 0 },
    { revision: -0 },
    { revision: Number.MAX_SAFE_INTEGER + 1 },
    { version: -0 },
    { version: Number.MAX_SAFE_INTEGER + 1 },
  ]) {
    const value = { ...request(), ...changed };
    await assert.rejects(
      validateFileRecord("mutation", value, 2),
      /files_invalid/,
    );
    // JSON.stringify normalizes -0. Raw negative-zero rejection is tested below.
    if (!Object.values(changed).some((v) => Object.is(v, -0)))
      await rejectsRecord("mutation", value);
  }
  await assert.rejects(
    decodeFileRecord(
      "mutation",
      JSON.stringify(request()).replace('"version":1', '"version":-0'),
      2,
    ),
    /files_invalid/,
  );
  for (const key of ["operation", "version", "fileId", "revision", "name"]) {
    const value: any = request();
    delete value[key];
    await rejectsRecord("mutation", value);
  }
});

test("invalid runtime protocol arguments fail closed at all four public entry points", async () => {
  const legacy = clone(corpus.digests[0]!.plan) as FilePlan;
  const protocols: any[] = [
    0,
    3,
    -1,
    NaN,
    Infinity,
    null,
    true,
    "2",
    {},
    [],
    2n,
  ];
  for (const protocol of protocols) {
    await assert.rejects(
      validateFileRecord("item", legacy.after, protocol),
      /files_invalid/,
    );
    await assert.rejects(
      decodeFileRecord("item", JSON.stringify(legacy.after), protocol),
      /files_invalid/,
    );
    assert.throws(() => filePlanCanonical(legacy, protocol), /files_invalid/);
    await assert.rejects(
      async () => filePlanDigest(legacy, protocol),
      /files_invalid/,
    );
  }
});
