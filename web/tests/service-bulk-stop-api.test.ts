import test from "node:test";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { APIError, setExpectedSession } from "../src/api.ts";
import { clock, deferred, bounded, flush } from "./helpers/json-deadline.ts";
const model = await import("../src/service-bulk-stop-api.ts").catch(() => null);
const item = (name = "alpha", child = "b") => ({
  name,
  kind: "tcp",
  childPlanId: child.repeat(48),
  beforeDigest: "c".repeat(64),
  afterDigest: "d".repeat(64),
});
const review = () => ({
  batchId: "a".repeat(48),
  digest: "e".repeat(64),
  baseVersion: 42,
  expiresAt: "2099-01-01T00:00:00.123456789Z",
  items: [item(), item("beta", "f")],
  semantics: "sequential-stop-no-rollback",
  restart: "unresolved-no-resume",
  capacityGuarantee: "counts-only-per-item-byte-check",
});
const status = () => ({
  batchId: review().batchId,
  digest: review().digest,
  state: "prepared",
  baseVersion: 42,
  expectedVersion: 42,
  cancelRequested: false,
  items: review().items.map(({ name, kind, childPlanId }) => ({
    name,
    kind,
    childPlanId,
    state: "pending",
  })),
});
const invalid = (e: unknown) =>
  e instanceof APIError && e.code === "bulk_stop_response_invalid";
test("strict bulk transport exists", () => assert.ok(model));
test("review binds exact sorted selection/version and returns detached immutable-safe data", () => {
  assert.ok(model);
  const raw = review();
  const got = model.decodeBulkStopReview(raw, ["beta", "alpha"], 42);
  assert.deepEqual(got, raw);
  raw.items[0]!.name = "changed";
  assert.equal(got.items[0]!.name, "alpha");
  for (const patch of [
    { extra: 1 },
    { digest: "bad" },
    { baseVersion: 43 },
    { expiresAt: "2099-02-30T00:00:00Z" },
    { items: [item(), item()] },
    { items: [item("beta", "f"), item()] },
    { semantics: "atomic" },
    { restart: "resume" },
    { capacityGuarantee: "reserved" },
  ])
    assert.throws(
      () =>
        model!.decodeBulkStopReview(
          { ...review(), ...patch },
          ["alpha", "beta"],
          42,
        ),
      invalid,
    );
  assert.throws(
    () => model!.decodeBulkStopReview(review(), ["alpha", "alpha"], 42),
    invalid,
  );
});
test("status binds every manifest item and closed enums without treating cancellation acknowledgement as completion", () => {
  assert.ok(model);
  const r = model.decodeBulkStopReview(review(), ["alpha", "beta"], 42);
  assert.deepEqual(model.decodeBulkStopStatus(status(), r), status());
  for (const patch of [
    { batchId: "f".repeat(48) },
    { digest: "f".repeat(64) },
    { baseVersion: 43 },
    { expectedVersion: 45 },
    { expectedVersion: 43 },
    { state: "success" },
    { extra: 1 },
    { cancelRequested: 1 },
    { items: status().items.slice(0, 1) },
    { items: status().items.toReversed() },
    { items: [{ ...status().items[0], state: "done" }, status().items[1]] },
  ])
    assert.throws(
      () => model!.decodeBulkStopStatus({ ...status(), ...patch }, r),
      invalid,
    );
  assert.deepEqual(model.decodeBulkStopCancel({ cancelRequested: true }, r), {
    cancelRequested: true,
  });
  for (const raw of [
    { cancelRequested: false },
    { cancelRequested: true, state: "cancelled" },
    { cancelRequested: true, secret: "x" },
  ])
    assert.throws(() => model!.decodeBulkStopCancel(raw, r), invalid);
});
test("receipt union requires exact requested set and never promotes unresolved to not-attempted", () => {
  assert.ok(model);
  const r = model.decodeBulkStopReview(review(), ["alpha", "beta"], 42);
  const receipts = {
    items: [
      { name: "alpha", childPlanId: "b".repeat(48), observation: "unresolved" },
      {
        name: "beta",
        childPlanId: "f".repeat(48),
        observation: "receipt",
        job: {
          id: "a".repeat(48),
          status: "unknown",
          code: "persistence_uncertain",
          version: 44,
          at: "2026-11-16T10:00:00.123Z",
        },
      },
    ],
  };
  assert.deepEqual(model.decodeBulkStopReceipts(receipts, r), receipts);
  for (const raw of [
    { items: receipts.items.slice(1) },
    { items: receipts.items.toReversed() },
    { items: [receipts.items[0], receipts.items[0]] },
    {
      items: [
        { ...receipts.items[0], job: receipts.items[1]!.job },
        receipts.items[1],
      ],
    },
    {
      items: [
        receipts.items[0],
        {
          ...receipts.items[1],
          job: { ...receipts.items[1]!.job, status: "stopped" },
        },
      ],
    },
    {
      items: [
        { ...receipts.items[0], observation: "not_attempted" },
        receipts.items[1],
      ],
    },
  ])
    assert.throws(() => model!.decodeBulkStopReceipts(raw, r), invalid);
});
test("five POST methods use one existing session source and exact DTOs, never implicit retry", async (t) => {
  assert.ok(model);
  clock(t);
  setExpectedSession("a".repeat(64));
  const calls: { path: string; body: unknown }[] = [];
  let result: unknown = review();
  globalThis.fetch = async (path, init) => {
    assert.equal(init?.method, "POST");
    assert.equal(init?.credentials, "same-origin");
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Session"),
      "a".repeat(64),
    );
    calls.push({ path: String(path), body: JSON.parse(String(init?.body)) });
    return new Response(JSON.stringify(result));
  };
  const r = await model.bulkStopAPI.preview(["beta", "alpha"], 42);
  result = status();
  await model.bulkStopAPI.execute(r);
  await model.bulkStopAPI.status(r);
  result = { cancelRequested: true };
  await model.bulkStopAPI.cancel(r);
  result = {
    items: r.items.map(({ name, childPlanId }) => ({
      name,
      childPlanId,
      observation: "unresolved",
    })),
  };
  await model.bulkStopAPI.receipts(r);
  assert.deepEqual(
    calls.map((c) => c.path),
    ["preview", "execute", "status", "cancel", "receipts"].map(
      (p) => "/api/services/bulk-stop/" + p,
    ),
  );
  assert.deepEqual(
    calls.map((c) => c.body),
    [
      { names: ["alpha", "beta"], version: 42 },
      { batchId: r.batchId, digest: r.digest, confirm: true },
      { batchId: r.batchId },
      { batchId: r.batchId },
      {
        items: r.items.map(({ name, childPlanId }) => ({ name, childPlanId })),
      },
    ],
  );
});
for (const phase of ["headers", "body"] as const)
  test(`bulk cancellation preserves existing 8-second bound for stalled ${phase}`, async (t) => {
    assert.ok(model);
    const time = clock(t),
      late = deferred<Response>();
    let cancels = 0;
    const body = new ReadableStream<Uint8Array>({
      cancel() {
        cancels++;
        return new Promise(() => {});
      },
    });
    globalThis.fetch = () =>
      phase === "headers" ? late.promise : Promise.resolve(new Response(body));
    const pending = model.bulkStopAPI.preview(["alpha", "beta"], 42);
    await flush();
    time.move(-10000, 8000);
    time.fire();
    await assert.rejects(
      bounded(pending),
      (e) => e instanceof APIError && e.code === "connection_unknown",
    );
    if (phase === "headers") {
      late.resolve(new Response(body));
      await flush();
    }
    assert.equal(cancels, 1);
    assert.equal(time.active, 0);
  });

test("selection bounds and malformed manifest prevent dispatch, while128 sorted items bind", async (t) => {
  assert.ok(model);
  clock(t);
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return new Response(JSON.stringify(review()));
  };
  for (const names of [
    [],
    ["alpha", "alpha"],
    ["*"],
    ["a".repeat(49)],
    Array.from({ length: 129 }, (_, i) => "s" + i),
  ])
    await assert.rejects(model.bulkStopAPI.preview(names, 42), invalid);
  for (const version of [-1, -0, 1.5, NaN, Number.MAX_SAFE_INTEGER])
    await assert.rejects(
      model.bulkStopAPI.preview(["alpha", "beta"], version),
      invalid,
    );
  const bad = {
    ...review(),
    items: [{ ...item(), secret: "x" }, item("beta", "f")],
  };
  await assert.rejects(model.bulkStopAPI.execute(bad as never), invalid);
  assert.equal(calls, 0);
  const names = Array.from(
    { length: 128 },
    (_, i) => "s" + String(i).padStart(3, "0"),
  );
  const large = {
    ...review(),
    items: names.map((name, i) => ({
      ...item(name),
      childPlanId: i.toString(16).padStart(48, "0"),
    })),
  };
  assert.equal(model.decodeBulkStopReview(large, names, 42).items.length, 128);
});
test("all batch/item/receipt enums remain literal and unknown fields never leak", () => {
  assert.ok(model);
  const r = model.decodeBulkStopReview(review(), ["alpha", "beta"], 42);
  for (const [state, states] of [
    ["prepared", ["pending", "pending"]],
    ["running", ["succeeded", "pending"]],
    ["running", ["running", "pending"]],
    ["running", ["succeeded", "succeeded"]],
    ["completed", ["succeeded", "succeeded"]],
    ["cancelled", ["succeeded", "not_attempted"]],
    ["expired", ["not_attempted", "not_attempted"]],
    ["halted", ["failed", "not_attempted"]],
    ["halted", ["succeeded", "succeeded"]],
    ["unknown", ["unknown", "not_attempted"]],
  ] as const) {
    const raw = status();
    raw.state = state;
    raw.items.forEach((item, i) => {
      item.state = states[i]!;
    });
    raw.expectedVersion += states.filter((s) => s === "succeeded").length;
    assert.equal(model.decodeBulkStopStatus(raw, r).state, state);
  }
  for (const patch of [
    { acceptedAt: "2026-01-01T00:00:00+00:00" },
    { finishedAt: "garbage" },
    { code: "Authorization: secret" },
    { code: "raw_secret" },
    { items: [{ ...status().items[0], version: -1 }, status().items[1]] },
    { items: [{ ...status().items[0], secret: "x" }, status().items[1]] },
    { items: status().items.map((i) => ({ ...i, jobId: "a".repeat(48) })) },
  ])
    assert.throws(
      () => model!.decodeBulkStopStatus({ ...status(), ...patch }, r),
      invalid,
    );
});
test("inflight request validation retains detached original manifest, never mutable caller fields", async (t) => {
  assert.ok(model);
  clock(t);
  const late = deferred<Response>();
  globalThis.fetch = () => late.promise;
  const r = model.decodeBulkStopReview(review(), ["alpha", "beta"], 42);
  const pending = model.bulkStopAPI.status(r);
  r.digest = "f".repeat(64);
  r.items[0]!.name = "edited";
  late.resolve(new Response(JSON.stringify(status())));
  assert.equal((await pending).items[0]!.name, "alpha");
});
test("abort and server errors do not retry or turn missing batch into empty success", async (t) => {
  assert.ok(model);
  clock(t);
  let calls = 0;
  globalThis.fetch = async () => {
    calls++;
    return new Response('{"code":"bulk_stop_unavailable"}', { status: 404 });
  };
  const r = model.decodeBulkStopReview(review(), ["alpha", "beta"], 42);
  await assert.rejects(
    model.bulkStopAPI.status(r),
    (e) => e instanceof APIError && e.code === "bulk_stop_unavailable",
  );
  assert.equal(calls, 1);
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    model.bulkStopAPI.receipts(r, controller.signal),
    (e) => e instanceof APIError && e.code === "connection_unknown",
  );
  assert.equal(calls, 1);
  const late = deferred<Response>();
  globalThis.fetch = () => {
    calls++;
    return late.promise;
  };
  const active = new AbortController();
  const pending = model.bulkStopAPI.execute(r, active.signal);
  active.abort();
  await assert.rejects(
    bounded(pending),
    (e) => e instanceof APIError && e.code === "connection_unknown",
  );
  late.resolve(new Response(JSON.stringify(status())));
  await flush();
  assert.equal(calls, 2);
});

test("receipt timestamps preserve existing ordinary Job RFC3339 offsets without relaxing review UTC", () => {
  assert.ok(model);
  const r = model.decodeBulkStopReview(review(), ["alpha", "beta"], 42);
  const raw = {
    items: r.items.map(({ name, childPlanId }, index) => ({
      name,
      childPlanId,
      observation: "receipt",
      job: {
        id: (index ? "b" : "a").repeat(48),
        status: "succeeded",
        version: 43 + index,
        at: "2026-11-16T12:00:00.123456789+08:00",
      },
    })),
  };
  assert.equal(
    model.decodeBulkStopReceipts(raw, r).items[0]!.job?.at,
    "2026-11-16T12:00:00.123456789+08:00",
  );
  for (const at of [
    "2026-02-30T12:00:00+08:00",
    "2026-11-16T12:00:00+24:00",
    "2026-11-16T12:00:00+08:60",
    "2026-11-16T12:00:00",
  ]) {
    const invalidRaw = structuredClone(raw);
    invalidRaw.items[0]!.job.at = at;
    assert.throws(() => model!.decodeBulkStopReceipts(invalidRaw, r), invalid);
  }
  assert.throws(
    () =>
      model!.decodeBulkStopReview(
        { ...review(), expiresAt: raw.items[0]!.job.at },
        ["alpha", "beta"],
        42,
      ),
    invalid,
  );
});

test("batch state cannot promote unresolved or out-of-order items into terminal safety", () => {
  assert.ok(model);
  const r = model.decodeBulkStopReview(review(), ["alpha", "beta"], 42);
  const cases: [string, string[]][] = [];
  for (const batch of ["completed", "cancelled", "halted", "expired"])
    for (const uncertain of ["running", "unknown", "pending"])
      cases.push([batch, ["succeeded", uncertain]]);
  cases.push(
    ["unknown", ["not_attempted", "not_attempted"]],
    ["unknown", ["unknown", "unknown"]],
    ["unknown", ["unknown", "pending"]],
    ["unknown", ["unknown", "succeeded"]],
    ["running", ["running", "running"]],
    ["running", ["pending", "running"]],
    ["running", ["pending", "succeeded"]],
    ["running", ["running", "succeeded"]],
    ["running", ["failed", "pending"]],
    ["running", ["not_attempted", "pending"]],
    ["cancelled", ["failed", "not_attempted"]],
    ["expired", ["succeeded", "not_attempted"]],
    ["halted", ["not_attempted", "succeeded"]],
    ["halted", ["failed", "failed"]],
    ["halted", ["failed", "succeeded"]],
  );
  for (const [batch, states] of cases) {
    const raw = status();
    raw.state = batch;
    raw.items.forEach((item, i) => {
      item.state = states[i]!;
    });
    raw.expectedVersion += states.filter((s) => s === "succeeded").length;
    assert.throws(
      () => model!.decodeBulkStopStatus(raw, r),
      invalid,
      batch + ":" + states.join(","),
    );
    assert.throws(() => model!.decodeBulkStopCancel(raw, r), invalid);
  }
});

test("idempotency conflict remains a readable halted outcome, not malformed transport", () => {
  assert.ok(model);
  const r = model.decodeBulkStopReview(review(), ["alpha", "beta"], 42);
  const raw = {
    ...status(),
    state: "halted",
    code: "idempotency_conflict",
    items: status().items.map((item) => ({
      ...item,
      state: "not_attempted",
      code: "idempotency_conflict",
    })),
  };
  const got = model.decodeBulkStopStatus(raw, r);
  assert.equal(got.state, "halted");
  assert.equal(got.code, "idempotency_conflict");
  assert.equal(got.items[0]!.state, "not_attempted");
  assert.equal(got.items[0]!.code, "idempotency_conflict");
});

test("safe-code projection matches every current Go allowlisted code without permitting extras", () => {
  assert.ok(model);
  const backend = readFileSync(
    new URL("../../internal/core/service_bulk_stop.go", import.meta.url),
    "utf8",
  );
  const frontend = readFileSync(
    new URL("../src/service-bulk-stop-api.ts", import.meta.url),
    "utf8",
  );
  const goCase = backend.match(
    /func bulkStopSafeCode\(code string\) string \{[\s\S]*?case ([\s\S]*?):\s*return code/,
  );
  const tsSet = frontend.match(/const safeCodes = new Set\(\[([\s\S]*?)\]\)/);
  assert.ok(goCase, "Go safe code projection must remain recognizable");
  assert.ok(tsSet, "frontend safe code projection must remain recognizable");
  const literals = (s: string) =>
    [...s.matchAll(/"([^"]*)"/g)]
      .map((m) => m[1]!)
      .filter(Boolean)
      .sort();
  const codes = literals(goCase[1]!);
  assert.deepEqual(literals(tsSet[1]!), codes);
  const r = model.decodeBulkStopReview(review(), ["alpha", "beta"], 42);
  for (const code of codes) {
    const raw = {
      ...status(),
      state: "halted",
      code,
      items: status().items.map((item) => ({
        ...item,
        state: "not_attempted",
        code,
      })),
    };
    assert.equal(model.decodeBulkStopStatus(raw, r).code, code);
  }
});
