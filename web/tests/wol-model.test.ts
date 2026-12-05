import assert from "node:assert/strict";
import test from "node:test";
import { messages, localeKeys } from "../src/locales.ts";
const model = await import("../src/wol-model.ts").catch(() => null);
test("WoL model exists before admission can be enabled", () =>
  assert.ok(model));
const id = "a".repeat(48),
  jobId = "b".repeat(48),
  digest = "d".repeat(64);
export const config = {
  mac: "02:11:22:33:44:55",
  interfaceName: "synthetic0",
  sourceIPv4: "192.168.12.2",
  subnetCIDR: "192.168.12.0/24",
  mode: "unicast",
  destinationIPv4: "192.168.12.3",
  port: 9,
} as const;
export const plan = () => ({
  id,
  actor: "synthetic-owner",
  identityVersion: 2,
  version: 3,
  operation: "wol.send",
  before: { kind: "wol", name: "synthetic", enabled: true, wol: { ...config } },
  after: { kind: "wol", name: "synthetic", enabled: true, wol: { ...config } },
  expires: "2099-01-01T00:00:00Z",
  digest,
  cancelled: false,
  wol: {
    target: {
      config: { ...config },
      interfaceIndex: 2,
      payloadBytes: 102,
      datagrams: 1,
    },
    frontier: {
      ordinal: 0,
      unknownCount: 0,
      unknownDigest: digest,
      latestUnknownJobId: "",
    },
    unknownAcknowledged: false,
  },
});
export const job = (status = "running", code = "") => ({
  id: jobId,
  planId: id,
  operation: "wol.send",
  service: "synthetic",
  actor: "synthetic-owner",
  digest,
  version: 3,
  at: "2026-11-09T00:00:00Z",
  status,
  ...(code ? { code } : {}),
  wol: { review: plan().wol, ordinal: 1 },
});
if (model) {
  test("field canonicalization is narrow and saves only passive WoL fields", () => {
    const d = {
      name: "synthetic",
      enabled: false,
      ...config,
      mac: "02-AB-22-33-44-55",
    };
    assert.equal(model.wolField(d), null);
    const payload = model.wolPayload(d);
    assert.equal(payload.wol.mac, "02:ab:22:33:44:55");
    assert.deepEqual(Object.keys(payload).sort(), [
      "enabled",
      "kind",
      "name",
      "wol",
    ]);
    for (const mac of [
      "00:00:00:00:00:00",
      "ff:ff:ff:ff:ff:ff",
      "01:11:22:33:44:55",
      " 02:11:22:33:44:55",
    ]) {
      assert.equal(model.wolField({ ...d, mac }), "mac");
    }
    for (const sourceIPv4 of [
      "192.168.012.2",
      "::ffff:192.168.12.2",
      "192.168.12.0",
    ]) {
      assert.equal(model.wolField({ ...d, sourceIPv4 }), "sourceIPv4");
    }
    assert.equal(
      model.wolField({ ...d, subnetCIDR: "192.168.12.2/24" }),
      "subnetCIDR",
    );
    assert.equal(
      model.wolField({ ...d, destinationIPv4: "192.168.12.255" }),
      "destinationIPv4",
    );
    assert.equal(
      model.wolField({
        ...d,
        mode: "directed-broadcast",
        destinationIPv4: "192.168.12.255",
      }),
      null,
    );
  });
  test("TestWOLTypedReceiptExactMatch rejects every immutable mismatch", () => {
    const ctx = model.wolReadContext(plan(), 2);
    assert.ok(ctx);
    assert.ok(model.wolReceiptJob(ctx, job()));
    for (const patch of [
      { operation: "stun.binding" },
      { planId: "c".repeat(48) },
      { service: "foreign" },
      { version: 4 },
      { digest: "c".repeat(64) },
      { wol: { ...job().wol, ordinal: 2 } },
      {
        wol: {
          ...job().wol,
          review: {
            ...plan().wol,
            target: { ...plan().wol.target, payloadBytes: 103 },
          },
        },
      },
      {
        wol: {
          ...job().wol,
          review: {
            ...plan().wol,
            target: { ...plan().wol.target, datagrams: 2 },
          },
        },
      },
      {
        wol: {
          ...job().wol,
          review: {
            ...plan().wol,
            target: { ...plan().wol.target, interfaceIndex: 3 },
          },
        },
      },
      {
        wol: {
          ...job().wol,
          review: {
            ...plan().wol,
            frontier: { ...plan().wol.frontier, unknownDigest: "c".repeat(64) },
          },
        },
      },
      { extra: true },
    ])
      assert.equal(
        model.wolReceiptJob(ctx, { ...job(), ...patch }),
        null,
        JSON.stringify(patch),
      );
    assert.ok(
      model.wolReceiptJob(ctx, job("succeeded", "wol_socket_accepted")),
    );
    assert.equal(
      model.wolReceiptJob(ctx, job("failed", "wol_socket_accepted")),
      null,
    );
    assert.equal(
      model.wolReceiptJob(ctx, job("succeeded", "wol_cancelled")),
      null,
    );
    assert.ok(model.wolReceiptJob(ctx, job("unknown", "interrupted")));
    const stable = { ...ctx, jobId: jobId, at: job().at };
    assert.equal(
      model.wolReceiptJob(stable, { ...job(), id: "c".repeat(48) }),
      null,
    );
    assert.equal(
      model.wolReceiptJob(stable, { ...job(), at: "2026-11-10T00:00:00Z" }),
      null,
    );
  });
  test("RAM recovery is read-only; discovery is unique original PlanID and never execution", () => {
    const a = new model.WOLApproval();
    a.review(plan(), "synthetic-key", 2);
    const request = a.execution();
    assert.equal(request.planId, id);
    assert.throws(() => a.execution());
    const ctx = a.recovery();
    assert.ok(ctx);
    assert.equal("key" in ctx, false);
    assert.equal("plan" in ctx, false);
    const restored = new model.WOLApproval();
    restored.restore(ctx);
    assert.throws(() => restored.execution());
    assert.equal(model.wolDiscover(ctx, [job(), job()]), null);
    assert.equal(
      model.wolDiscover(ctx, [{ ...job(), planId: "c".repeat(48) }]),
      null,
    );
    assert.equal(model.wolDiscover(ctx, [job()])?.id, jobId);
  });
  test("capability reasons and errors are closed, unavailable rows cannot become selection", () => {
    for (const reason of [
      "platform_unsupported",
      "network_policy_blocked",
      "interface_unavailable",
      "interface_limit",
      "no_suitable_interface",
    ])
      assert.ok(
        model.wolInterfaces({ available: false, reason, interfaces: [] }),
      );
    assert.equal(
      model.wolInterfaces({ available: true, reason: "", interfaces: [] }),
      null,
    );
    assert.equal(
      model.wolInterfaces({
        available: false,
        reason: "other",
        interfaces: [],
      }),
      null,
    );
    for (const code of model.wolCodes)
      assert.notEqual(model.wolError(code), "error");
  });
}
if (model) {
  test("strict WoL JSON rejects duplicate/case/Unicode and trailing ambiguity", () => {
    assert.equal(typeof model.parseWOLJSON, "function");
    for (const raw of [
      '{"available":true,"available":false}',
      '{"a":"\\ud800"}',
      '{"x":null}',
      "{} trailing",
      '{"a":1,}',
    ])
      assert.throws(() => model.parseWOLJSON(raw));
    assert.deepEqual(
      model.parseWOLJSON(
        '{"interfaces":[],"available":false,"reason":"interface_unavailable"}',
      ),
      { interfaces: [], available: false, reason: "interface_unavailable" },
    );
  });
  test("interface response rejects invalid address/name, duplicate and unsorted rows", () => {
    const row = {
      index: 2,
      name: "synthetic0",
      sourceIPv4: "192.168.12.2",
      subnetCIDR: "192.168.12.0/24",
      canUnicast: true,
      canBroadcast: true,
    };
    for (const interfaces of [
      [{ ...row, name: "" }],
      [{ ...row, name: "bad\nname" }],
      [{ ...row, sourceIPv4: "192.168.13.2" }],
      [row, row],
      [{ ...row, index: 3 }, row],
    ])
      assert.equal(
        model.wolInterfaces({ available: true, reason: "", interfaces }),
        null,
      );
    assert.ok(
      model.wolInterfaces({ available: true, reason: "", interfaces: [row] }),
    );
  });
}
if (model) {
  test("enrolled send preview requires exact positive safe current identity version", () => {
    for (const identityVersion of [
      undefined,
      0,
      -1,
      Number.MAX_SAFE_INTEGER + 1,
      2.5,
      "2",
      null,
    ])
      assert.equal(
        model.wolReadContext({ ...plan(), identityVersion }, 2),
        null,
      );
    assert.equal(model.wolReadContext(plan(), 3), null);
    assert.equal(model.wolReadContext(plan(), undefined), null);
    assert.ok(model.wolReadContext(plan(), 2));
  });
}
if (model) {
  test("expired executable previews stay unsubmitted; historical reads never recreate approval", () => {
    const a = new model.WOLApproval();
    a.review(
      { ...plan(), expires: "2020-01-01T00:00:00Z" },
      "synthetic-key",
      2,
    );
    assert.throws(() => a.execution(), /plan_expired/);
    assert.equal(a.submitted, false);
    const c = model.wolHistoricalContext(
      job("succeeded", "wol_socket_accepted"),
    );
    assert.ok(c);
    a.restore(c);
    assert.equal(a.plan, null);
    assert.throws(() => a.execution());
  });
  test("all fixed packet, frontier and closed status/code mutations remain unknown", () => {
    const c = model.wolReadContext(plan(), 2);
    assert.ok(c);
    for (const code of [null, false, 5, {}, "raw_os_error"])
      assert.equal(model.wolReceiptJob(c, { ...job("unknown"), code }), null);
    for (const patch of [
      { wol: { ...job().wol, extra: true } },
      { wol: { ...job().wol, review: { ...plan().wol, extra: true } } },
      {
        wol: {
          ...job().wol,
          review: {
            ...plan().wol,
            frontier: {
              ...plan().wol.frontier,
              latestUnknownJobId: "f".repeat(48),
            },
          },
        },
      },
      {
        wol: {
          ...job().wol,
          review: { ...plan().wol, unknownAcknowledged: true },
        },
      },
    ])
      assert.equal(model.wolReceiptJob(c, { ...job(), ...patch }), null);
    assert.equal(
      model.wolReceipt(c, {
        job: job("succeeded", "wol_socket_accepted"),
        deviceState: "awake",
      }),
      null,
    );
  });
  test("new WoL HTTP transport rejects duplicate JSON, invalid UTF8, oversized and malformed errors", async () => {
    const { api, APIError } = await import("../src/api.ts");
    const original = globalThis.fetch;
    try {
      for (const response of [
        new Response('{"code":"wol_invalid","code":"wol_busy"}', {
          status: 400,
        }),
        new Response('{"code":"wol_invalid","extra":true}', { status: 400 }),
        new Response(new Uint8Array([0xff])),
        new Response(" ".repeat(16385)),
      ]) {
        globalThis.fetch = async () => response;
        await assert.rejects(
          () => api("wol/interfaces"),
          (e) => e instanceof APIError && e.code === "wol_receipt_invalid",
        );
      }
      globalThis.fetch = async () =>
        new Response('{"code":"wol_owner_required"}', { status: 403 });
      await assert.rejects(
        () => api("wol/interfaces"),
        (e) => e instanceof APIError && e.code === "wol_owner_required",
      );
    } finally {
      globalThis.fetch = original;
    }
  });
}

if (model) {
  test("all allowlisted reason and result codes have visible six-locale copy", () => {
    for (const code of model.wolCodes)
      for (const locale of localeKeys)
        assert.equal(
          typeof messages[locale][model.wolError(code)],
          "string",
          code + " " + locale,
        );
  });
}
if (model) {
  test("strict integer lexical and optional-code scalar rules reject numeric repair and null", () => {
    for (const raw of ['{"ordinal":1.0}', '{"ordinal":1e0}', '{"ordinal":-0}'])
      assert.throws(() => model.parseWOLJSON(raw));
    const c = model.wolReadContext(plan(), 2);
    assert.ok(c);
    for (const code of [null, false, 0])
      assert.equal(model.wolReceiptJob(c, { ...job(), code }), null);
  });
}
if (model) {
  test("review minor: interface reason must be a scalar string", () => {
    for (const reason of [
      ["interface_unavailable"],
      { toString: () => "interface_unavailable" },
      null,
      1,
      false,
    ]) {
      assert.equal(
        model.wolInterfaces({ available: false, reason, interfaces: [] }),
        null,
      );
    }
  });
}

test("explicit cancellation proof transport rejects ambiguous or incomplete inherited responses", async () => {
  const { api } = await import("../src/api.ts");
  const old = globalThis.fetch;
  try {
    for (const [path, mode, raw, status] of [
      [
        "cancel",
        "wol-cancel",
        '{"status":"cancelled","status":"cancelled"}',
        200,
      ],
      ["state", "wol-state", '{"jobs":[{}],"jobs":[]}', 200],
      ["state", "wol-state", '{"jobs":[]}', 206],
      ["state", "wol-state", '{"jobs":', 200],
    ] as const) {
      globalThis.fetch = async () =>
        new Response(raw, {
          status,
          headers: { "Content-Type": "application/json" },
        });
      await assert.rejects(() => api(path, undefined, undefined, mode));
    }
  } finally {
    globalThis.fetch = old;
  }
});

test("actual synthetic HTTP full-state bytes satisfy the explicit non-admission validator", async () => {
  assert.ok(model);
  const { readFileSync } = await import("node:fs");
  const fixture = JSON.parse(
    readFileSync(
      new URL("./fixtures/wol-cancel-state.json", import.meta.url),
      "utf8",
    ),
  ) as {
    state: import("../src/api.ts").State;
    plan: import("../src/api.ts").Plan;
  };
  const owner = model.wolCancellationOwner(fixture.state);
  const context = model.wolReadContext(
    fixture.plan,
    fixture.state.identityVersion,
  );
  assert.ok(owner);
  assert.ok(context);
  const { api } = await import("../src/api.ts");
  const original = globalThis.fetch;
  try {
    globalThis.fetch = async () =>
      new Response(JSON.stringify(fixture.state), {
        headers: { "Content-Type": "application/json" },
      });
    const received = await api("state", undefined, undefined, "wol-state");
    assert.deepEqual(
      model.wolCancellationJobs(context, owner, received, []),
      fixture.state.jobs,
    );
    for (const key of Object.keys(fixture.state)) {
      const incomplete = { ...fixture.state } as Record<string, unknown>;
      delete incomplete[key];
      if (key !== "httpDiagnostics")
        assert.equal(
          model.wolCancellationJobs(context, owner, incomplete, []),
          null,
          key,
        );
    }
  } finally {
    globalThis.fetch = original;
  }
});

test("fix1 actual mixed legacy TCP/WoL state preserves omitted-kind compatibility and strict evidence", async () => {
  assert.ok(model);
  const { readFileSync } = await import("node:fs");
  const fixture = JSON.parse(
    readFileSync(
      new URL("./fixtures/wol-cancel-mixed-legacy-state.json", import.meta.url),
      "utf8",
    ),
  ) as {
    state: import("../src/api.ts").State;
    plan: import("../src/api.ts").Plan;
  };
  const legacy = fixture.state.services.find((s) => s.name === "legacy-tcp")!;
  assert.equal(Object.hasOwn(legacy, "kind"), false);
  assert.equal(
    fixture.state.services.some((s) => s.kind === "wol"),
    true,
  );
  const owner = model.wolCancellationOwner(fixture.state)!;
  const context = model.wolReadContext(
    fixture.plan,
    fixture.state.identityVersion,
  )!;
  assert.ok(owner);
  assert.ok(context);
  assert.deepEqual(
    model.wolCancellationJobs(context, owner, fixture.state, []),
    fixture.state.jobs,
  );
  for (const invalid of [null, false, 0, [], {}]) {
    const state = structuredClone(fixture.state);
    Object.assign(state.services.find((s) => s.name === "legacy-tcp")!, {
      kind: invalid,
    });
    assert.equal(
      model.wolCancellationJobs(context, owner, state, []),
      null,
      JSON.stringify(invalid),
    );
  }
  // Omission is a legacy TCP default, not a way to hide malformed WoL data.
  const noWOLKind = structuredClone(fixture.state);
  Reflect.deleteProperty(
    noWOLKind.services.find((s) => s.kind === "wol")!,
    "kind",
  );
  assert.equal(model.wolCancellationJobs(context, owner, noWOLKind, []), null);
  const admitted = {
    ...job("unknown", "interrupted"),
    planId: context.planId,
    service: context.service,
    version: context.version,
    digest: context.digest,
    wol: {
      review: context.review,
      ordinal: context.review.frontier.ordinal + 1,
    },
  };
  const retained = {
    ...fixture.state,
    jobs: [...fixture.state.jobs, admitted],
  };
  assert.ok(model.wolCancellationJobs(context, owner, retained, []));
  for (const corrupt of [
    { ...admitted, wol: undefined },
    { ...admitted, at: "2026-11-09T00:00:00+00:00" },
    { ...admitted, digest: "f".repeat(64) },
  ])
    assert.equal(
      model.wolCancellationJobs(
        context,
        owner,
        { ...fixture.state, jobs: [...fixture.state.jobs, corrupt] },
        [],
      ),
      null,
    );
});

test("schema19 files capability is exact and never substitutes for complete WoL proof", async () => {
  assert.ok(model);
  const { readFileSync } = await import("node:fs");
  const fixture = JSON.parse(
    readFileSync(
      new URL("./fixtures/wol-cancel-state.json", import.meta.url),
      "utf8",
    ),
  );
  const owner = model.wolCancellationOwner(fixture.state)!;
  const context = model.wolReadContext(
    fixture.plan,
    fixture.state.identityVersion,
  )!;
  const check = (value: unknown, known = []) =>
    model.wolCancellationJobs(context, owner, value, known);
  const capability = { available: true, initialized: false, blocked: false };
  for (const schema of [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 16, 17, 18]) {
    assert.deepEqual(check({ ...fixture.state, schema }), fixture.state.jobs);
    assert.deepEqual(
      check({ ...fixture.state, schema, fileBrowser: capability }),
      fixture.state.jobs,
    );
    assert.equal(
      check({
        ...fixture.state,
        schema,
        fileBrowser: { ...capability, initialized: true },
      }),
      null,
    );
  }
  for (const available of [false, true])
    for (const initialized of [false, true])
      for (const blocked of [false, true]) {
        const value = {
          ...fixture.state,
          schema: 19,
          fileBrowser: { available, initialized, blocked },
        };
        assert.deepEqual(check(value), fixture.state.jobs);
        for (const key of Object.keys(fixture.state)) {
          if (key === "httpDiagnostics") continue;
          const missing = { ...value };
          delete missing[key];
          assert.equal(check(missing), null, "required " + key);
        }
        for (const patch of [
          { writeBlocked: true },
          { canWrite: false },
          { canManageAccounts: false },
          { sessionStamp: "a".repeat(64) },
          { ownerStamp: "b".repeat(64) },
          { identityVersion: fixture.state.identityVersion + 1 },
          { version: Number.MAX_SAFE_INTEGER + 1 },
          { version: -0 },
          { appliedVersion: -1 },
          { jobs: [...fixture.state.jobs, fixture.state.jobs[0]] },
          { jobs: [{}] },
          { extra: true },
        ])
          assert.equal(
            check({ ...value, ...patch }),
            null,
            JSON.stringify(patch),
          );
      }
  for (const capability of [
    undefined,
    null,
    false,
    [],
    {},
    { available: true, initialized: false },
    { available: 1, initialized: false, blocked: false },
    { available: true, initialized: null, blocked: false },
    { available: true, initialized: false, blocked: "false" },
    { available: true, initialized: false, blocked: false, extra: true },
  ])
    assert.equal(
      check({
        ...fixture.state,
        schema: 19,
        ...(capability === undefined ? {} : { fileBrowser: capability }),
      }),
      null,
    );
  for (const schema of [13, 14, 15, 29, Number.MAX_SAFE_INTEGER])
    assert.equal(
      check({ ...fixture.state, schema, fileBrowser: capability }),
      null,
    );
  const original = {
    ...job("unknown", "interrupted"),
    planId: context.planId,
    service: context.service,
    version: context.version,
    digest: context.digest,
    wol: {
      review: context.review,
      ordinal: context.review.frontier.ordinal + 1,
    },
  };
  const value = { ...fixture.state, schema: 19, fileBrowser: capability };
  assert.equal(check(value, [original]), null, "missing original retained job");
  assert.equal(
    check({
      ...value,
      jobs: [...value.jobs, { ...original, digest: "f".repeat(64) }],
    }),
    null,
  );
  assert.ok(check({ ...value, jobs: [...value.jobs, original] }));
});

test("forwarding diagnostics metadata cannot break complete-state WoL non-admission proof or substitute for its authority", async () => {
  assert.ok(model);
  const { readFileSync } = await import("node:fs");
  const fixture = JSON.parse(
    readFileSync(
      new URL("./fixtures/wol-cancel-state.json", import.meta.url),
      "utf8",
    ),
  );
  const owner = model.wolCancellationOwner(fixture.state)!;
  const context = model.wolReadContext(
    fixture.plan,
    fixture.state.identityVersion,
  )!;
  const check = (value: unknown) =>
    model.wolCancellationJobs(context, owner, value, []);
  const sample = {
    version: 1,
    protocol: "tcp",
    instance: "c".repeat(48),
    startedAt: "2026-11-16T10:00:00Z",
    sampledAt: "2026-11-16T10:00:01Z",
    code: "no_traffic",
    tcp: {
      accepted: 0,
      connected: 0,
      active: 0,
      bytesToTarget: 0,
      bytesToClient: 0,
      dialFailures: 0,
      transferFailures: 0,
      sourceRejected: 0,
      localRejected: 0,
      globalRejected: 0,
    },
  };
  for (const forwardingDiagnostics of [{}, { transport: sample }]) {
    const value = { ...fixture.state, forwardingDiagnostics };
    assert.deepEqual(check(value), fixture.state.jobs);
    for (const patch of [
      { jobs: undefined },
      { runtime: undefined },
      { canWrite: false },
      { sessionStamp: "f".repeat(64) },
      { identityVersion: fixture.state.identityVersion + 1 },
      { extra: true },
    ])
      assert.equal(check({ ...value, ...patch }), null);
  }
  for (const forwardingDiagnostics of [null, [], false, "bad", 0]) {
    assert.equal(check({ ...fixture.state, forwardingDiagnostics }), null);
  }
});

test("storage read capability is optional boolean metadata, never cancellation authority", async () => {
  assert.ok(model);
  const { readFileSync } = await import("node:fs");
  const fixture = JSON.parse(
    readFileSync(
      new URL("./fixtures/wol-cancel-state.json", import.meta.url),
      "utf8",
    ),
  );
  const owner = model.wolCancellationOwner(fixture.state)!;
  const context = model.wolReadContext(
    fixture.plan,
    fixture.state.identityVersion,
  )!;
  const check = (value: unknown) =>
    model.wolCancellationJobs(context, owner, value, []);
  for (const canReadStorageCapacity of [true, false]) {
    const value = { ...fixture.state, canReadStorageCapacity };
    assert.deepEqual(check(value), fixture.state.jobs);
    for (const patch of [
      { canWrite: false },
      { jobs: undefined },
      { ownerStamp: "f".repeat(64) },
      { extra: true },
    ])
      assert.equal(check({ ...value, ...patch }), null);
  }
  for (const canReadStorageCapacity of [null, 0, "true", [], {}])
    assert.equal(check({ ...fixture.state, canReadStorageCapacity }), null);
});

test("device group is optional, canonical, and submitted only with a nonempty label", () => {
  assert.ok(model);
  const draft = { name: "device", enabled: true, ...config };
  assert.equal(Object.hasOwn(model.wolPayload(draft).wol, "group"), false);
  assert.equal(
    model.wolPayload({ ...draft, group: "家庭实验室" }).wol.group,
    "家庭实验室",
  );
  for (const group of [
    " 家庭",
    "家庭 ",
    "line\nfeed",
    "straße💡",
    "a".repeat(33),
  ])
    assert.equal(model.wolField({ ...draft, group }), "group");
});
