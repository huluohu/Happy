import test, { type TestContext } from "node:test";
import assert from "node:assert/strict";
import { click, flush, harness, set } from "./auth-static-harness.ts";
const pins = ["1", "2", "3", "4", "5"].map((s) => s.repeat(64));
const owner = "a".repeat(64),
  session = "b".repeat(64);
function fixture(
  t: TestContext,
  wrongTarget = false,
  recover?: () => Promise<Response>,
  savedRead?: () => Promise<Response>,
  initiallySaved = false,
  refused = false,
  managementPort = 8443,
) {
  const reads: RequestInit[] = [];
  const calls: Record<string, unknown>[] = [];
  const h = harness(
    async () => {
      throw Error("unexpected API");
    },
    undefined,
    {
      origin: "https://127.0.0.1:" + managementPort,
      api: { managementHeaders: () => ({ "X-Happy-Session": session }) },
      components: ["./FRPManagedSTCPSetup.vue"],
      globals: {
        AbortSignal,
        fetch: async (path: string, r: RequestInit) => {
          assert.equal(path, "/api/frp-peer/managed-stcp");
          assert.equal(
            (r.headers as Record<string, string>)["X-Happy-Owner"],
            owner,
          );
          if (r.method === "GET") {
            reads.push(r);
            if (initiallySaved) return receipt();
            if (reads.length > 1 && savedRead) return savedRead();
            if (recover && reads.length > 1) return recover();
            return Response.json({ status: "prepare", pins });
          }
          const q = JSON.parse(String(r.body));
          calls.push(q);
          if (refused && q.confirm) return new Response(null, { status: 409 });
          if (recover && q.confirm) throw Error("lost reply");
          const view = {
            pins,
            first: q.first,
            second: q.second,
            target: wrongTarget ? "a" : q.target,
            port: q.port,
            digest: "c".repeat(64),
            manifest: "d".repeat(64),
          };
          return {
            ok: true,
            json: async () =>
              q.confirm
                ? { ...view, status: "prepared" }
                : { ...view, status: "review", preview: "N".repeat(26) },
          };
        },
      },
    },
  );
  const { app, props } = h.mount("FRPManagedSTCPPanel.vue", {
    owner,
    session,
    locale: "en",
  });
  t.after(() => app.unmount());
  const exists = (id: string) => h.nodes().some((n) => n.props.id === id);
  const fill = async () => {
    await flush();
    await set(h.id("stcp-first"), "alpha");
    await set(h.id("stcp-second"), "beta");
    await set(h.id("stcp-port"), "18443");
    assert.equal(h.id("stcp-prepare-review").props.disabled, true);
    await click(h.id("stcp-choose-b"));
    await click(h.id("stcp-prepare-review"));
  };
  return { h, calls, fill, exists, reads, props };
}
test("prepare B requires review of both mappings and never enrolls or starts", async (t) => {
  const { h, calls, fill, exists } = fixture(t);
  await fill();
  assert.deepEqual(calls, [
    {
      action: "prepare",
      first: "alpha",
      second: "beta",
      target: "b",
      port: 18443,
    },
  ]);
  assert.ok(exists("stcp-prepare-confirm"));
  await click(h.id("stcp-prepare-confirm"));
  assert.deepEqual(calls[1], {
    ...calls[0],
    confirm: true,
    preview: "N".repeat(26),
  });
  assert.equal(calls.length, 2);
  assert.ok(exists("stcp-prepare-digest"));
  assert.equal(exists("stcp-review"), false);
  assert.equal(exists("stcp-prepare-confirm"), false);
});
test("unreviewed target cannot be approved", async (t) => {
  const f = fixture(t, true);
  await f.fill();
  assert.equal(f.exists("stcp-prepare-confirm"), false);
  assert.equal(f.calls.length, 1);
});
test("backgrounding destroys pending preparation", async (t) => {
  const f = fixture(t);
  await f.fill();
  f.h.setVisibility("hidden");
  await flush();
  f.h.setVisibility("visible");
  await flush();
  assert.equal(f.exists("stcp-prepare-confirm"), false);
  assert.equal(f.calls.length, 1);
});

function receipt(changes: Record<string, unknown> = {}) {
  const raw = JSON.stringify({
    status: "prepared",
    first: "alpha",
    second: "beta",
    target: "b",
    port: 18443,
    pins,
    manifest: "d".repeat(64),
    digest: "c".repeat(64),
    ...changes,
  });
  return new Response(raw, {
    headers: {
      "Content-Type": "application/json",
      "Content-Length": String(raw.length),
    },
  });
}
test("lost preparation receipt is checked in place by a bodyless GET, never by replaying save", async (t) => {
  let changes: Record<string, unknown> = {};
  const f = fixture(t, false, async () => receipt(changes));
  await f.fill();
  await click(f.h.id("stcp-prepare-confirm"));
  assert.equal(f.reads.length, 1);
  assert.equal(f.exists("stcp-prepare-confirm"), false);
  assert.equal(f.exists("stcp-prepare-review"), false);
  for (changes of [
    { status: "prepare" },
    { first: "delta" },
    { second: "zeta" },
    { target: "a" },
    { port: 18543 },
    { pins: [...pins].reverse() },
    { manifest: "e".repeat(64) },
    { digest: "f".repeat(64) },
    { preview: "N".repeat(26) },
  ]) {
    await click(f.h.id("stcp-prepare-check"));
    assert.equal(f.exists("stcp-plan-show"), false);
    assert.equal(f.exists("stcp-prepare-digest"), false);
    assert.equal(f.exists("stcp-prepare-confirm"), false);
    assert.equal(f.exists("stcp-prepare-review"), false);
  }
  changes = {};
  await click(f.h.id("stcp-prepare-check"));
  assert.match(
    f.h.id("stcp-prepare-digest").text ?? "",
    /--frp-managed-stcp-sha256=c{64}/,
  );
  assert.equal(f.exists("stcp-prepare-check"), false);
  await click(f.h.id("stcp-plan-show"));
  assert.ok(f.exists("stcp-plan-json"));
  assert.equal(f.calls.length, 2);
  for (const r of f.reads.slice(1)) {
    assert.equal(r.body, undefined);
    assert.equal(r.cache, "no-store");
    assert.equal(r.redirect, "error");
    assert.equal(r.credentials, "same-origin");
    assert.equal(
      (r.headers as Record<string, string>)["X-Happy-Session"],
      session,
    );
  }
});
test("late recovery after hiding the setup cannot restore its digest", async (t) => {
  let resolve!: (r: Response) => void;
  const f = fixture(
    t,
    false,
    () =>
      new Promise<Response>((r) => {
        resolve = r;
      }),
  );
  await f.fill();
  await click(f.h.id("stcp-prepare-confirm"));
  const checking = click(f.h.id("stcp-prepare-check"));
  await flush();
  assert.ok(f.h.id("stcp-prepare-check").props.disabled);
  await click(f.h.id("stcp-prepare-check"));
  assert.equal(f.reads.length, 2);
  f.h.setVisibility("hidden");
  await flush();
  resolve(receipt());
  await checking;
  assert.equal(f.exists("stcp-prepare-digest"), false);
  assert.equal(f.calls.length, 2);
});

test("a changed mapping invalidates confirmation before it can be sent", async (t) => {
  const f = fixture(t);
  await f.fill();
  await set(f.h.id("stcp-first"), "delta");
  await click(f.h.id("stcp-prepare-confirm"));
  assert.equal(f.calls.length, 1);
  assert.equal(f.exists("stcp-prepare-confirm"), false);
  assert.equal(f.exists("stcp-prepare-digest"), false);
});

for (const recovered of [false, true]) {
  test(
    "same panel can recheck the saved plan after backgrounding, recovered=" +
      recovered,
    async (t) => {
      const saved = async () => receipt();
      const f = fixture(t, false, recovered ? saved : undefined, saved);
      await f.fill();
      await click(f.h.id("stcp-prepare-confirm"));
      if (recovered) await click(f.h.id("stcp-prepare-check"));
      await click(f.h.id("stcp-plan-show"));
      assert.ok(f.exists("stcp-plan-json"));
      const before = f.reads.length;
      f.h.setVisibility("hidden");
      await flush();
      assert.equal(f.exists("stcp-plan-json"), false);
      f.h.setVisibility("visible");
      await flush();
      assert.equal(f.reads.length, before + 1);
      assert.equal(f.exists("stcp-plan-json"), false);
      assert.equal(f.exists("stcp-prepare-confirm"), false);
      assert.ok(f.exists("stcp-plan-show"));
      await click(f.h.id("stcp-plan-show"));
      const plan = JSON.parse(f.h.id("stcp-plan-json").props.value ?? "");
      assert.equal(plan.clients[1].serviceName, "beta");
      assert.equal(plan.clients[1].retirementTarget, true);
      assert.equal(f.reads.length, before + 2);
      assert.ok(f.reads.every((r) => r.method === "GET" && !r.body));
      assert.equal(f.calls.length, 2);
    },
  );
}

test("a saved plan cannot survive changed authority or a different foreground receipt", async (t) => {
  for (const change of [
    "owner",
    "session",
    "refused",
    "open",
    "mapping",
    "pins",
    "extra",
    "length",
  ]) {
    let first = true;
    const f = fixture(t, false, undefined, async () => {
      if (!first) return receipt();
      first = false;
      switch (change) {
        case "refused":
          return new Response(null, { status: 403 });
        case "open":
          return preparing();
        case "mapping":
          return receipt({ target: "a" });
        case "pins":
          return receipt({ pins: [...pins].reverse() });
        case "extra":
          return receipt({ preview: "N".repeat(26) });
        case "length":
          return Response.json(await receipt().json());
        default:
          return receipt();
      }
    });
    await f.fill();
    await click(f.h.id("stcp-prepare-confirm"));
    assert.ok(f.exists("stcp-plan-show"));
    f.h.setVisibility("hidden");
    await flush();
    if (change === "owner" || change === "session") {
      f.props[change] = "f".repeat(64);
      await flush();
      f.props[change] = change === "owner" ? owner : session;
      await flush();
    }
    for (let i = 0; i < 2; i++) {
      f.h.setVisibility("visible");
      await flush();
      assert.equal(f.exists("stcp-plan-show"), false, change);
      assert.equal(f.exists("stcp-plan-json"), false, change);
      f.h.setVisibility("hidden");
      await flush();
    }
    assert.equal(f.reads.length, 3);
    assert.equal(f.calls.length, 2);
  }
});

test("show after return needs its own exact receipt, not just the foreground read", async (t) => {
  let read = 0;
  const f = fixture(t, false, undefined, async () => {
    if (++read === 2) return receipt({ second: "replacement" });
    if (read === 3) return new Response(null, { status: 403 });
    return receipt();
  });
  await f.fill();
  await click(f.h.id("stcp-prepare-confirm"));
  f.h.setVisibility("hidden");
  await flush();
  f.h.setVisibility("visible");
  await flush();
  await click(f.h.id("stcp-plan-show"));
  assert.equal(f.exists("stcp-plan-json"), false);
  await click(f.h.id("stcp-plan-show"));
  assert.equal(f.exists("stcp-plan-show"), false);
  f.h.setVisibility("hidden");
  await flush();
  f.h.setVisibility("visible");
  await flush();
  assert.equal(f.exists("stcp-plan-show"), false);
  assert.equal(read, 4);
  assert.equal(f.calls.length, 2);
});

test("a saved digest after remount cannot recreate a client plan", async (t) => {
  const f = fixture(t, false, undefined, undefined, true);
  await flush();
  assert.ok(f.exists("stcp-prepare-digest"));
  assert.equal(f.exists("stcp-plan-show"), false);
  assert.equal(f.exists("stcp-plan-json"), false);
  assert.equal(f.calls.length, 0);
});

test("recheck the exact saved plan before showing only the four local role defaults", async (t) => {
  let changes: Record<string, unknown> = {};
  const f = fixture(t, false, undefined, async () => receipt(changes));
  await f.fill();
  assert.equal(f.exists("stcp-plan-show"), false);
  await click(f.h.id("stcp-prepare-confirm"));
  assert.equal(f.exists("stcp-plan-json"), false);
  for (changes of [
    { first: "other" },
    { target: "a" },
    { port: 18444 },
    { pins: [...pins].reverse() },
    { digest: "e".repeat(64) },
    { manifest: "f".repeat(64) },
    { status: "prepare" },
    { token: "private" },
  ]) {
    await click(f.h.id("stcp-plan-show"));
    assert.equal(f.exists("stcp-plan-json"), false);
  }
  changes = {};
  await click(f.h.id("stcp-plan-show"));
  const raw = f.h.id("stcp-plan-json").props.value ?? "";
  assert.deepEqual(JSON.parse(raw), {
    format: "happy-managed-stcp-client-plan-v1",
    relayIP: "127.0.0.1",
    relayPort: 18443,
    namedTLSHost: "",
    clients: [
      {
        slot: "a",
        roles: ["connector", "visitor"],
        serviceName: "alpha",
        certificateSHA256: pins[3],
        retirementTarget: false,
      },
      {
        slot: "b",
        roles: ["connector-secondary", "visitor-secondary"],
        serviceName: "beta",
        certificateSHA256: pins[4],
        retirementTarget: true,
      },
    ],
  });
  assert.equal(f.calls.length, 2);
  assert.ok(f.reads.every((r) => r.method === "GET" && r.body === undefined));
  const before = f.reads.length;
  await click(f.h.id("stcp-plan-show"));
  assert.equal(f.exists("stcp-plan-json"), false);
  assert.equal(f.reads.length, before);
  await click(f.h.id("stcp-plan-show"));
  f.props.session = "f".repeat(64);
  await flush();
  assert.equal(f.exists("stcp-plan-json"), false);
  assert.equal(f.calls.length, 2);
});

test("a late plan cannot cross a hidden page or owner change", async (t) => {
  for (const hidden of [true, false]) {
    let resolve!: (r: Response) => void;
    const f = fixture(
      t,
      false,
      undefined,
      () =>
        new Promise<Response>((r) => {
          resolve = r;
        }),
    );
    await f.fill();
    await click(f.h.id("stcp-prepare-confirm"));
    const opening = click(f.h.id("stcp-plan-show"));
    await flush();
    if (hidden) f.h.setVisibility("hidden");
    else f.props.owner = "f".repeat(64);
    await flush();
    resolve(receipt());
    await opening;
    assert.equal(f.exists("stcp-plan-json"), false);
    assert.equal(f.calls.length, 2);
  }
});

function preparing(changes: Record<string, unknown> = {}) {
  const body = JSON.stringify({ status: "prepare", pins, ...changes });
  return new Response(body, {
    headers: {
      "Content-Type": "application/json",
      "Content-Length": String(body.length),
    },
  });
}

test("an exact empty preparation lets the owner leave the old receipt locally and review again", async (t) => {
  const f = fixture(t, false, async () => preparing(), undefined, false, true);
  await f.fill();
  await click(f.h.id("stcp-prepare-confirm"));
  assert.equal(f.exists("stcp-prepare-forget"), false);
  await click(f.h.id("stcp-prepare-check"));
  assert.equal(f.exists("stcp-prepare-review"), false);
  assert.equal(f.exists("stcp-prepare-digest"), false);
  const requests = [f.reads.length, f.calls.length];
  await click(f.h.id("stcp-prepare-forget"));
  assert.deepEqual([f.reads.length, f.calls.length], requests);
  assert.equal(f.exists("stcp-prepare-check"), false);
  assert.equal(f.exists("stcp-prepare-confirm"), false);
  assert.equal(f.h.id("stcp-prepare-review").props.disabled, true);
  await click(f.h.id("stcp-choose-a"));
  await set(f.h.id("stcp-first"), "gamma");
  await click(f.h.id("stcp-prepare-review"));
  assert.deepEqual(f.calls[2], {
    action: "prepare",
    first: "gamma",
    second: "beta",
    target: "a",
    port: 18443,
  });
  assert.equal(f.calls.length, 3);
  assert.equal(f.exists("stcp-prepare-confirm"), true);
});

test("changed, ambiguous or superseded snapshots never unlock the old receipt", async (t) => {
  let response = () => preparing();
  const f = fixture(t, false, async () => response());
  await f.fill();
  await click(f.h.id("stcp-prepare-confirm"));
  await click(f.h.id("stcp-prepare-check"));
  const old = f.h.id("stcp-prepare-forget");
  for (response of [
    () => preparing({ pins: [...pins].reverse() }),
    () => preparing({ digest: "" }),
    () => receipt({ status: "prepare" }),
    () => Response.json({ status: "prepare", pins }),
    () => new Response(null, { status: 409 }),
  ]) {
    await click(f.h.id("stcp-prepare-check"));
    assert.equal(f.exists("stcp-prepare-forget"), false);
    await click(old);
    assert.equal(f.exists("stcp-prepare-review"), false);
  }
  response = () => receipt();
  await click(f.h.id("stcp-prepare-check"));
  assert.equal(f.exists("stcp-prepare-digest"), true);
  assert.equal(f.calls.length, 2);
});

test("changing the original owner session removes the local release choice", async (t) => {
  const f = fixture(t, false, async () => preparing());
  await f.fill();
  await click(f.h.id("stcp-prepare-confirm"));
  await click(f.h.id("stcp-prepare-check"));
  const old = f.h.id("stcp-prepare-forget");
  f.props.session = "e".repeat(64);
  await flush();
  await click(old);
  assert.equal(f.exists("stcp-prepare-forget"), false);
  assert.equal(f.exists("stcp-prepare-review"), false);
  assert.equal(f.calls.length, 2);
});

for (const managementPort of [16666, 8443]) {
  test(
    "cannot seal a relay on the current local management port " +
      managementPort,
    async (t) => {
      const { h, calls, exists } = fixture(
        t,
        false,
        undefined,
        undefined,
        false,
        false,
        managementPort,
      );
      await flush();
      await set(h.id("stcp-first"), "alpha");
      await set(h.id("stcp-second"), "beta");
      await set(h.id("stcp-port"), String(managementPort));
      await click(h.id("stcp-choose-a"));
      assert.equal(h.id("stcp-prepare-review").props.disabled, true);
      assert.match(h.id("stcp-port-conflict").text!, /management/i);
      await click(h.id("stcp-prepare-review"));
      assert.equal(calls.length, 0);
      assert.equal(exists("stcp-prepare-confirm"), false);
      // Do not blacklist 16666 when this instance uses a different port.
      const allowed = managementPort === 16666 ? 8443 : 16666;
      await set(h.id("stcp-port"), String(allowed));
      assert.equal(exists("stcp-port-conflict"), false);
      await click(h.id("stcp-prepare-review"));
      await click(h.id("stcp-prepare-confirm"));
      assert.deepEqual(
        calls.map((q) => [q.action, q.target, q.port]),
        [
          ["prepare", "a", allowed],
          ["prepare", "a", allowed],
        ],
      );
      assert.equal(exists("stcp-prepare-digest"), true);
    },
  );
}
