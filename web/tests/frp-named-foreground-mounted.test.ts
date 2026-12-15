import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { flush, harness } from "./auth-static-harness.ts";

const owner = "a".repeat(64);
const session = "b".repeat(64);
const reply = (a: "running" | "stopped") => ({
  ok: true,
  status: 200,
  json: async () => ({
    port: 8443,
    version: 1,
    services: [
      {
        slot: "a",
        host: "a.fixture.invalid",
        state: a,
        revision: "c".repeat(32),
      },
      {
        slot: "b",
        host: "b.fixture.invalid",
        state: "running",
        revision: "d".repeat(32),
      },
    ],
  }),
});
function deferred<T>() {
  let finish!: (value: T) => void;
  const value = new Promise<T>((resolve) => {
    finish = resolve;
  });
  return { finish, value };
}

test("foregrounding during the first named FRP read recovers only with a fresh GET", async (t) => {
  const oldRead = deferred<ReturnType<typeof reply>>();
  const freshRead = deferred<ReturnType<typeof reply>>();
  const calls: { path: string; method?: string }[] = [];
  const host = harness(
    async () => {
      throw Error("no generic API");
    },
    undefined,
    {
      api: { managementHeaders: () => ({ "X-Happy-Session": session }) },
      globals: {
        AbortSignal,
        fetch: (path: string, options: RequestInit) => {
          calls.push({ path, method: options.method });
          return calls.length === 1 ? oldRead.value : freshRead.value;
        },
      },
    },
  );
  const mounted = host.mount("FRPNamedPairPanel.vue", {
    owner,
    session,
    locale: "en",
  });
  t.after(() => mounted.app.unmount());
  await flush();
  assert.equal(calls.length, 1);
  host.setVisibility("hidden");
  host.setVisibility("visible");
  assert.equal(calls.length, 1);
  oldRead.finish(reply("running"));
  await flush();
  assert.deepEqual(
    calls,
    Array.from({ length: 2 }, () => ({
      path: "/api/frp-peer/named-pair",
      method: "GET",
    })),
  );
  assert.equal(
    host.nodes().some((n) => n.props.id === "frp-named-pane"),
    false,
    "obsolete running status was not accepted as current",
  );
  freshRead.finish(reply("stopped"));
  await flush();
  assert.ok(host.id("frp-named-start-a"));
  assert.equal(
    host.nodes().some((n) => n.props.id === "frp-named-start-b"),
    false,
  );
  assert.equal(
    host.nodes().some((n) => n.props.id === "frp-named-preview-a"),
    false,
  );
});

type FixtureResponse = {
  ok: boolean;
  status: number;
  json: () => Promise<unknown>;
};

function setup(t: TestContext) {
  const calls: {
    path: string;
    method?: string;
    finish: (r: FixtureResponse) => void;
  }[] = [];
  const host = harness(
    async () => {
      throw Error("no generic API");
    },
    undefined,
    {
      api: { managementHeaders: () => ({ "X-Happy-Session": session }) },
      globals: {
        AbortSignal,
        fetch: (path: string, options: RequestInit) => {
          const result = deferred<FixtureResponse>();
          calls.push({ path, method: options.method, finish: result.finish });
          return result.value;
        },
      },
    },
  );
  const mounted = host.mount("FRPNamedPairPanel.vue", {
    owner,
    session,
    locale: "en",
  });
  let disposed = false;
  const dispose = () => {
    if (!disposed) {
      disposed = true;
      mounted.app.unmount();
    }
  };
  t.after(dispose);
  return {
    host,
    calls,
    dispose,
    props: mounted.props,
    exists: (id: string) => host.nodes().some((n) => n.props.id === id),
    cycle: () => {
      host.setVisibility("hidden");
      host.setVisibility("visible");
    },
  };
}

test("named foreground read coalesces the newest visible epoch without accepting either stale result", async (t) => {
  const f = setup(t);
  await flush();
  f.cycle();
  f.cycle();
  assert.equal(f.calls.length, 1);
  f.calls[0]!.finish(reply("running"));
  await flush();
  assert.equal(f.calls.length, 2);
  f.cycle();
  f.cycle();
  f.calls[1]!.finish(reply("running"));
  await flush();
  assert.equal(f.calls.length, 3);
  assert.equal(f.exists("frp-named-preview-a"), false);
  f.calls[2]!.finish(reply("stopped"));
  await flush();
  assert.equal(f.calls.length, 3);
  assert.ok(f.exists("frp-named-start-a"));
  assert.ok(f.calls.every((r) => r.method === "GET"));
});

test("hide, disposal and actor replacement cancel queued old named reads", async (t) => {
  for (const invalidate of ["hide", "unmount", "owner", "session"] as const) {
    const f = setup(t);
    await flush();
    f.cycle();
    if (invalidate === "hide") f.host.setVisibility("hidden");
    if (invalidate === "unmount") f.dispose();
    if (invalidate === "owner") f.props.owner = "e".repeat(64);
    if (invalidate === "session") f.props.session = "f".repeat(64);
    await flush();
    const allowed = invalidate === "owner" ? 2 : 1;
    assert.equal(f.calls.length, allowed, invalidate);
    f.calls[0]!.finish(reply("running"));
    await flush();
    assert.equal(f.calls.length, allowed, invalidate);
    assert.equal(f.exists("frp-named-preview-a"), false, invalidate);
    if (invalidate === "owner") {
      f.calls[1]!.finish(reply("stopped"));
      await flush();
      assert.ok(f.exists("frp-named-start-a"));
    }
    f.dispose();
  }
});

test("foreground read preserves uncertain named start and cannot acknowledge it", async (t) => {
  const f = setup(t);
  await flush();
  f.calls[0]!.finish(reply("stopped"));
  await flush();
  void f.host.id("frp-named-start-a").props.onClick();
  await flush();
  f.calls[1]!.finish(reply("stopped"));
  await flush();
  assert.deepEqual(
    f.calls.map((r) => r.method),
    ["GET", "GET", "POST"],
  );
  f.cycle();
  f.calls[2]!.finish({ ...reply("stopped"), ok: false, status: 409 });
  await flush();
  assert.deepEqual(
    f.calls.map((r) => r.method),
    ["GET", "GET", "POST", "GET"],
  );
  f.calls[3]!.finish(reply("stopped"));
  await flush();
  assert.ok(f.exists("frp-named-receipt"));
  assert.equal(f.exists("frp-named-ack"), false);
  assert.equal(f.exists("frp-named-start-a"), false);
  void f.host.id("frp-named-refresh").props.onClick();
  await flush();
  f.calls[4]!.finish(reply("stopped"));
  await flush();
  assert.ok(f.exists("frp-named-ack"));
  assert.ok(f.exists("frp-named-receipt"));
  assert.deepEqual(
    f.calls.map((r) => r.method),
    ["GET", "GET", "POST", "GET", "GET"],
  );
});

test("a late retirement preview cannot reappear after foregrounding", async (t) => {
  const f = setup(t);
  await flush();
  f.calls[0]!.finish(reply("running"));
  await flush();
  void f.host.id("frp-named-preview-a").props.onClick();
  await flush();
  f.calls[1]!.finish(reply("running"));
  await flush();
  assert.deepEqual(
    f.calls.map((r) => r.method),
    ["GET", "GET", "POST"],
  );
  f.cycle();
  f.calls[2]!.finish({
    ok: true,
    status: 200,
    json: async () => ({
      status: "preview",
      preview: "A".repeat(26),
      slot: "a",
      port: 8443,
      host: "a.fixture.invalid",
      otherHost: "b.fixture.invalid",
    }),
  });
  await flush();
  assert.equal(f.exists("frp-named-confirm"), false);
  f.calls[3]!.finish(reply("running"));
  await flush();
  assert.ok(f.exists("frp-named-preview-a"));
  assert.equal(f.exists("frp-named-confirm"), false);
  assert.deepEqual(
    f.calls.map((r) => r.method),
    ["GET", "GET", "POST", "GET"],
  );
});

test("a named retirement receipt stays bound to its original operator across foregrounding", async (t) => {
  for (const scenario of [
    "confirmed",
    "partially confirmed",
    "replaced owner",
  ] as const) {
    await t.test(scenario, async (t) => {
      const f = setup(t);
      await flush();
      f.calls[0]!.finish(reply("running"));
      await flush();
      void f.host.id("frp-named-preview-a").props.onClick();
      await flush();
      f.calls[1]!.finish(reply("running"));
      await flush();
      f.calls[2]!.finish({
        ok: true,
        status: 200,
        json: async () => ({
          status: "preview",
          preview: "A".repeat(26),
          slot: "a",
          port: 8443,
          host: "a.fixture.invalid",
          otherHost: "b.fixture.invalid",
        }),
      });
      await flush();
      void f.host.id("frp-named-confirm").props.onClick();
      await flush();
      f.calls[3]!.finish(reply("running"));
      await flush();
      assert.deepEqual(
        f.calls.map((r) => r.method),
        ["GET", "GET", "POST", "GET", "POST"],
      );

      f.cycle();
      if (scenario === "replaced owner") {
        f.props.owner = "e".repeat(64);
        await flush();
      }
      const confirmed = scenario !== "partially confirmed";
      f.calls[4]!.finish({
        ok: true,
        status: 200,
        json: async () => ({
          status: confirmed ? "retired" : "unconfirmed",
          slot: "a",
          host: "a.fixture.invalid",
          durable: true,
          drained: confirmed,
          workerStopped: confirmed,
          sameSiblingObserved: confirmed,
        }),
      });
      await flush();
      assert.deepEqual(
        f.calls.map((r) => r.method),
        ["GET", "GET", "POST", "GET", "POST", "GET"],
      );
      f.calls[5]!.finish(reply("stopped"));
      await flush();

      assert.equal(
        f.exists("frp-named-ack"),
        false,
        "a foreground read cannot approve anything",
      );
      if (scenario === "replaced owner") {
        assert.equal(f.exists("frp-named-receipt"), false);
      } else {
        const receipt = f.host.id("frp-named-receipt");
        const text = [
          receipt.text,
          ...receipt.children.map((n) => n.text),
        ].join(" ");
        assert.match(
          text,
          confirmed ? /Durably retired/ : /Retirement was saved/,
        );
        assert.doesNotMatch(text, /Outcome unconfirmed/);
      }
    });
  }
});
