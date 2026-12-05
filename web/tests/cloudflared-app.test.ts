/* eslint-disable @typescript-eslint/no-explicit-any -- Actual compiled App + owned launcher public DTOs; not provider/browser qualification. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, set, click, type N } from "./auth-static-harness.ts";
import {
  APIError,
  setExpectedSession,
  cloudflaredManagementRequest,
} from "../src/api.ts";
import { cloudflaredEvidence } from "../src/cloudflared-model.ts";
import { messages } from "../src/locales.ts";
const wire = JSON.parse(
  readFileSync(
    new URL("./fixtures/cloudflared-go-wire.json", import.meta.url),
    "utf8",
  ),
);
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
async function until(f: () => boolean) {
  for (let i = 0; i < 100 && !f(); i++) await flush();
  assert.ok(f(), "bounded actual Cloudflared App state reached");
}
function setup(t: test.TestContext, options: any = {}) {
  t.mock.method(
    Date,
    "now",
    () => options.now?.() ?? Date.parse(wire.startReview.expires) - 30000,
  );
  const old = Object.getOwnPropertyDescriptor(globalThis, "location");
  Object.defineProperty(globalThis, "location", {
    configurable: true,
    value: { protocol: "https:", origin: "https://management.test" },
  });
  const state: any = {
    schema: 28,
    version: 1,
    appliedVersion: 1,
    identityVersion: 1,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    canManageAccounts: true,
    canWrite: true,
    canEditProfile: true,
    writeBlocked: false,
    services: [
      {
        name: "live-owned-http",
        kind: "http",
        listen: "127.0.0.1:34173",
        target: "127.0.0.1:18080",
        httpHost: "business.test:34173",
        enabled: !options.prepare,
      },
    ],
    runtime: { "live-owned-http": options.prepare ? "stopped" : "listening" },
    jobs: [],
    audit: [],
    snapshots: [],
    fileBrowser: { available: true, initialized: false, blocked: false },
  };
  const calls: any[] = [];
  const api = async (path: string) => {
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "state")
      return options.stateRead ? options.stateRead() : copy(state);
    throw new APIError("not_found");
  };
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const action = String(url).replace("/api/cloudflared/", "");
    const body = JSON.parse(String(init?.body));
    calls.push({ action, body });
    assert.equal((init?.headers as any)["X-Happy-Owner"], state.ownerStamp);
    assert.equal((init?.headers as any)["X-Happy-Session"], state.sessionStamp);
    const intercept = await options.intercept?.(action, body);
    if (intercept !== undefined) return intercept;
    const value =
      action === "status"
        ? options.prepare
          ? {
              ...wire.ownedActive,
              configVersion: wire.prepareReview.configVersion,
              services: [],
            }
          : options.start
            ? {
                ...wire.ownedActive,
                services: wire.ownedActive.services.map((r: any) => ({
                  ...r,
                  runtime: "closed",
                })),
              }
            : wire.ownedActive
        : action === "live/preview"
          ? options.start
            ? wire.startReview
            : wire.stopReview
          : action === "live/execute"
            ? options.start
              ? wire.startReceipt
              : wire.stopReceipt
            : action === "live/receipt"
              ? options.start
                ? wire.startReceipt
                : wire.stopReceipt
              : action === "prepare/preview"
                ? wire.prepareReview
                : action === "prepare/execute" || action === "prepare/receipt"
                  ? wire.prepareReceipt
                  : { cancelled: true };
    return new Response(JSON.stringify(value), {
      headers: { "Content-Type": "application/json" },
    });
  });
  const h = harness(api, options.transaction, {
    components: ["./CloudflaredManagement.vue"],
    randomUUID: () => "abababab-abab-abab-abab-abababababab",
    routes: ["cloudflare", "docker", "passkey"],
    origin: "https://management.test",
    api: { APIError, setExpectedSession, cloudflaredManagementRequest },
    globals: options.globals,
    expose: [
      "state",
      "prefs",
      "navigate",
      "publishState",
      "mutations",
      "refresh",
      "cloudflaredTransport",
      "cloudflaredEvents",
      "cloudflaredRecoveries",
      "cloudflaredFreshContext",
      "cloudflaredAuthorityContext",
      "authenticated",
      "workspace",
      "stateReadStatus",
    ],
  });
  const v = h.mount("App.vue");
  t.after(() => {
    v.app.unmount();
    setExpectedSession("");
    if (old) Object.defineProperty(globalThis, "location", old);
    else delete (globalThis as any).location;
  });
  return { h, v, state, calls, root: () => v.exposed.value.testState };
}
async function open(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  await click(x.h.id("nav-cloudflare"));
  await until(() => x.calls.some((c) => c.action === "status"));
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "cloudflared-prepare-form"),
  );
}
async function apply(x: ReturnType<typeof setup>) {
  const review = x.h.id("cloudflared-review");
  const button = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        review.contains(n) &&
        text(n) === messages.en.execute,
    );
  assert.ok(button);
  await click(button);
}
test("actual Cloudflared App uses actual-dispatch original evidence and only separately read live receipt settles", async (t) => {
  let release!: (r: Response) => void;
  const x = setup(t, {
    intercept: (a: string) =>
      a === "live/receipt"
        ? new Promise<Response>((r) => (release = r))
        : undefined,
  });
  await open(x);
  await click(x.h.id("cloudflared-live-stop-owned-tunnel"));
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "cloudflared-review"),
  );
  const work = apply(x);
  await until(() => !!release);
  assert.equal(x.root().cloudflaredRecoveries.value.length, 1);
  assert.equal(
    x.root().cloudflaredRecoveries.value[0].runID,
    wire.stopReview.runID,
  );
  assert.equal(x.root().mutations.unknown, true);
  release(
    new Response(JSON.stringify(wire.stopReceipt), {
      headers: { "Content-Type": "application/json" },
    }),
  );
  await work;
  await until(() => x.root().cloudflaredRecoveries.value.length === 0);
  assert.equal(x.calls.filter((c) => c.action === "live/execute").length, 1);
});
test("root does not accept unsolicited Cloudflared evidence or arbitrary settled Jobs", async (t) => {
  const x = setup(t);
  await open(x);
  const root = x.root(),
    ctx = root.cloudflaredFreshContext();
  const e = cloudflaredEvidence(wire.stopReview, ctx);
  root.cloudflaredEvents().unresolved([e]);
  assert.equal(root.cloudflaredRecoveries.value.length, 0);
  root.cloudflaredEvents().settled(e, wire.stopReceipt);
  assert.equal(root.cloudflaredRecoveries.value.length, 0);
});

async function stopReview(x: ReturnType<typeof setup>) {
  await open(x);
  await click(x.h.id("cloudflared-live-stop-owned-tunnel"));
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "cloudflared-review"),
  );
}
test("actual App save-only prepare uses an eligible stopped source, distinct counters and prepare namespace", async (t) => {
  const x = setup(t, { prepare: true });
  await open(x);
  await set(x.h.id("cloudflared-name"), wire.prepareReview.name);
  await set(x.h.id("cloudflared-source"), wire.prepareReview.sourceService);
  await set(
    x.h.id("cloudflared-tunnel"),
    wire.prepareReview.definition.tunnelID,
  );
  await set(
    x.h.id("cloudflared-hostname"),
    wire.prepareReview.definition.hostname,
  );
  await x.h
    .id("cloudflared-prepare-form")
    .props.onSubmit({ preventDefault() {} });
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "cloudflared-review"),
  );
  await apply(x);
  await until(
    () =>
      x.root().cloudflaredRecoveries.value.length === 0 &&
      x.calls.some((c) => c.action === "prepare/receipt"),
  );
  assert.deepEqual(
    x.calls.filter((c) => c.action !== "status").map((c) => c.action),
    ["prepare/preview", "prepare/execute", "prepare/receipt"],
  );
  assert.equal(
    "digest" in x.calls.find((c) => c.action === "prepare/execute").body,
    false,
  );
});
test("actual App start uses module2/global1 and never claims provider connection", async (t) => {
  const x = setup(t, { start: true });
  await open(x);
  await click(x.h.id("cloudflared-live-start-owned-tunnel"));
  await until(() =>
    x.h.nodes().some((n) => n.props.id === "cloudflared-review"),
  );
  await apply(x);
  await until(
    () =>
      x.calls.some((c) => c.action === "live/receipt") &&
      x.root().cloudflaredRecoveries.value.length === 0,
  );
  assert.equal(
    x.calls.find((c) => c.action === "live/preview").body.configVersion,
    2,
  );
  assert.equal(x.calls.filter((c) => c.action === "live/execute").length, 1);
});
test("root rechecks latest source at queued execute dispatch before Vue props update", async (t) => {
  for (const change of ["runtime", "host", "kind", "managementPort"]) {
    await t.test(change, async (t) => {
      let hold = false,
        release!: () => void;
      const x = setup(t, {
        transaction: async (f: any, current: any) => {
          if (hold) await new Promise<void>((r) => (release = r));
          if (current && !current()) throw Error("cancelled");
          return f();
        },
      });
      await stopReview(x);
      const r = x.root(),
        ctx = r.cloudflaredFreshContext(),
        e = cloudflaredEvidence(wire.stopReview, ctx);
      hold = true;
      let dispatched = false;
      const pending = r.cloudflaredTransport.value(
        "live/execute",
        { planId: e.planId, key: "k-" + "c".repeat(32), confirm: true },
        ctx,
        undefined,
        () => {
          dispatched = true;
          r.cloudflaredEvents().unresolved([e]);
        },
      );
      await until(() => !!release);
      if (change === "runtime")
        r.state.value.runtime[e.sourceService] = "stopped";
      if (change === "host")
        r.state.value.services[0].httpHost = "other.test:34173";
      if (change === "kind") r.state.value.services[0].kind = "tcp";
      if (change === "managementPort")
        r.state.value.services[0].listen = "127.0.0.1:443";
      release();
      await assert.rejects(pending);
      assert.equal(dispatched, false);
      assert.equal(r.cloudflaredRecoveries.value.length, 0);
      assert.equal(
        x.calls.filter((c) => c.action === "live/execute").length,
        0,
      );
    });
  }
});
test("generic Jobs, unsolicited settled events, wrong namespace and empty arrays never clear dispatched original; fresh receipt does", async (t) => {
  const x = setup(t, {
    intercept: (a: string) => {
      if (a === "live/execute") throw Error("lost");
    },
  });
  await stopReview(x);
  await apply(x);
  const r = x.root();
  assert.equal(r.cloudflaredRecoveries.value.length, 1);
  const e = copy(r.cloudflaredRecoveries.value[0]);
  r.cloudflaredEvents().unresolved([]);
  r.cloudflaredEvents().settled(e, wire.stopReceipt);
  assert.equal(r.cloudflaredRecoveries.value.length, 1);
  r.publishState({ ...copy(x.state), jobs: [wire.stopReceipt] });
  await flush();
  assert.equal(r.cloudflaredRecoveries.value.length, 1);
  const ctx = r.cloudflaredFreshContext();
  await assert.rejects(
    r.cloudflaredTransport.value("prepare/receipt", { planId: e.planId }, ctx),
  );
  assert.equal(x.calls.filter((c) => c.action === "prepare/receipt").length, 0);
  const job = await r.cloudflaredTransport.value(
    "live/receipt",
    { planId: e.planId },
    ctx,
  );
  r.cloudflaredEvents().settled(e, { ...job, digest: "f".repeat(64) });
  assert.equal(r.cloudflaredRecoveries.value.length, 1);
  r.cloudflaredEvents().settled(e, job);
  assert.equal(r.cloudflaredRecoveries.value.length, 0);
  assert.equal(x.calls.filter((c) => c.action === "live/execute").length, 1);
});
test("late raw status beyond absolute wall acceptance budget cannot create root preview authority", async (t) => {
  let now = Date.parse(wire.startReview.expires) - 30000;
  const x = setup(t, {
    now: () => now,
    intercept: (a: string) => {
      if (a === "status") {
        now += 9000;
        return new Response(JSON.stringify(wire.ownedActive), {
          headers: { "Content-Type": "application/json" },
        });
      }
    },
  });
  await flush();
  x.root().navigate("cloudflare");
  await until(() => x.calls.some((c) => c.action === "status"));
  await flush();
  const r = x.root();
  await assert.rejects(
    r.cloudflaredTransport.value(
      "live/preview",
      {
        operation: "cloudflared.stop",
        name: wire.stopReview.name,
        configVersion: 2,
      },
      r.cloudflaredFreshContext(),
    ),
  );
  assert.equal(x.calls.filter((c) => c.action === "live/preview").length, 0);
});

test("root owner route accepts explicit schemas through 36 but rejects 37 and private State", async (t) => {
  const x = setup(t);
  await open(x);
  const r = x.root();
  for (const schema of [28, 31, 32, 33, 34, 35, 36]) {
    r.publishState({ ...copy(x.state), schema, canManageMCPGrants: false });
    assert.ok(r.cloudflaredFreshContext());
  }
  for (const schema of [29, 30]) {
    r.publishState({ ...copy(x.state), schema, canManageMCPGrants: false });
    assert.equal(r.cloudflaredFreshContext(), null);
  }
  r.publishState(copy(x.state));
  assert.throws(() =>
    r.publishState({ ...copy(x.state), schema: 37, canManageMCPGrants: false }),
  );
  for (const key of ["cloudflared", "Cloudflared"])
    assert.throws(() => r.publishState({ ...copy(x.state), [key]: {} }));
  r.publishState({ ...copy(x.state), canManageAccounts: false });
  assert.equal(r.navigate("cloudflare"), false);
  assert.equal(r.cloudflaredFreshContext(), null);
  assert.notEqual(r.navigate("passkey"), false);
});

test("Cloudflared navigation advertises partial local-only management but never invents provider qualification", async () => {
  const { destinations, ownerManagementDestination } = await import(
    "../src/navigation-model.ts"
  );
  assert.equal(
    destinations.find((d) => d.id === "cloudflare")?.status,
    "partial",
  );
  assert.equal(ownerManagementDestination("cloudflare"), true);
  assert.equal(ownerManagementDestination("passkey"), false);
});

// Independent review probes: real compiled App/root + raw management adapter;
// HTTP and host are controlled, never a real provider or browser qualification.
test("independent M22 actual App queued execution cannot mint evidence after route session book or role loss", async (t) => {
  for (const change of ["route", "session", "book", "role"])
    await t.test(change, async (child) => {
      let hold = false;
      const releases: Array<() => void> = [];
      const x = setup(child, {
        transaction: async (
          action: () => Promise<unknown>,
          current?: () => boolean,
        ) => {
          if (hold) await new Promise<void>((r) => releases.push(r));
          if (current && !current()) throw Error("cancelled");
          return action();
        },
      });
      await stopReview(x);
      hold = true;
      const work = apply(x);
      await until(() => releases.length > 0);
      if (change === "route") x.root().navigate("overview");
      else {
        if (change === "session") x.state.sessionStamp = "e".repeat(64);
        if (change === "book") x.state.identityVersion++;
        if (change === "role") x.state.canManageAccounts = false;
        x.root().publishState(copy(x.state));
      }
      await flush();
      hold = false;
      releases.splice(0).forEach((r) => r());
      await work;
      await flush();
      assert.equal(
        x.calls.filter((c) => c.action === "live/execute").length,
        0,
      );
      assert.equal(x.root().cloudflaredRecoveries.value.length, 0);
      assert.equal(x.root().mutations.unknown, false);
    });
});
test("independent M22 actual App late original receipt after route session book or role change cannot settle original evidence", async (t) => {
  for (const change of ["route", "session", "book", "role"])
    await t.test(change, async (child) => {
      let release: ((r: Response) => void) | undefined;
      const x = setup(child, {
        intercept: (action: string) =>
          action === "live/receipt"
            ? new Promise<Response>((r) => {
                release = r;
              })
            : undefined,
      });
      await stopReview(x);
      const work = apply(x);
      await until(() => !!release);
      const r = x.root(),
        original = copy(r.cloudflaredRecoveries.value[0]);
      assert.ok(original);
      if (change === "route") r.navigate("overview");
      else {
        if (change === "session") x.state.sessionStamp = "e".repeat(64);
        if (change === "book") x.state.identityVersion++;
        if (change === "role") x.state.canManageAccounts = false;
        r.publishState(copy(x.state));
      }
      await flush();
      release!(
        new Response(JSON.stringify(wire.stopReceipt), {
          headers: { "Content-Type": "application/json" },
        }),
      );
      await work;
      await flush();
      assert.equal(r.mutations.unknown, true);
      assert.deepEqual(copy(r.cloudflaredRecoveries.value), [original]);
      assert.equal(
        x.calls.filter((c) => c.action === "live/execute").length,
        1,
      );
      assert.equal(
        x.calls.filter((c) => c.action === "live/receipt").length,
        1,
      );
    });
});
test("independent M22 actual App accepts settlement only for complete stored original tuple and exact separately fetched Job", async (t) => {
  const x = setup(t, {
    intercept: (action: string) => {
      if (action === "live/execute") throw Error("lost");
    },
  });
  await stopReview(x);
  await apply(x);
  const r = x.root(),
    original = copy(r.cloudflaredRecoveries.value[0]),
    ctx = r.cloudflaredFreshContext();
  assert.ok(original);
  const job = await r.cloudflaredTransport.value(
    "live/receipt",
    { planId: original.planId },
    ctx,
  );
  const changes = [
    { ...original, sessionStamp: "e".repeat(64) },
    { ...original, configVersion: original.configVersion + 1 },
    { ...original, sourceService: "another-source" },
    { ...original, trustSHA256: "e".repeat(64) },
    { ...original, runID: "e".repeat(48) },
    {
      ...original,
      definition: { ...original.definition, originHost: "other.test:34173" },
    },
    {
      ...original,
      definition: { ...original.definition, hostname: "other.example" },
    },
    {
      ...original,
      jobId: "f".repeat(48),
      actor: "actor-" + "f".repeat(24),
      at: wire.stopReceipt.at,
    },
  ];
  for (const changed of changes) {
    r.cloudflaredEvents().settled(changed, job);
    assert.deepEqual(copy(r.cloudflaredRecoveries.value), [original]);
    assert.equal(r.mutations.unknown, true);
  }
  for (const bad of [
    { ...job, extra: true },
    { ...job, digest: "f".repeat(64) },
    { ...job, version: job.version + 1 },
    { ...job, actor: "f".repeat(64) },
    { job },
  ]) {
    r.cloudflaredEvents().settled(original, bad);
    assert.deepEqual(copy(r.cloudflaredRecoveries.value), [original]);
  }
  r.cloudflaredEvents().settled(original, job);
  assert.equal(r.cloudflaredRecoveries.value.length, 0);
  assert.equal(r.mutations.unknown, false);
  assert.equal(x.calls.filter((c) => c.action === "live/execute").length, 1);
});
test("independent M22 actual App raw malformed or unknown receipt never creates usable terminal proof", async (t) => {
  for (const kind of ["duplicate", "extra", "unknown"])
    await t.test(kind, async (child) => {
      const x = setup(child, {
        intercept: (action: string) => {
          if (action === "live/execute") throw Error("lost");
          if (action !== "live/receipt") return;
          const raw =
            kind === "duplicate"
              ? JSON.stringify(wire.stopReceipt).replace(
                  /^\{/,
                  '{"status":"succeeded",',
                )
              : JSON.stringify(
                  kind === "extra"
                    ? { ...wire.stopReceipt, extra: true }
                    : {
                        ...wire.stopReceipt,
                        status: "unknown",
                        code: "interrupted",
                      },
                );
          return new Response(raw, {
            headers: { "Content-Type": "application/json" },
          });
        },
      });
      await stopReview(x);
      await apply(x);
      const r = x.root(),
        original = copy(r.cloudflaredRecoveries.value[0]),
        ctx = r.cloudflaredFreshContext();
      const p = r.cloudflaredTransport.value(
        "live/receipt",
        { planId: original.planId },
        ctx,
      );
      if (kind === "unknown") {
        const unknown = await p;
        r.cloudflaredEvents().settled(original, unknown);
      } else await assert.rejects(p);
      r.cloudflaredEvents().settled(original, wire.stopReceipt);
      assert.equal(r.mutations.unknown, true);
      assert.deepEqual(copy(r.cloudflaredRecoveries.value), [original]);
      assert.equal(
        x.calls.filter((c) => c.action === "live/execute").length,
        1,
      );
    });
});
test("independent M22 actual App in-flight state reading refuses late receipt proof until new explicit original read", async (t) => {
  let release: ((r: Response) => void) | undefined,
    completeState: ((v: unknown) => void) | undefined,
    held = true;
  const options: any = {
    intercept: (action: string) =>
      held && action === "live/receipt"
        ? new Promise<Response>((r) => {
            release = r;
          })
        : undefined,
  };
  const x = setup(t, options);
  await stopReview(x);
  const work = apply(x);
  await until(() => !!release);
  const r = x.root(),
    original = copy(r.cloudflaredRecoveries.value[0]);
  options.stateRead = () =>
    new Promise((resolve) => {
      completeState = resolve;
    });
  const reading = r.refresh();
  await until(() => !!completeState);
  assert.equal(r.cloudflaredFreshContext(), null);
  assert.ok(r.cloudflaredAuthorityContext());
  release!(
    new Response(JSON.stringify(wire.stopReceipt), {
      headers: { "Content-Type": "application/json" },
    }),
  );
  await work;
  await flush();
  r.cloudflaredEvents().settled(original, wire.stopReceipt);
  assert.equal(r.mutations.unknown, true);
  assert.deepEqual(copy(r.cloudflaredRecoveries.value), [original]);
  options.stateRead = () => copy(x.state);
  completeState!(copy(x.state));
  await reading;
  await flush();
  held = false;
  const job = await r.cloudflaredTransport.value(
    "live/receipt",
    { planId: original.planId },
    r.cloudflaredFreshContext(),
  );
  r.cloudflaredEvents().settled(original, job);
  assert.equal(r.mutations.unknown, false);
  assert.equal(x.calls.filter((c) => c.action === "live/execute").length, 1);
});
test("independent M22 actual App owner replacement archives original capsule and new session reads it without replay or rebase", async (t) => {
  const x = setup(t, {
    intercept: (action: string) => {
      if (action === "live/execute") throw Error("lost");
    },
  });
  await stopReview(x);
  await apply(x);
  const r = x.root(),
    original = copy(r.cloudflaredRecoveries.value[0]),
    ownerA = copy(x.state),
    oldEvents = r.cloudflaredEvents();
  x.state.sessionStamp = "e".repeat(64);
  x.state.ownerStamp = "f".repeat(64);
  x.state.identityVersion++;
  r.publishState(copy(x.state));
  await flush();
  assert.equal(r.cloudflaredRecoveries.value.length, 0);
  oldEvents.unresolved([original]);
  oldEvents.settled(original, wire.stopReceipt);
  assert.equal(r.cloudflaredRecoveries.value.length, 0);
  Object.assign(x.state, ownerA, {
    sessionStamp: "d".repeat(64),
    identityVersion: x.state.identityVersion + 1,
    version: x.state.version + 1,
  });
  r.publishState(copy(x.state));
  await flush();
  assert.deepEqual(copy(r.cloudflaredRecoveries.value), [original]);
  oldEvents.settled(original, wire.stopReceipt);
  assert.equal(r.mutations.unknown, true);
  await assert.rejects(
    r.cloudflaredTransport.value(
      "live/execute",
      { planId: original.planId, key: "k-" + "c".repeat(32), confirm: true },
      r.cloudflaredFreshContext(),
      undefined,
      () => assert.fail("historical evidence cannot execute"),
    ),
  );
  const job = await r.cloudflaredTransport.value(
    "live/receipt",
    { planId: original.planId },
    r.cloudflaredFreshContext(),
  );
  assert.deepEqual(copy(r.cloudflaredRecoveries.value), [original]);
  r.cloudflaredEvents().settled(original, job);
  assert.equal(r.mutations.unknown, false);
  assert.equal(x.calls.filter((c) => c.action === "live/execute").length, 1);
  assert.deepEqual(
    x.calls.filter((c) => c.action === "live/receipt").map((c) => c.body),
    [{ planId: original.planId }],
  );
});

test("independent M22 actual App late previous-owner status success or401 cannot publish inventory or sign out replacement", async (t) => {
  for (const unauthorized of [false, true])
    await t.test(String(unauthorized), async (child) => {
      let first = true,
        release: ((r: Response) => void) | undefined;
      const x = setup(child, {
        intercept: (action: string) => {
          if (action !== "status") return;
          if (first) {
            first = false;
            return new Promise<Response>((r) => {
              release = r;
            });
          }
          return new Response(
            JSON.stringify({ ...wire.ownedActive, services: [] }),
            { headers: { "Content-Type": "application/json" } },
          );
        },
      });
      await flush();
      x.root().prefs.locale = "en";
      x.root().navigate("cloudflare");
      await until(() => !!release);
      x.state.sessionStamp = "e".repeat(64);
      x.state.ownerStamp = "f".repeat(64);
      x.state.identityVersion++;
      x.root().publishState(copy(x.state));
      await until(
        () => x.calls.filter((c) => c.action === "status").length >= 2,
      );
      release!(
        new Response(
          unauthorized
            ? '{"code":"unauthorized"}'
            : JSON.stringify(wire.ownedActive),
          {
            status: unauthorized ? 401 : 200,
            headers: { "Content-Type": "application/json" },
          },
        ),
      );
      await flush();
      await flush();
      assert.equal(x.root().authenticated.value, true);
      assert.equal(x.root().state.value.ownerStamp, x.state.ownerStamp);
      assert.equal(
        x.h
          .nodes()
          .some((n) => n.props.id === "cloudflared-live-stop-owned-tunnel"),
        false,
      );
      assert.equal(x.root().cloudflaredRecoveries.value.length, 0);
    });
});
test("independent M22 actual App dispatch rechecks every eligible source boundary before delayed props", async (t) => {
  for (const change of ["protocol", "path", "strip", "wildcard", "disabled"])
    await t.test(change, async (child) => {
      let hold = false,
        release: (() => void) | undefined;
      const x = setup(child, {
        transaction: async (
          f: () => Promise<unknown>,
          current?: () => boolean,
        ) => {
          if (hold)
            await new Promise<void>((r) => {
              release = r;
            });
          if (current && !current()) throw Error("cancelled");
          return f();
        },
      });
      await stopReview(x);
      const r = x.root(),
        ctx = r.cloudflaredFreshContext(),
        e = cloudflaredEvidence(wire.stopReview, ctx);
      hold = true;
      let sent = false;
      const work = r.cloudflaredTransport.value(
        "live/execute",
        { planId: e.planId, key: "k-" + "c".repeat(32), confirm: true },
        ctx,
        undefined,
        () => {
          sent = true;
          r.cloudflaredEvents().unresolved([e]);
        },
      );
      await until(() => !!release);
      const source = r.state.value.services[0];
      if (change === "protocol") source.frontendProtocol = "https";
      if (change === "path") source.httpPathPrefix = "/changed";
      if (change === "strip") source.httpStripPrefix = true;
      if (change === "wildcard") source.listen = "0.0.0.0:34173";
      if (change === "disabled") source.enabled = false;
      release!();
      await assert.rejects(work);
      assert.equal(sent, false);
      assert.equal(r.cloudflaredRecoveries.value.length, 0);
      assert.equal(
        x.calls.filter((c) => c.action === "live/execute").length,
        0,
      );
    });
});

test("independent M22 actual App receipt proof expires or loses scope without erasing immutable historical evidence", async (t) => {
  for (const change of ["monotonic-expiry", "route", "book", "session", "role"])
    await t.test(change, async (child) => {
      let mono = 100;
      const x = setup(child, {
        globals: { performance: { now: () => mono } },
        intercept: (action: string) => {
          if (action === "live/execute") throw Error("lost");
        },
      });
      await stopReview(x);
      await apply(x);
      const r = x.root(),
        original = copy(r.cloudflaredRecoveries.value[0]);
      const previous = await r.cloudflaredTransport.value(
        "live/receipt",
        { planId: original.planId },
        r.cloudflaredFreshContext(),
      );
      if (change === "monotonic-expiry") mono += 8001;
      else if (change === "route") {
        r.navigate("overview");
        await flush();
        r.navigate("cloudflare");
        await flush();
      } else if (change === "role") {
        r.state.value.canManageAccounts = false;
        await flush();
        r.state.value.canManageAccounts = true;
        await flush();
        r.navigate("cloudflare");
        await flush();
      } else {
        if (change === "book") x.state.identityVersion++;
        if (change === "session") x.state.sessionStamp = "e".repeat(64);
        r.publishState(copy(x.state));
        await flush();
      }
      r.cloudflaredEvents().settled(original, previous);
      assert.equal(r.mutations.unknown, true);
      assert.deepEqual(copy(r.cloudflaredRecoveries.value), [original]);
      const fresh = await r.cloudflaredTransport.value(
        "live/receipt",
        { planId: original.planId },
        r.cloudflaredFreshContext(),
      );
      r.cloudflaredEvents().settled(original, fresh);
      assert.equal(r.mutations.unknown, false);
      assert.equal(
        x.calls.filter((c) => c.action === "live/execute").length,
        1,
      );
      assert.deepEqual(
        x.calls.filter((c) => c.action === "live/receipt").map((c) => c.body),
        [{ planId: original.planId }, { planId: original.planId }],
      );
    });
});
