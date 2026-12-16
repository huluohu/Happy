import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import type { FrontendPairRenewal } from "../src/frontend-tls-model.ts";

const day = 24 * 60 * 60 * 1000;
function fixture(t: test.TestContext) {
  let now = Date.UTC(2026, 11, 9, 12);
  let mismatch = false;
  let wake: (() => void) | undefined;
  let cleared = 0;
  let queueNext = false;
  let release: (() => void) | undefined;
  let changes = 0;
  let pending: Promise<void> | undefined;
  const calls: Record<string, unknown>[] = [];
  const stamp = (time: number) => new Date(time).toISOString();
  const token = "d".repeat(48);
  const pair: FrontendPairRenewal = {
    listen: "127.0.0.1:18443",
    hosts: ["owned.test", "edge.owned.test"],
    binding: "a".repeat(64),
    revision: 6,
    enabled: false,
    phase: "paused",
    activeLeafSHA256: "b".repeat(64),
    grantExpires: stamp(now + day),
    grantExtendable: true,
  };
  const proposed = stamp(now + 5 * day);
  const confirmationUntil = stamp(now + 120000);
  const h = harness(
    async (path, body) => {
      assert.equal(path, "http/tls/pair-renewal");
      calls.push(JSON.parse(JSON.stringify(body)));
      if (body.action === "extend-preview") {
        return {
          ...pair,
          grantReview: {
            token,
            current: pair.grantExpires,
            proposed,
            confirmationUntil,
            activeLeafSHA256: mismatch ? "f".repeat(64) : pair.activeLeafSHA256,
          },
        };
      }
      assert.equal(body.action, "extend-confirm");
      if (pending) await pending;
      return { ...pair, revision: pair.revision + 1, grantExpires: proposed };
    },
    async (action, current) => {
      if (queueNext) {
        queueNext = false;
        await new Promise<void>((resolve) => {
          release = resolve;
        });
      }
      return current?.() === false ? undefined : action();
    },
    {
      globals: {
        setTimeout(callback: () => void, delay: number) {
          assert.equal(delay, 120000);
          wake = callback;
          return 1;
        },
        clearTimeout() {
          cleared++;
        },
        Date: class extends Date {
          static now() {
            return now;
          }
        },
      },
    },
  );
  const view = h.mount("ComposePairGrantExtension.vue", {
    active: true,
    blocked: false,
    authority: "fixture-owner",
    locale: "en",
    pair,
    onChanged: () => changes++,
  });
  t.after(() => view.app.unmount());
  const exists = (id: string) => h.nodes().some((n) => n.props.id === id);
  return {
    token,
    pair,
    calls,
    view,
    exists,
    changes: () => changes,
    wake: () => wake,
    cleared: () => cleared,
    host: h,
    configure: (value: boolean) => (mismatch = value),
    hold: () => (queueNext = true),
    delayConfirmation: (reply: Promise<void>) => {
      pending = reply;
    },
    release: () => {
      assert.ok(release, "request never entered the deferred queue");
      release();
    },
    expire: () => {
      now += 120001;
    },
    async review() {
      await set(h.id("compose-grant-extend-days"), 5);
      h.id("compose-grant-extend-review").parent!.props.onSubmit({
        preventDefault() {},
      });
      await flush();
    },
    confirm: () => click(h.id("compose-grant-extend-confirm")),
  };
}

test("renewal extension requires a review of the exact active leaf and explicit confirmation", async (t) => {
  const s = fixture(t);
  await flush();
  s.configure(true);
  await s.review();
  assert.equal(
    s.exists("compose-grant-extension-review"),
    false,
    "wrong leaf was shown as approvable",
  );
  s.configure(false);
  await s.review();
  assert.ok(s.exists("compose-grant-extension-review"));
  s.view.props.pair = { ...s.pair, activeLeafSHA256: "e".repeat(64) };
  await flush();
  assert.equal(
    s.exists("compose-grant-extension-review"),
    false,
    "a no-longer-active leaf retained its approval",
  );
  s.view.props.pair = s.pair;
  await flush();
  await s.review();
  await s.confirm();
  assert.deepEqual(s.calls.at(-1), {
    action: "extend-confirm",
    binding: s.pair.binding,
    revision: s.pair.revision,
    review: s.token,
    confirm: true,
  });
  assert.equal(s.changes(), 1);
});

for (const fence of [
  "elapsed review",
  "management hold",
  "operator replaced",
] as const) {
  test(`queued renewal authorization cannot dispatch after ${fence}`, async (t) => {
    const s = fixture(t);
    await flush();
    await s.review();
    s.hold();
    const confirmation = s.confirm();
    await flush();
    if (fence === "elapsed review") s.expire();
    else if (fence === "management hold") s.view.props.blocked = true;
    else s.view.props.authority = "replacement-owner";
    await flush();
    s.release();
    await confirmation;
    assert.deepEqual(
      s.calls.map((call) => call.action),
      ["extend-preview"],
    );
    assert.equal(s.exists("compose-grant-extension-review"), false);
    assert.equal(s.changes(), 0);
  });
}

test("a paused pair without an explicit extension grant cannot start review", async (t) => {
  const s = fixture(t);
  const { grantExtendable, ...withoutExtensionGrant } = s.pair;
  assert.equal(grantExtendable, true);
  s.view.props.pair = withoutExtensionGrant;
  await flush();
  await s.review();
  assert.equal(s.exists("compose-grant-extension-review"), false);
  assert.deepEqual(s.calls, []);
  assert.equal(s.changes(), 0);
});

test("an expired renewal extension no longer offers confirmation and preserves its draft", async (t) => {
  const s = fixture(t);
  await flush();
  await s.review();
  const staleButton = s.host.id("compose-grant-extend-confirm");
  s.expire();
  s.wake()?.();
  await flush();
  assert.equal(s.exists("compose-grant-extend-confirm"), false);
  assert.equal(s.host.id("compose-grant-extend-days").value, 5);
  await click(staleButton);
  assert.deepEqual(
    s.calls.map((call) => call.action),
    ["extend-preview"],
  );
  assert.equal(s.changes(), 0);
  assert.equal(s.cleared(), 1);
});

for (const scenario of [
  "saved",
  "unknown",
  "same snapshot",
  "other owner",
  "away and back",
  "other binding",
] as const) {
  test(`extension dispatched before an approval hold: ${scenario}`, async (t) => {
    const s = fixture(t);
    const reply = Promise.withResolvers<void>();
    s.delayConfirmation(reply.promise);
    await s.review();
    const sent = s.confirm();
    await flush();
    assert.deepEqual(
      s.calls.map((c) => c.action),
      ["extend-preview", "extend-confirm"],
    );
    s.view.props.blocked = true;
    await flush();
    assert.ok(!s.exists("compose-grant-extension-review"));
    if (scenario === "same snapshot") s.view.props.pair = { ...s.pair };
    if (scenario === "other owner") s.view.props.authority = "other";
    if (scenario === "other binding")
      s.view.props.pair = { ...s.pair, binding: "e".repeat(64) };
    if (scenario === "away and back") {
      s.view.props.active = false;
      await flush();
      s.view.props.active = true;
    }
    s.view.props.blocked = false;
    await flush();
    const same =
      scenario === "saved" ||
      scenario === "unknown" ||
      scenario === "same snapshot";
    const held = s.host.id("compose-grant-extend-review").props.disabled;
    assert.equal(s.changes(), 0);
    if (scenario === "unknown") reply.reject(Error("response unavailable"));
    else reply.resolve();
    await sent;
    assert.equal(s.changes(), same ? 1 : 0);
    assert.equal(held, same);
    assert.equal(s.calls.length, 2);
    assert.ok(!s.exists("compose-grant-extension-review"));
    assert.equal(
      s.host.id("compose-grant-extend-review").props.disabled,
      false,
    );
  });
}

for (const oldAction of ["confirm", "cancel"] as const) {
  test(`old renewal ${oldAction} cannot act on a new review after readback`, async (t) => {
    const base = Date.UTC(2026, 11, 9, 12);
    const date = (day: number) =>
      new Date(base + day * 86_400_000).toISOString();
    let pair: FrontendPairRenewal = {
      listen: "127.0.0.1:18443",
      hosts: ["owned.test", "edge.owned.test"],
      binding: "a".repeat(64),
      revision: 6,
      enabled: false,
      phase: "paused",
      activeLeafSHA256: "b".repeat(64),
      grantExpires: date(1),
      grantExtendable: true,
    };
    let token = "d".repeat(48);
    const calls: Record<string, unknown>[] = [];
    const h = harness(
      async (path, body) => {
        assert.equal(path, "http/tls/pair-renewal");
        const payload = JSON.parse(JSON.stringify(body));
        calls.push(payload);
        assert.equal(payload.binding, pair.binding);
        assert.equal(payload.revision, pair.revision);
        if (payload.action === "extend-preview")
          return {
            ...pair,
            grantReview: {
              token,
              current: pair.grantExpires,
              proposed: date(7),
              confirmationUntil: new Date(base + 120000).toISOString(),
              activeLeafSHA256: pair.activeLeafSHA256,
            },
          };
        assert.equal(payload.review, token);
        return { ...pair, revision: pair.revision + 1, grantExpires: date(7) };
      },
      undefined,
      {
        globals: {
          Date: class extends Date {
            static now() {
              return base;
            }
          },
          setTimeout() {
            return 1;
          },
          clearTimeout() {},
        },
      },
    );
    let changes = 0;
    const m = h.mount("ComposePairGrantExtension.vue", {
      active: true,
      blocked: false,
      authority: "fixture-owner",
      locale: "en",
      pair,
      onChanged: () => changes++,
    });
    t.after(() => m.app.unmount());
    const preview = async () => {
      await set(h.id("compose-grant-extend-days"), 7);
      h.id("compose-grant-extend-review").parent!.props.onSubmit({
        preventDefault() {},
      });
      await flush();
    };
    await preview();
    const staleControl = h.id("compose-grant-extend-" + oldAction).props
      .onClick;
    pair = { ...pair, revision: 7, grantExpires: date(2) };
    token = "e".repeat(48);
    m.props.pair = pair;
    await flush();
    await preview();
    await staleControl();
    await flush();
    assert.deepEqual(
      calls.map((c) => c.action),
      ["extend-preview", "extend-preview"],
    );
    assert.equal(changes, 0);
    await click(h.id("compose-grant-extend-confirm"));
    assert.deepEqual(calls.at(-1), {
      action: "extend-confirm",
      binding: pair.binding,
      revision: 7,
      review: token,
      confirm: true,
    });
    assert.equal(changes, 1);
  });
}
