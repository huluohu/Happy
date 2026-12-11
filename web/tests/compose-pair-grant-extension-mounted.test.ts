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
  assert.deepEqual(s.calls.map((call) => call.action), ["extend-preview"]);
  assert.equal(s.changes(), 0);
  assert.equal(s.cleared(), 1);
});
