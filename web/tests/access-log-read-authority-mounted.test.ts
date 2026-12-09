import test from "node:test";
import assert from "node:assert/strict";
import { flush, harness } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import type { AccessStatus } from "../src/access-log-model.ts";

const policy = (hours: number): AccessStatus => ({
  version: 4,
  status: "ready",
  policy: { enabled: true, retentionHours: hours, maxEntries: 1024 },
  retained: hours,
  dropped: 0,
});
const query = { cursor: "", snapshotAt: "2026-12-09T08:00:00Z", entries: [] };
function setup(
  request: () => Promise<AccessStatus>,
  transaction?: Parameters<typeof harness>[1],
) {
  let policyCalls = 0;
  const host = harness(async (path) => {
    if (path === "access-log/policy") {
      ++policyCalls;
      return request();
    }
    assert.equal(path, "access-log/query");
    return query;
  }, transaction);
  const view = host.mount("AccessLogView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    state: {
      version: 2,
      identityVersion: 1,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      canManageAccessLog: true,
      writeBlocked: false,
    },
  });
  return {
    view,
    refresh: () =>
      host
        .nodes()
        .find((n) => n.type === "button" && n.text === messages.en.refresh)!
        .props.onClick(),
    locked: () => host.id("access-preview").parent?.props.disabled,
    hours: () => host.id("access-hours").value,
    text: () =>
      host
        .nodes()
        .map((n) => n.text ?? "")
        .join(" "),
    policyCalls: () => policyCalls,
  };
}

test("a failed retention refresh does not reopen editing against old policy", async (t) => {
  let reads = 0;
  const x = setup(async () => {
    if (++reads === 2) throw new Error("connection_unknown");
    return policy(reads === 1 ? 24 : 48);
  });
  t.after(() => x.view.app.unmount());
  await flush();
  assert.equal(x.locked(), false);
  assert.equal(Number(x.hours()), 24);
  await x.refresh();
  await flush();
  assert.equal(x.locked(), true);
  assert.doesNotMatch(x.text(), /Version 4/);
  await x.refresh();
  await flush();
  assert.equal(x.locked(), false);
  assert.equal(Number(x.hours()), 48);
});

test("owner replacement requests new retention status and retires stale queued policy reads", async (t) => {
  let hold = false;
  const queue: (() => Promise<void>)[] = [];
  let reads = 0;
  const x = setup(
    async () => policy(++reads === 1 ? 24 : 48),
    (action, current) => {
      if (!hold) return action();
      return new Promise((resolve, reject) => {
        queue.push(async () => {
          if (current && !current()) resolve(undefined);
          else {
            try {
              resolve(await action());
            } catch (e) {
              reject(e);
            }
          }
        });
      });
    },
  );
  t.after(() => x.view.app.unmount());
  await flush();
  assert.equal(Number(x.hours()), 24);
  hold = true;
  const old = x.refresh();
  x.view.props.state = { ...x.view.props.state, ownerStamp: "c".repeat(64) };
  await flush();
  assert.equal(x.locked(), true);
  assert.doesNotMatch(x.text(), /Version 4/);
  assert.equal(queue.length, 3);
  await queue.shift()!();
  await old;
  assert.equal(x.policyCalls(), 1);
  for (const next of queue) await next();
  await flush();
  assert.equal(x.policyCalls(), 2);
  assert.equal(x.locked(), false);
  assert.equal(Number(x.hours()), 48);
});
