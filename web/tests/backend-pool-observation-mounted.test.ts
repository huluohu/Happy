import assert from "node:assert/strict";
import test from "node:test";
import { harness, flush } from "./auth-static-harness.ts";

test("mounted pool status retires selection on time with no network read", async (t) => {
  const start = Date.parse("2026-12-09T10:00:00Z");
  let now = start;
  let serial = 0;
  const timers = new Map<number, () => void>();
  const host = harness(
    async () => {
      assert.fail("passive expiry must never make a request");
    },
    undefined,
    {
      globals: {
        Date: class extends Date {
          static override now() {
            return now;
          }
        },
        setTimeout: (fn: () => void) => {
          timers.set(++serial, fn);
          return serial;
        },
        clearTimeout: (id: number) => timers.delete(id),
      },
    },
  );
  const pool = {
    mode: "priority",
    code: "available",
    selected: 1,
    members: [
      {
        target: "127.0.0.1:20001",
        code: "healthy",
        expiresAt: new Date(start + 2000).toISOString(),
      },
      {
        target: "127.0.0.1:20002",
        code: "healthy",
        expiresAt: new Date(start + 4000).toISOString(),
      },
    ],
  };
  const mounted = host.mount("BackendPoolStatus.vue", { pool, locale: "en" });
  t.after(() => mounted.app.unmount());
  const values = () =>
    host
      .nodes()
      .map((n) => n.text)
      .filter(Boolean)
      .join(" ");
  assert.match(values(), /Member\s+1/i);
  assert.equal(timers.size, 1);
  now += 2000;
  Array.from(timers.values())[0]!();
  await flush();
  assert.match(values(), /Member\s+—/i);
  assert.match(values(), /Stale/);
  assert.match(values(), /Healthy/);
  assert.equal(timers.size, 1);
  now += 2000;
  Array.from(timers.values())[0]!();
  await flush();
  assert.doesNotMatch(values(), /Healthy/);
  assert.equal(timers.size, 0);
});
