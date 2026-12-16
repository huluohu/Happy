import assert from "node:assert/strict";
import test from "node:test";
import { messages } from "../src/locales.ts";
import { click, flush, harness } from "./auth-static-harness.ts";

const config = {
  kind: "stun",
  name: "owned-loopback",
  enabled: true,
  stun: { server: "127.0.0.1:16675", timeoutMs: 1500, attempts: 1 },
};
const running = {
  id: "a".repeat(48),
  planId: "b".repeat(48),
  digest: "c".repeat(64),
  version: 2,
  service: config.name,
  operation: "stun.binding",
  status: "running",
  at: "2026-11-01T00:00:00Z",
};
const interrupted = { ...running, status: "unknown", code: "interrupted" };
function state(jobs: (typeof running)[]) {
  return {
    version: 2,
    identityVersion: 1,
    sessionStamp: "1".repeat(64),
    ownerStamp: "2".repeat(64),
    canWrite: true,
    writeBlocked: false,
    services: [config],
    jobs,
  };
}

test("STUN prefers an exact restart interruption over a stale list which still offers Cancel", async (t) => {
  const calls: string[] = [];
  let answer: unknown = { ...interrupted, service: "another-owned-profile" };
  let refreshes = 0;
  const host = harness(async (path, body) => {
    calls.push(path);
    assert.equal(path, "stun/probe-result");
    assert.deepEqual(JSON.parse(JSON.stringify(body)), { jobId: running.id });
    return answer;
  });
  const m = host.mount("StunView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    state: state([running]),
    // As after an unavailable list refresh: keep serving the old stale state.
    onRefresh: () => {
      refreshes++;
    },
  });
  t.after(() => m.app.unmount());
  const find = (key: string) =>
    host.nodes().find((n) => n.props[key] !== undefined);
  const text = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  const receipt = () =>
    host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text === messages.en.accessReceipt,
      )!;
  await flush();
  const staleCancel = find("data-stun-cancel");
  assert.ok(staleCancel);
  assert.deepEqual(calls, []);
  const wrong = [
    { ...interrupted, service: "another-owned-profile" },
    { ...interrupted, planId: "d".repeat(48) },
    { ...interrupted, digest: "d".repeat(64) },
    { ...interrupted, version: 3 },
    { ...interrupted, code: "persistence_uncertain" },
    { ...interrupted, stun: { mapped: "127.0.0.1:23456" } },
  ];
  for (const candidate of wrong) {
    answer = candidate;
    await click(receipt());
    assert.ok(find("data-stun-cancel"));
  }
  answer = interrupted;
  await click(receipt());
  assert.ok(text().includes(messages.en.unknown));
  assert.ok(!text().includes(messages.en.stunRunning));
  assert.ok(!find("data-stun-cancel"));
  assert.ok(!find("data-stun-acknowledge"));
  assert.ok(receipt());
  m.props.state = state([{ ...running }]);
  await flush();
  assert.ok(
    !find("data-stun-cancel"),
    "a delayed running list must not resurrect cancel",
  );
  await staleCancel.props.onClick();
  assert.deepEqual(calls, Array(wrong.length + 1).fill("stun/probe-result"));
  assert.ok(refreshes >= 1);
  m.props.state = { ...m.props.state, sessionStamp: "3".repeat(64) };
  await flush();
  assert.ok(
    find("data-stun-cancel"),
    "the local receipt does not cross login scope",
  );
});

test("STUN restart readback keeps an unresolved submitted approval held until explicit recovery", async (t) => {
  const calls: string[] = [];
  const host = harness(
    async (path) => {
      calls.push(path);
      assert.equal(path, "stun/probe-result");
      return interrupted;
    },
    undefined,
    { components: ["./ConfigurationReview.vue"] },
  );
  const m = host.mount("StunView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    state: state([running]),
    recovery: {
      plan: {
        id: running.planId,
        operation: running.operation,
        version: running.version,
        digest: running.digest,
        before: null,
        after: config,
        expires: "2020-01-01T00:00:00Z",
      },
      jobId: running.id,
      key: "original-only",
    },
  });
  t.after(() => m.app.unmount());
  const find = (key: string) =>
    host.nodes().find((n) => n.props[key] !== undefined);
  await flush();
  assert.ok(find("data-stun-cancel"));
  await click(host.id("stun-receipt"));
  assert.ok(!find("data-stun-cancel"));
  assert.equal(
    find("data-stun-probe")?.props.disabled,
    true,
    "unknown is not a settled submission",
  );
  assert.ok(
    !find("data-stun-acknowledge"),
    "do not acknowledge from the stale list",
  );
  assert.deepEqual(calls, ["stun/probe-result"]);
  m.props.state = state([interrupted]);
  await flush();
  await click(host.id("stun-receipt"));
  assert.ok(
    find("data-stun-acknowledge"),
    "only the exact reread of authoritative interrupted history permits acknowledgement",
  );
  assert.deepEqual(calls, ["stun/probe-result", "stun/probe-result"]);
});
