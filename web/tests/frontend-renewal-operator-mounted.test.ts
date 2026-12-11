import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness } from "./auth-static-harness.ts";
import type { FrontendPairRenewal } from "../src/frontend-tls-model.ts";

for (const scenario of [
  "enable on hold",
  "pause after owner change",
  "revoke on hold",
  "enable after expiry",
  "enable review visibly expires",
] as const) {
  test(`queued certificate renewal ${scenario} requires fresh approval`, async (t) => {
    const start = scenario.startsWith("enable");
    const revoke = scenario.startsWith("revoke");
    let now = Date.UTC(2026, 11, 9, 12);
    let expiryTick: (() => void) | undefined;
    let reads = 0;
    let queueNext = false;
    let release: (() => void) | undefined;
    const calls: Record<string, unknown>[] = [];
    const pair: FrontendPairRenewal = {
      listen: "127.0.0.1:18443",
      hosts: ["owned.test", "edge.owned.test"],
      binding: "a".repeat(64),
      revision: 2,
      enabled: !start,
      phase: start ? "paused" : "scheduled",
      activeLeafSHA256: "b".repeat(64),
      grantExpires: new Date(now + 60000).toISOString(),
      mappingDirectory: "/fixture/app-data/certificate-exports/consumer",
      handoff: {
        label: "Owned receiver",
        service: "receiver.test",
        phase: start ? "paused" : "live",
      },
    };
    const h = harness(
      async (path, body) => {
        if (path === "http/tls") {
          reads++;
          return {
            mode: "short-term-sealed-memory",
            version: 9,
            canManage: true,
            privateKeyMaxBytes: 4096,
            items: [],
            pairRenewal: pair,
          };
        }
        assert.equal(path, "http/tls/pair-renewal");
        calls.push(JSON.parse(JSON.stringify(body)));
        return {
          ...pair,
          enabled: revoke ? pair.enabled : start,
          phase: start || revoke ? "scheduled" : "paused",
          revision: 3,
          handoff: {
            ...pair.handoff!,
            phase: revoke ? "revoked" : start ? "pending" : "paused",
          },
        };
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
            if (delay === 60000) expiryTick = callback;
            return setTimeout(callback, delay);
          },
          Date: class extends Date {
            static now() {
              return now;
            }
          },
        },
      },
    );
    const state = {
      version: 9,
      identityVersion: 4,
      sessionStamp: "old-session",
      ownerStamp: "old-owner",
      canManageAccounts: true,
      writeBlocked: false,
      jobs: [],
      services: [],
    };
    const v = h.mount("FrontendTLSView.vue", {
      state,
      locale: "en",
      active: true,
      blocked: false,
      recovery: null,
    });
    t.after(() => v.app.unmount());
    await flush();
    const review = () =>
      click(
        h.id(
          revoke
            ? "frontend-pair-handoff-revoke"
            : "frontend-pair-renewal-action",
        ),
      );
    const confirm = () => click(h.id("frontend-pair-renewal-apply"));
    await review();
    assert.ok(
      h
        .id("frontend-pair-renewal-review-leaf")
        .children.some((n) => n.text === pair.activeLeafSHA256),
    );
    if (scenario === "enable review visibly expires") {
      assert.ok(expiryTick, "expiry watcher did not register a wake");
      now += 60000;
      expiryTick();
      await flush();
      assert.equal(
        h.nodes().some((n) => n.props.id === "frontend-pair-renewal-apply"),
        false,
      );
      assert.equal(h.id("frontend-pair-renewal-action").props.disabled, true);
      assert.equal(h.id("frontend-pair-handoff-revoke").props.disabled, false);
      assert.deepEqual(calls, []);
      assert.equal(reads, 1);
      return;
    }
    queueNext = true;
    const result = confirm();
    await flush();
    assert.ok(release, "operation did not enter browser auth queue");
    if (scenario.includes("owner change"))
      v.props.state = {
        ...state,
        sessionStamp: "new-session",
        ownerStamp: "new-owner",
      };
    else if (scenario.includes("expiry")) now += 60001;
    else v.props.blocked = true;
    await flush();
    release();
    await result;
    assert.deepEqual(
      calls,
      [],
      "stale operator renewed or changed certificate permissions",
    );
    if (scenario.includes("expiry")) {
      await review();
      assert.equal(
        h.nodes().some((n) => n.props.id === "frontend-pair-renewal-apply"),
        false,
      );
      return;
    }
    if (scenario.includes("owner change")) assert.equal(reads, 2);
    else {
      v.props.blocked = false;
      await flush();
    }
    await review();
    await confirm();
    assert.deepEqual(calls, [
      {
        action: revoke ? "revoke-handoff" : start ? "enable" : "pause",
        binding: pair.binding,
        revision: 2,
        confirm: true,
        ...(start ? { confirmMapping: true, confirmHandoff: true } : {}),
      },
    ]);
  });
}

test("failed renewal status refresh does not revive old owner approval controls", async (t) => {
  const pair: FrontendPairRenewal = {
    listen: "127.0.0.1:18443",
    hosts: ["owned.test", "edge.owned.test"],
    binding: "a".repeat(64),
    revision: 2,
    enabled: true,
    phase: "scheduled",
    activeLeafSHA256: "b".repeat(64),
  };
  let reads = 0;
  const requests: string[] = [];
  const host = harness(async (path) => {
    requests.push(path);
    assert.equal(path, "http/tls");
    reads++;
    if (reads === 2) throw Error("status unavailable");
    return {
      mode: "short-term-sealed-memory",
      version: 9,
      canManage: true,
      privateKeyMaxBytes: 4096,
      items: [],
      pairRenewal:
        reads === 1
          ? pair
          : { ...pair, revision: 3, activeLeafSHA256: "c".repeat(64) },
    };
  });
  const v = host.mount("FrontendTLSView.vue", {
    state: {
      version: 9,
      identityVersion: 4,
      sessionStamp: "session",
      ownerStamp: "owner",
      canManageAccounts: true,
      writeBlocked: false,
      jobs: [],
      services: [],
    },
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
  });
  t.after(() => v.app.unmount());
  await flush();
  const original = host.id("frontend-pair-renewal-action");
  await click(host.id("frontend-tls-refresh"));
  await click(original);
  assert.equal(
    host.nodes().some((n) => n.props.id === "frontend-pair-renewal-apply"),
    false,
  );
  await click(host.id("frontend-tls-refresh"));
  await click(host.id("frontend-pair-renewal-action"));
  assert.ok(
    host.id("frontend-pair-renewal-review-leaf").children.some(
      (n) => n.text === "c".repeat(64),
    ),
  );
  assert.deepEqual(requests, ["http/tls", "http/tls", "http/tls"]);
});
