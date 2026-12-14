import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";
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
    host
      .id("frontend-pair-renewal-review-leaf")
      .children.some((n) => n.text === "c".repeat(64)),
  );
  assert.deepEqual(requests, ["http/tls", "http/tls", "http/tls"]);
});

for (const scenario of [
  "lost",
  "hidden",
  "stale",
  "changed binding",
  "unknown",
  "invalid",
  "new owner",
] as const) {
  test(`unconfirmed renewal holds linked decisions: ${scenario}`, async (t) => {
    const pair: FrontendPairRenewal = {
      binding: "a".repeat(64),
      revision: 6,
      activeLeafSHA256: "b".repeat(64),
      listen: "127.0.0.1:18443",
      hosts: ["owned.test", "edge.owned.test"],
      enabled: false,
      phase: "paused",
      grantExpires: "2099-01-01T00:00:00Z",
      grantExtendable: true,
      mappingEditable: true,
      mappingDirectory: "/fixture/certificate-exports/consumer",
    };
    let latest = pair;
    let release!: () => void;
    const pending = new Promise<void>((resolve) => {
      release = resolve;
    });
    const actions: string[] = [];
    const h = harness(
      async (path, body) => {
        if (path === "http/tls")
          return {
            mode: "short-term-sealed-memory",
            version: 9,
            canManage: true,
            privateKeyMaxBytes: 4096,
            items: [],
            pairRenewal: latest,
          };
        if (path === "http/tls/managed-sender" && !body)
          return { phase: "idle", revision: 3 };
        actions.push(body.action);
        if (body.action === "enable") await pending;
        throw Error("connection_unknown");
      },
      undefined,
      {
        components: [
          "./ComposePairGrantExtension.vue",
          "./ComposePairMapping.vue",
          "./ManagedTLSSender.vue",
        ],
      },
    );
    const view = h.mount("FrontendTLSView.vue", {
      active: true,
      blocked: false,
      locale: "en",
      recovery: null,
      state: {
        version: 9,
        identityVersion: 2,
        sessionStamp: "owner-session",
        ownerStamp: "owner",
        canManageAccounts: true,
        writeBlocked: false,
        jobs: [],
        services: [],
      },
    });
    t.after(() => view.app.unmount());
    await flush();
    const grant = () => h.id("compose-grant-extend-review");
    const mapping = () => h.id("compose-mapping-remove");
    const sender = () =>
      h.nodes().find((n) => n.props.id === "tls-sender-generate");
    const refresh = () => click(h.id("frontend-tls-refresh"));
    assert.ok(sender());
    await click(h.id("frontend-pair-renewal-action"));
    const result = click(h.id("frontend-pair-renewal-apply"));
    await flush();
    assert.deepEqual(actions, ["enable"]);
    if (scenario === "hidden") {
      view.props.active = false;
      await flush();
    }
    release();
    await result;
    if (scenario === "hidden") {
      view.props.active = true;
      await flush();
    }
    if (scenario === "stale") {
      latest = { ...pair, activeLeafSHA256: "c".repeat(64) };
      await refresh();
    }
    if (
      scenario === "changed binding" ||
      scenario === "unknown" ||
      scenario === "invalid"
    ) {
      latest = {
        ...pair,
        revision: 7,
        ...(scenario === "changed binding"
          ? { binding: "9".repeat(64) }
          : scenario === "unknown"
            ? { phase: "unknown" as const }
            : { activeLeafSHA256: "wrong" }),
      };
      await refresh();
    }
    if (scenario === "new owner") {
      view.props.state = {
        ...view.props.state,
        ownerStamp: "other",
        sessionStamp: "other-session",
      };
      await flush();
    } else {
      await set(h.id("compose-grant-extend-days"), 5);
      await grant().parent!.props.onSubmit({ preventDefault() {} });
      await click(mapping());
      assert.deepEqual(
        actions,
        ["enable"],
        "stale paused view dispatched a new decision",
      );
      assert.ok(
        grant().props.disabled && mapping().props.disabled && !sender(),
      );
      assert.equal(h.id("frontend-pair-renewal-action").props.disabled, true);
      latest = { ...pair, revision: 8, activeLeafSHA256: "d".repeat(64) };
      await refresh();
    }
    assert.ok(!grant().props.disabled && !mapping().props.disabled && sender());
    await click(h.id("frontend-pair-renewal-action"));
    assert.ok(
      h
        .id("frontend-pair-renewal-review-leaf")
        .children.some((n) => n.text === latest.activeLeafSHA256),
    );
    assert.deepEqual(actions, ["enable"]);
  });
}

test("App keeps an in-flight decision across same-session TLS view removal only", async (t) => {
  const state = {
    version: 9,
    appliedVersion: 9,
    identityVersion: 2,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    canManageAccounts: true,
    canWrite: true,
    writeBlocked: false,
    jobs: [],
    services: [],
    snapshots: [],
    audit: [],
    runtime: {},
  };
  const pair: FrontendPairRenewal = {
    binding: "b".repeat(64),
    revision: 3,
    activeLeafSHA256: "c".repeat(64),
    listen: "127.0.0.1:18443",
    hosts: ["owned.test", "edge.owned.test"],
    enabled: false,
    phase: "paused",
    mappingEditable: true,
    mappingDirectory: "/fixture/certificate-exports/consumer",
  };
  const actions: string[] = [];
  let release!: () => void;
  const pending = new Promise<void>((resolve) => {
    release = resolve;
  });
  const host = harness(
    async (path, body) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return state;
      if (path === "http/tls")
        return {
          mode: "short-term-sealed-memory",
          version: 9,
          canManage: true,
          items: [],
          pairRenewal: pair,
        };
      actions.push(body?.action ?? path);
      await pending;
      throw Error("connection_unknown");
    },
    undefined,
    {
      expose: ["state", "frontendTLSEvents"],
      components: ["./FrontendTLSView.vue", "./ComposePairMapping.vue"],
    },
  );
  const app = host.mount("App.vue");
  t.after(() => app.app.unmount());
  await flush();
  await click(host.id("nav-web"));
  const live = app.exposed.value.testState;
  const oldEvent = live.frontendTLSEvents()["pair-decision"];
  await click(host.id("frontend-pair-renewal-action"));
  const dispatch = click(host.id("frontend-pair-renewal-apply"));
  await flush();
  assert.deepEqual(actions, ["enable"]);
  live.state.value.canManageAccounts = false;
  await flush();
  assert.ok(
    !host.nodes().some((n) => n.props.id === "frontend-pair-renewal-action"),
  );
  release();
  await dispatch;
  live.state.value.canManageAccounts = true;
  await flush();
  assert.equal(host.id("compose-mapping-remove").props.disabled, true);
  live.state.value.identityVersion++;
  await flush();
  oldEvent({ binding: pair.binding, revision: pair.revision });
  live.state.value.canManageAccounts = false;
  await flush();
  live.state.value.canManageAccounts = true;
  await flush();
  assert.equal(host.id("compose-mapping-remove").props.disabled, false);
  assert.deepEqual(actions, ["enable"]);
});
