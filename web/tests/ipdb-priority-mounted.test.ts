import test from "node:test";
import assert from "node:assert/strict";
import { messages } from "../src/locales.ts";
import { click, flush, harness, type N } from "./auth-static-harness.ts";

const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");

for (const plannedPriority of [4, 0, 3]) {
  test(`IPDB priority edit reviews the prior slot and planned slot ${plannedPriority}`, async (t) => {
    const source = {
      kind: "ipdb",
      name: "owned-fixture",
      enabled: true,
      ipdbPriority: 2,
      database: {
        family: 4,
        sha256: "a".repeat(64),
        bytes: 524544,
        source: "Owned fixture",
        license: "Synthetic",
      },
    };
    const requests: { path: string; body: unknown }[] = [];
    let finishCancel!: (value: unknown) => void;
    const h = harness(async (path, body) => {
      requests.push({ path, body: JSON.parse(JSON.stringify(body)) });
      if (path === "cancel")
        return new Promise((resolve) => {
          finishCancel = resolve;
        });
      return {
        id: "approval-fixture",
        operation: "ipdb.configure",
        version: 7,
        expires: new Date(Date.now() + 60_000).toISOString(),
        before: source,
        after: body,
      };
    });
    const v = h.mount("IPDatabaseView.vue", {
      active: true,
      state: {
        version: 7,
        identityVersion: 3,
        sessionStamp: "a".repeat(64),
        ownerStamp: "c".repeat(64),
        canWrite: true,
        services: [source],
        jobs: [],
        snapshots: [],
        runtime: { "owned-fixture": "ready" },
      },
      locale: "en",
      blocked: false,
    });
    t.after(() => v.app.unmount());
    await flush();
    const select = h.id("ipdb-priority-owned-fixture");
    select.props.onChange({ target: { value: String(plannedPriority) } });
    await flush();
    assert.deepEqual(requests, []);
    const button = h
      .nodes()
      .find(
        (n) =>
          n.type === "button" && text(n).includes("Preview priority change"),
      );
    assert.ok(button);
    await click(button);
    assert.deepEqual(requests, [
      { path: "preview", body: { ...source, ipdbPriority: plannedPriority } },
    ]);
    const prior = text(h.id("review-ipdb-priority-before"));
    const planned = text(h.id("review-ipdb-priority-after"));
    assert.match(prior, /owned-fixture.*IPv4.*2/);
    assert.match(
      planned,
      plannedPriority === 0
        ? /owned-fixture.*IPv4.*0 · Individual lookup only/
        : new RegExp(`owned-fixture.*IPv4.*${plannedPriority}`),
    );
    const cancel = h
      .nodes()
      .find(
        (node) =>
          node.type === "button" && text(node).trim() === messages.en.cancel,
      );
    assert.ok(cancel);
    cancel.focus();
    const cancelling = click(cancel);
    await flush();
    if (plannedPriority === 0) h.id("ipdb-restore-name").focus();
    if (plannedPriority === 3) {
      v.props.active = false;
      await flush();
      v.props.active = true;
      await flush();
    }
    finishCancel({ cancelled: true });
    await cancelling;
    if (plannedPriority === 3)
      assert.notEqual(h.focused, "ipdb-order-preview-owned-fixture");
    else
      assert.equal(
        h.focused,
        plannedPriority === 0
          ? "ipdb-restore-name"
          : "ipdb-order-preview-owned-fixture",
      );
    assert.deepEqual(requests.at(-1), {
      path: "cancel",
      body: { planId: "approval-fixture" },
    });
  });
}

for (const [intent, choice] of [
  ["enable-order", 0],
  ["enable-order", 3],
  ["enable", 3],
  ["order", 3],
] as const) {
  test(`disabled IP database: ${intent} with priority draft ${choice} changes only the reviewed fields`, async (t) => {
    const saved = {
      name: "archived",
      kind: "ipdb",
      enabled: false,
      ipdbPriority: 1,
      database: {
        format: "ip2region-xdb",
        family: 4,
        bytes: 524600,
        sha256: "a".repeat(64),
        source: "Owned database",
        license: "Synthetic",
      },
    };
    const others = [
      { ...saved, name: "primary", enabled: intent !== "enable" },
      { ...saved, name: "occupied", enabled: true, ipdbPriority: 2 },
      {
        ...saved,
        name: "other-family",
        enabled: true,
        ipdbPriority: 3,
        database: { ...saved.database, family: 6 },
      },
      { ...saved, name: "parked", ipdbPriority: 3 },
    ];
    const requests: { path: string; body: unknown }[] = [];
    const h = harness(async (path, body) => {
      requests.push({ path, body: JSON.parse(JSON.stringify(body)) });
      return {
        id: "approval-fixture",
        identityVersion: 2,
        version: 7,
        expires: new Date(Date.now() + 60_000).toISOString(),
        before: saved,
        after: body,
      };
    });
    const v = h.mount("IPDatabaseView.vue", {
      active: true,
      state: {
        version: 7,
        identityVersion: 2,
        canWrite: true,
        services: [saved, ...others],
        jobs: [],
        snapshots: [],
        runtime: {},
      },
      locale: "en",
      blocked: false,
    });
    t.after(() => v.app.unmount());
    await flush();
    const action = "ipdb-enable-order-preview-archived";
    const select = h.id("ipdb-priority-archived");
    assert.ok(!h.nodes().some((n) => n.props.id === action));
    select.props.onChange({ target: { value: "2" } });
    await flush();
    assert.equal(h.id(action).props.disabled, true);
    assert.match(text(h.id("ipdb-order-conflict-archived")), /occupied/);
    assert.equal(h.id("ipdb-order-preview-archived").props.disabled, false);
    await h.id(action).props.onClick();
    await flush();
    assert.deepEqual(requests, []);
    select.props.onChange({ target: { value: String(choice) } });
    await flush();
    assert.equal(h.id(action).props.disabled, false);
    assert.ok(
      !h.nodes().some((n) => n.props.id === "ipdb-order-conflict-archived"),
    );
    const priority = intent === "enable" ? saved.ipdbPriority : choice;
    await click(h.id("ipdb-" + intent + "-preview-archived"));
    assert.deepEqual(requests, [
      {
        path: "preview",
        body: { ...saved, enabled: intent !== "order", ipdbPriority: priority },
      },
    ]);
    assert.match(
      text(h.id("review-ipdb-priority-before")),
      /archived.*IPv4.*1/,
    );
    assert.match(
      text(h.id("review-ipdb-priority-after")),
      new RegExp("archived.*IPv4.*" + priority),
    );
    assert.equal(saved.enabled, false);
    assert.equal(saved.ipdbPriority, 1);
    assert.equal(others[0]!.enabled, intent !== "enable");
  });
}
