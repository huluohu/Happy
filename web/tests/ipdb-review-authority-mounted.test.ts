import test from "node:test";
import assert from "node:assert/strict";
import { click, flush, harness } from "./auth-static-harness.ts";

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

for (const pending of [true, false]) {
  test(`IPDB authority replacement retires a ${pending ? "pending" : "shown"} priority review`, async (t) => {
    let finish!: (value: unknown) => void;
    const response = new Promise((resolve) => {
      finish = resolve;
    });
    const calls: string[] = [];
    const h = harness(async (path) => {
      calls.push(path);
      if (path !== "preview") throw Error("unexpected " + path);
      return response;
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
    h.id("ipdb-priority-owned-fixture").props.onChange({
      target: { value: "4" },
    });
    await flush();
    const reviewing = click(h.id("ipdb-order-preview-owned-fixture"));
    await flush();
    assert.deepEqual(calls, ["preview"]);
    const plan = {
      id: "approval-fixture",
      operation: "ipdb.configure",
      version: 7,
      expires: new Date(Date.now() + 60_000).toISOString(),
      before: source,
      after: { ...source, ipdbPriority: 4 },
    };
    const review = () => h.nodes().find((n) => n.props.id === "ipdb-review");
    if (!pending) {
      finish(plan);
      await reviewing;
      assert.ok(review());
    }
    v.props.state = { ...v.props.state, ownerStamp: "d".repeat(64) };
    await flush();
    if (pending) {
      finish(plan);
      await reviewing;
    }
    assert.equal(Boolean(review()), false);
    assert.deepEqual(calls, ["preview"]);
  });
}
