import { strict as assert } from "node:assert";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";

for (const [module, view, operation] of [
  ["stun", "StunView.vue", "stun.binding"],
  ["ddns", "DDNSView.vue", "ddns.fixture_sync"],
] as const) {
  test(`${module} keeps old unsettled work accessible while browsing settled records, without sending requests`, async (t) => {
    const calls: string[] = [];
    const h = harness(
      async (path) => {
        calls.push(path);
        throw Error("unexpected network request");
      },
      undefined,
      { components: ["./ObservationHistoryControls.vue"] },
    );
    const original = {
      operation,
      id: "old-running",
      planId: "original",
      status: "running",
      service: "first",
      at: "2026-12-12T12:00:00Z",
      version: 1,
    };
    const newer = Array.from({ length: 21 }, (_, i) => ({
      ...original,
      id: "receipt-" + i,
      planId: "plan-" + i,
      status: i ? "succeeded" : "failed",
      service: i === 10 ? "another" : "first",
    }));
    const jobs = [
      original,
      { ...original, id: "old-unknown", planId: "unknown", status: "unknown" },
      ...newer,
      {
        ...original,
        id: "irrelevant",
        operation: "other",
        status: "succeeded",
        service: "hidden",
      },
    ];
    const m = h.mount(view, {
      active: true,
      recovery: null,
      blocked: false,
      locale: "en",
      state: {
        sessionStamp: "first-session",
        ownerStamp: "owner",
        identityVersion: 1,
        version: 1,
        canWrite: true,
        writeBlocked: false,
        services: [],
        jobs,
      },
    });
    t.after(() => m.app.unmount());
    await flush();
    const control = (name: string) =>
      h.nodes().find((n) => n.props.id === module + "-history-" + name)!;
    const rows = () =>
      h
        .nodes()
        .flatMap((n) =>
          n.props["data-observation-id"]
            ? [n.props["data-observation-id"]]
            : [],
        );
    const reachable = () => {
      assert.ok(rows().includes("old-running"));
      assert.ok(rows().includes("old-unknown"));
      assert.ok(!rows().includes("irrelevant"));
      if (module === "stun") {
        assert.ok(
          h
            .nodes()
            .some(
              (n) =>
                n.props["data-stun-cancel"] === "old-running" &&
                !n.props.disabled,
            ),
        );
      } else {
        assert.equal(
          h
            .nodes()
            .filter(
              (n) => n.text === messages.en.ddnsVerify && !n.props.disabled,
            ).length,
          2,
        );
      }
    };
    reachable();
    assert.equal(rows().length, 22);
    assert.ok(!rows().includes("receipt-0"));
    await click(control("next"));
    reachable();
    assert.ok(rows().includes("receipt-0"));
    assert.equal(rows().length, 3);
    await set(control("service"), "another");
    reachable();
    assert.equal(rows().length, 3);
    assert.ok(rows().includes("receipt-10"));
    m.props.state = {
      ...m.props.state,
      sessionStamp: "second-session",
      canWrite: false,
    };
    await flush();
    assert.equal(rows().length, 22);
    assert.ok(!h.nodes().some((n) => n.props["data-stun-cancel"]));
    assert.deepEqual(calls, []);
  });
}
