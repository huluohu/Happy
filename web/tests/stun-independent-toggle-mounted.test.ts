import assert from "node:assert/strict";
import test from "node:test";
import { messages } from "../src/locales.ts";
import { click, flush, harness, set } from "./auth-static-harness.ts";

for (const changed of ["only B changed", "A also changed", "foreign receipt"]) {
  test("STUN saved enablement readback: " + changed, async (t) => {
    const alpha = {
      kind: "stun",
      name: "alpha",
      enabled: true,
      stun: {
        server: "127.0.0.1:16675",
        transport: "tcp",
        timeoutMs: 1500,
        attempts: 1,
      },
    };
    const disabled = { ...alpha, enabled: false };
    const beta = {
      ...alpha,
      name: "beta",
      stun: { ...alpha.stun, server: "127.0.0.1:16676" },
    };
    const savedBeta = {
      ...beta,
      stun: { ...beta.stun, timeoutMs: 2000 },
    };
    const base = {
      version: 5,
      appliedVersion: 5,
      identityVersion: 1,
      canWrite: true,
      writeBlocked: false,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      services: [alpha, beta],
      jobs: [],
    };
    const reply = Promise.withResolvers<void>();
    const calls: string[] = [];
    const planId = "c".repeat(48);
    const digest = "d".repeat(64);
    const view = harness(
      async (path, _body) => {
        const body = structuredClone(_body);
        calls.push(path);
        if (path === "preview") {
          const first = calls.length === 1;
          assert.deepEqual(body, first ? disabled : alpha);
          return {
            id: first ? planId : "f".repeat(48),
            actor: "owner",
            version: first ? 5 : 7,
            identityVersion: 1,
            digest,
            before: first ? alpha : disabled,
            after: body,
            expires: "2099-01-01T00:00:00Z",
          };
        }
        assert.equal(path, "execute");
        assert.equal(body.planId, planId);
        assert.equal(body.confirm, true);
        await reply.promise;
        return {
          id: "e".repeat(48),
          planId,
          actor: "owner",
          service: changed === "foreign receipt" ? beta.name : alpha.name,
          digest,
          version: 6,
          status: "succeeded",
          at: "2026-12-16T00:00:00Z",
        };
      },
      undefined,
      { components: ["./ConfigurationReview.vue"] },
    );
    const opening = {
      locale: "en",
      active: true,
      blocked: false,
      recovery: null,
    };
    const mounted = view.mount("StunView.vue", { ...opening, state: base });
    let live = mounted;
    t.after(() => live.app.unmount());
    const button = (label: string) =>
      view
        .nodes()
        .find((n) => n.type === "button" && n.text?.trim() === label)!;
    const preview = async () => {
      await view
        .nodes()
        .find((n) => n.type === "form")!
        .props.onSubmit({ preventDefault() {} });
      await flush();
    };
    await click(button(messages.en.stunEdit));
    await set(view.id("stun-enabled"), false);
    await preview();
    const executing = click(button(messages.en.execute));
    await flush();
    assert.deepEqual(calls, ["preview", "execute"]);

    const savedAlpha =
      changed === "A also changed"
        ? { ...disabled, stun: { ...disabled.stun, timeoutMs: 2200 } }
        : disabled;
    const restarted = {
      ...base,
      version: 7,
      appliedVersion: 7,
      services: [savedAlpha, savedBeta],
    };
    mounted.props.state = restarted;
    await flush();
    reply.resolve();
    await executing;
    await flush();

    assert.equal(view.id("stun-probe-alpha").props.disabled, true);
    assert.equal(view.id("stun-probe-beta").props.disabled, false);
    const error = view.nodes().find((n) => n.props.id === "stun-error");
    if (changed !== "only B changed") {
      assert.equal(error?.text, messages.en.stunChanged);
      await set(view.id("stun-enabled"), true);
      await preview();
      assert.deepEqual(calls, ["preview", "execute"]);
      return;
    }

    assert.equal(error?.text ?? "", "");
    // The exact saved A is now the editor's base and may explicitly be
    // reviewed again; no probe or mutation is performed on readback.
    await set(view.id("stun-enabled"), true);
    await preview();
    assert.deepEqual(calls, ["preview", "execute", "preview"]);
    assert.ok(view.id("stun-review"));

    mounted.app.unmount();
    live = view.mount("StunView.vue", { ...opening, state: restarted });
    await flush();
    assert.equal(view.id("stun-probe-alpha").props.disabled, true);
    assert.equal(view.id("stun-probe-beta").props.disabled, false);
    assert.deepEqual(calls, ["preview", "execute", "preview"]);
  });
}
