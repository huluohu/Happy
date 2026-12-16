import assert from "node:assert/strict";
import test from "node:test";
import { nextTick } from "vue";
import { click, flush, harness } from "./auth-static-harness.ts";

for (const mode of [
  "saved",
  "unknown",
  "foreign job",
  "wrong operation at matching id",
  "newer different A",
  "duplicate receipt",
  "running generic receipt",
  "unknown operation",
  "foreign state",
  "session changes in flight",
  "session changes before click",
  "binding",
]) {
  test(
    "STUN read-only recovery routes the exact receipt: " + mode,
    async (t) => {
      const before = {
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
      const after = mode === "binding" ? before : { ...before, enabled: false };
      const operation =
        mode === "binding"
          ? "stun.binding"
          : mode === "unknown operation"
            ? "stun.unrecognized"
            : undefined;
      const plan = {
        id: "c".repeat(48),
        ...(operation ? { operation } : {}),
        actor: "owner",
        version: 5,
        identityVersion: 2,
        digest: "d".repeat(64),
        before,
        after,
        expires: "2099-01-01T00:00:00Z",
      };
      const id = "e".repeat(48);
      const state = {
        version: 6,
        appliedVersion: 6,
        identityVersion: 2,
        canWrite: true,
        writeBlocked: false,
        sessionStamp: "a".repeat(64),
        ownerStamp: "b".repeat(64),
        services: [after],
        jobs: [],
      };
      const result = {
        id,
        planId: plan.id,
        ...(mode === "wrong operation at matching id"
          ? { operation: "stun.unrecognized" }
          : operation
            ? { operation }
            : {}),
        actor: "owner",
        service: mode === "foreign job" ? "beta" : "alpha",
        digest: plan.digest,
        version: mode === "binding" ? 5 : 6,
        at: "2026-12-16T00:00:00Z",
        ...(mode === "unknown" || mode === "running generic receipt"
          ? { status: "unknown", code: "interrupted" }
          : { status: "succeeded" }),
      };
      const calls: [string, unknown][] = [];
      const emitted: unknown[] = [];
      const reply = Promise.withResolvers<void>();
      const view = harness(async (path, body) => {
        calls.push([path, structuredClone(body)]);
        await reply.promise;
        if (path === "state")
          return {
            ...state,
            sessionStamp:
              mode === "foreign state" ? "f".repeat(64) : "a".repeat(64),
            services:
              mode === "newer different A"
                ? [{ ...after, stun: { ...after.stun, timeoutMs: 2200 } }]
                : [after],
            jobs:
              mode === "duplicate receipt"
                ? [result, result]
                : mode === "unknown" && calls.length > 1
                  ? [{ ...result, status: "succeeded", code: undefined }]
                  : [result],
          };
        if (path === "stun/probe-result" && mode === "binding") return result;
        throw Error("unexpected receipt route");
      });
      if (mode === "running generic receipt")
        t.mock.timers.enable({ apis: ["setTimeout"] });
      const mount = view.mount("StunView.vue", {
        active: true,
        blocked: false,
        locale: "en",
        recovery: { plan, key: "original-save", jobId: id },
        state:
          mode === "running generic receipt"
            ? {
                ...state,
                jobs: [{ ...result, status: "running", code: undefined }],
              }
            : state,
        onRecovery: (value: unknown) => emitted.push(value),
      });
      t.after(() => mount.app.unmount());
      const control = view.id("stun-receipt");
      if (mode === "running generic receipt") {
        // Revisit the exact running dashboard row, then let the normal
        // Binding polling budget elapse. Generic recovery has no polling.
        mount.props.state.jobs = [...mount.props.state.jobs];
        await nextTick();
        t.mock.timers.tick(4_001);
        await nextTick();
        t.mock.timers.reset();
        assert.deepEqual(calls, []);
      }
      if (mode === "session changes before click") {
        mount.props.state.sessionStamp = "f".repeat(64);
        await flush();
      }
      const pending = click(control);
      await flush();
      if (mode === "session changes in flight") {
        mount.props.state.sessionStamp = "f".repeat(64);
        await flush();
      }
      reply.resolve();
      await pending;
      const ignored =
        mode === "unknown operation" || mode === "session changes before click";
      assert.deepEqual(
        calls,
        ignored
          ? []
          : [
              mode === "binding"
                ? ["stun/probe-result", { jobId: id }]
                : ["state", undefined],
            ],
      );
      const settled = mode === "saved" || mode === "binding";
      assert.equal(emitted.includes(null), settled);
      assert.equal(
        view.nodes().some((n) => n.props.id === "stun-receipt"),
        !settled,
      );
      if (mode === "unknown") {
        await click(view.id("stun-receipt"));
        assert.deepEqual(calls, [
          ["state", undefined],
          ["state", undefined],
        ]);
        assert.ok(emitted.includes(null));
      }
    },
  );
}
