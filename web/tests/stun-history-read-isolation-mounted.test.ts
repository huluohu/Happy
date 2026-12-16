import assert from "node:assert/strict";
import test from "node:test";
import { messages } from "../src/locales.ts";
import { click, flush, harness } from "./auth-static-harness.ts";

for (const change of [
  "B only",
  "A changed",
  "A changed and returned",
  "session changed",
  "session changed and returned",
  "identity changed",
  "B changed before dispatch",
  "response belongs to B",
  "response has the wrong version",
  "a current terminal row already exists",
]) {
  test(
    "STUN manual historical receipt stays with the original service: " + change,
    async (t) => {
      const alpha = {
        kind: "stun",
        name: "alpha",
        enabled: true,
        stun: { server: "127.0.0.1:16675", timeoutMs: 1500, attempts: 1 },
      };
      const beta = {
        ...alpha,
        name: "beta",
        stun: { ...alpha.stun, server: "127.0.0.1:16676" },
      };
      const gamma = {
        ...alpha,
        name: "gamma",
        stun: { ...alpha.stun, server: "127.0.0.1:16677" },
      };
      const original = {
        id: "a".repeat(48),
        planId: "b".repeat(48),
        service: "alpha",
        operation: "stun.binding",
        digest: "a".repeat(64),
        version: 4,
        status: "running",
        at: "2026-12-16T00:00:00Z",
      };
      const unrelated = {
        ...original,
        id: "c".repeat(48),
        planId: "d".repeat(48),
        service: gamma.name,
      };
      const mapped = "127.0.0.1:24001";
      const queued = Promise.withResolvers<void>();
      const reply = Promise.withResolvers<void>();
      const calls: [string, unknown][] = [];
      const host = harness(
        async (path, body) => {
          calls.push([path, structuredClone(body)]);
          assert.equal(path, "stun/probe-result");
          await reply.promise;
          return {
            ...original,
            status: "succeeded",
            service: change === "response belongs to B" ? "beta" : "alpha",
            version: change === "response has the wrong version" ? 5 : 4,
            stun: {
              scope: "loopback-only",
              server: alpha.stun.server,
              mapped,
              observedAt: "2026-12-16T00:00:00Z",
              elapsedMs: 4,
              attempts: 1,
              fingerprint: "valid",
            },
          };
        },
        async (action, current) => {
          if (change === "B changed before dispatch") await queued.promise;
          if (current && !current()) return undefined;
          return action();
        },
      );
      const mounted = host.mount("StunView.vue", {
        active: true,
        blocked: false,
        locale: "en",
        recovery: null,
        state: {
          version: 4,
          appliedVersion: 4,
          identityVersion: 1,
          canWrite: true,
          writeBlocked: false,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          services: [alpha, beta, gamma],
          jobs: [original, unrelated],
        },
      });
      t.after(() => mounted.app.unmount());
      await flush();
      assert.deepEqual(calls, []);
      const row = host
        .nodes()
        .find((n) => n.props["data-observation-id"] === original.id)!;
      const read = host
        .nodes()
        .find(
          (n) =>
            row.contains(n) &&
            n.type === "button" &&
            n.text?.trim() === messages.en.accessReceipt,
        )!;
      const pending = click(read);
      await flush();
      const state = mounted.props.state;
      state.version++;
      state.appliedVersion++;
      state.services = [alpha, { ...beta, enabled: false }, gamma];
      if (change.startsWith("A changed"))
        state.services[0] = { ...alpha, enabled: false };
      if (change.startsWith("session changed"))
        state.sessionStamp = "c".repeat(64);
      if (change === "identity changed") state.identityVersion++;
      if (change === "a current terminal row already exists")
        state.jobs = [
          { ...original, status: "failed", code: "stun_timeout" },
          unrelated,
        ];
      await flush();
      if (change === "A changed and returned") {
        state.services[0] = alpha;
        state.version++;
        await flush();
      }
      if (change === "session changed and returned") {
        state.sessionStamp = "a".repeat(64);
        await flush();
      }
      queued.resolve();
      reply.resolve();
      await pending;
      assert.deepEqual(
        calls,
        change === "B changed before dispatch"
          ? []
          : [["stun/probe-result", { jobId: original.id }]],
      );
      assert.equal(
        host.nodes().some((n) => n.text?.includes(mapped)),
        change === "B only",
      );
      assert.equal(host.id("stun-probe-beta").props.disabled, true);
      assert.equal(host.id("stun-probe-gamma").props.disabled, true);
      assert.ok(
        host.nodes().some((n) => n.props["data-stun-cancel"] === unrelated.id),
      );
      assert.equal(
        host.nodes().some((n) => n.props["data-stun-cancel"] === original.id),
        !["B only", "a current terminal row already exists"].includes(change),
      );
    },
  );
}
