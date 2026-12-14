import test from "node:test";
import assert from "node:assert/strict";
import { grpcCopyDraft, grpcDraft, grpcPayload } from "../src/grpc-model.ts";
import { harness, click, set, flush } from "./auth-static-harness.ts";

const service = grpcPayload({
  ...grpcDraft(),
  name: "existing",
  listen: "127.0.0.1:24401",
  target: "127.0.0.1:24402",
  serverName: "fixture.local",
  maxRPCSeconds: 40,
  maxConcurrentRPCs: 3,
  enabled: true,
  frontendProtocol: "https",
  httpHost: "fixture.local:24401",
  rootPEM:
    "-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----",
});

test("gRPC copy projects existing backend settings into a disabled independent draft only", () => {
  const d = grpcCopyDraft(service);
  assert.ok(d);
  assert.equal(d.name, "");
  assert.equal(d.listen, "");
  assert.equal(d.enabled, false);
  assert.equal(d.frontendProtocol, "");
  assert.equal(d.httpHost, "");
  assert.equal(d.target, service.target);
  assert.equal(d.serverName, service.grpc.serverName);
  assert.equal(d.rootPEM, service.grpc.rootPEM);
  assert.equal(d.maxConcurrentRPCs, 3);
  assert.equal(service.enabled, true);
  assert.equal(
    grpcCopyDraft({ ...service, hiddenUnknownField: "not valid" }),
    null,
  );
});

test("copy button never sends, rejects reused name and clears copied values on scope change", async (t) => {
  const calls: string[] = [];
  const h = harness(async (path) => {
    calls.push(path);
    throw Error("unexpected API");
  });
  let session = "owned-session";
  const v = h.mount("GrpcView.vue", {
    state: {
      version: 2,
      identityVersion: 3,
      canWrite: true,
      services: [service],
      snapshots: [],
      jobs: [],
      runtime: {},
    },
    locale: "en",
    active: true,
    blocked: false,
    enrolled: true,
    readStatus: "current",
    recovery: null,
    currentContext: () => ({
      session,
      owner: "owner",
      version: 2,
      identity: 3,
      active: true,
      current: true,
      allowed: true,
      blocked: false,
    }),
  });
  t.after(() => v.app.unmount());
  await flush();
  await click(h.id("grpc-copy-existing"));
  assert.equal(h.id("grpc-name").value, "");
  assert.equal(h.id("grpc-listen").value, "");
  assert.equal(h.id("grpc-target").value, service.target);
  assert.equal(h.id("grpc-enabled").props.disabled, true);
  assert.deepEqual(calls, []);
  await set(h.id("grpc-name"), "existing");
  await set(h.id("grpc-listen"), "127.0.0.1:24403");
  await h.id("grpc-editor-form").props.onSubmit({ preventDefault() {} });
  assert.deepEqual(calls, []);
  session = "another";
  v.props.active = false;
  await flush();
  assert.notEqual(h.id("grpc-target").value, service.target);
  assert.deepEqual(calls, []);
});

test("owner can check the configured upstream and never sees a result from a stale route", async (t) => {
  let resolve!: (status: string) => void;
  let checkSignal: AbortSignal | undefined;
  const pending = new Promise<string>((done) => {
    resolve = done;
  });
  let probes = 0;
  const h = harness(
    async () => {
      throw Error("ambient request");
    },
    undefined,
    {
      imports: {
        "./grpc-health-api": {
          checkGRPCUpstream: async (
            name: string,
            authority: { version: number },
            signal: AbortSignal,
          ) => {
            assert.equal(name, "existing");
            assert.equal(authority.version, 2);
            checkSignal = signal;
            return ++probes === 1 ? "serving" : pending;
          },
        },
      },
    },
  );
  const state = {
    sessionStamp: "owned",
    ownerStamp: "manager",
    version: 2,
    identityVersion: 3,
    canWrite: true,
    services: [service],
    snapshots: [],
    jobs: [],
    runtime: { existing: "listening" },
    canProbeGRPCUpstream: true,
  };
  const v = h.mount("GrpcView.vue", {
    state,
    locale: "zh-Hans",
    active: true,
    blocked: false,
    enrolled: true,
    readStatus: "current",
    recovery: null,
    currentContext: () => ({
      session: "owned",
      owner: "manager",
      version: 2,
      identity: 3,
      active: true,
      current: true,
      allowed: true,
      blocked: false,
    }),
  });
  t.after(() => v.app.unmount());
  assert.equal(probes, 0);
  v.props.state = { ...state, canProbeGRPCUpstream: false };
  await flush();
  assert.equal(
    h.nodes().some((n) => n.props.id === "grpc-health-existing"),
    false,
  );
  v.props.state = state;
  await flush();
  await click(h.id("grpc-health-existing"));
  await flush();
  assert.match(
    h.id("grpc-health-result-existing").text ?? "",
    /上游报告正常服务/,
  );
  const inFlight = h.id("grpc-health-existing").props.onClick();
  await flush();
  assert.equal(probes, 2);
  assert.match(h.id("grpc-health-result-existing").text ?? "", /正在检查上游/);
  v.props.active = false;
  await flush();
  assert.equal(checkSignal?.aborted, true);
  resolve("not_serving");
  await inFlight;
  await flush();
  assert.equal(
    h.nodes().some((n) => n.props.id === "grpc-health-result-existing"),
    false,
  );
});

test("named route editor reviews both upstreams without mutating the gateway first", async (t) => {
  const requests: { path: string; body: unknown }[] = [];
  const h = harness(async (path, body) => {
    requests.push({ path, body });
    throw Error("capture-only");
  });
  const v = h.mount("GrpcView.vue", {
    state: {
      version: 2,
      identityVersion: 3,
      canWrite: true,
      services: [],
      snapshots: [],
      jobs: [],
      runtime: {},
    },
    locale: "zh-Hans",
    active: true,
    blocked: false,
    enrolled: true,
    readStatus: "current",
    recovery: null,
    currentContext: () => ({
      session: "owned",
      owner: "manager",
      version: 2,
      identity: 3,
      active: true,
      current: true,
      allowed: true,
      blocked: false,
    }),
  });
  t.after(() => v.app.unmount());
  await flush();
  await set(h.id("grpc-name"), "owned");
  await set(h.id("grpc-serverName"), "primary.local");
  await click(h.id("grpc-add-route"));
  await flush();
  await set(h.id("grpc-primaryService"), "corp.Primary");
  await set(h.id("grpc-route-service-0"), "corp.Other");
  await set(h.id("grpc-route-target-0"), "127.0.0.1:30002");
  await set(h.id("grpc-route-name-0"), "other.local");
  assert.deepEqual(requests, []);
  await h.id("grpc-editor-form").props.onSubmit({ preventDefault() {} });
  await flush();
  assert.deepEqual(
    requests.map((r) => r.path),
    ["preview"],
  );
  const payload = requests[0].body as { grpc: Record<string, unknown> };
  assert.equal(payload.grpc.primaryService, "corp.Primary");
  assert.deepEqual(payload.grpc.serviceRoutes, [
    {
      service: "corp.Other",
      target: "127.0.0.1:30002",
      serverName: "other.local",
    },
  ]);
});

for (const scenario of [
  "same revision",
  "new revision",
  "new account",
  "new session",
  "new identity",
  "probe revoked",
  "route replaced",
] as const) {
  test(
    "gRPC health binds the selected saved route across a refresh: " + scenario,
    async (t) => {
      const calls: unknown[] = [];
      const h = harness(
        async () => {
          throw Error("unexpected API");
        },
        undefined,
        {
          imports: {
            "./grpc-health-api": {
              checkGRPCUpstream: async (
                name: string,
                context: { version: number },
                _signal: AbortSignal,
                route?: string,
              ) => {
                calls.push([name, context.version, route]);
                return "serving";
              },
            },
          },
        },
      );
      const context = {
        session: "a".repeat(64),
        owner: "b".repeat(64),
        version: 2,
        identity: 3,
        active: true,
        current: true,
        allowed: true,
        blocked: false,
      };
      const state = {
        sessionStamp: context.session,
        ownerStamp: context.owner,
        version: context.version,
        identityVersion: context.identity,
        canWrite: true,
        snapshots: [],
        jobs: [],
        runtime: { existing: "listening" },
        canProbeGRPCUpstream: true,
        services: [
          grpcPayload({
            ...grpcDraft(service),
            primaryService: "corp.Primary",
            serviceRoutes: [
              {
                service: "corp.Other",
                target: "127.0.0.1:24403",
                serverName: "other.local",
              },
            ],
          }),
        ],
      };
      const v = h.mount("GrpcView.vue", {
        state,
        locale: "en",
        active: true,
        blocked: false,
        enrolled: true,
        readStatus: "current",
        recovery: null,
        currentContext: () => ({ ...context }),
      });
      t.after(() => v.app.unmount());
      await flush();
      h.id("grpc-health-service-existing").props.onChange({
        target: { value: "corp.Other" },
      });
      await flush();
      const button = () => h.id("grpc-health-existing");
      if (scenario === "same revision") {
        await click(button());
        assert.deepEqual(calls, [["existing", 2, "corp.Other"]]);
        assert.match(
          h.id("grpc-health-result-existing").text ?? "",
          /corp\.Other/,
        );
        v.props.readStatus = "reading";
        await flush();
        v.props.state = structuredClone(state);
        v.props.readStatus = "current";
        await flush();
        assert.ok(
          !h.nodes().some((n) => n.props.id === "grpc-health-result-existing"),
        );
        await click(button());
        assert.deepEqual(calls, [
          ["existing", 2, "corp.Other"],
          ["existing", 2, "corp.Other"],
        ]);
      } else if (scenario === "route replaced") {
        const changed = structuredClone(state);
        changed.services[0]!.grpc.serviceRoutes![0]!.target = "127.0.0.1:24404";
        v.props.state = changed;
        await flush();
        assert.equal(
          h.id("grpc-health-service-existing").props.value,
          "corp.Primary",
        );
        assert.deepEqual(calls, []);
        h.id("grpc-health-service-existing").props.onChange({
          target: { value: "corp.Other" },
        });
        await flush();
        await click(button());
        assert.deepEqual(calls, [["existing", 2, "corp.Other"]]);
      } else if (scenario === "probe revoked") {
        v.props.state = { ...state, canProbeGRPCUpstream: false };
        await flush();
        assert.ok(
          !h.nodes().some((n) => n.props.id === "grpc-health-existing"),
        );
        v.props.state = structuredClone(state);
        await flush();
        assert.deepEqual(calls, []);
        await click(button());
        assert.deepEqual(calls, [["existing", 2, "corp.Primary"]]);
      } else {
        if (scenario === "new revision") context.version++;
        else if (scenario === "new session") context.session = "d".repeat(64);
        else if (scenario === "new identity") context.identity++;
        else context.owner = "c".repeat(64);
        await click(button());
        assert.deepEqual(calls, []);
        v.props.state = {
          ...state,
          version: context.version,
          ownerStamp: context.owner,
          identityVersion: context.identity,
          sessionStamp: context.session,
        };
        await flush();
        await click(button());
        assert.deepEqual(calls, [
          ["existing", context.version, "corp.Primary"],
        ]);
      }
    },
  );
}

import { authenticationRequest } from "../src/auth-transport.ts";
import { grpcMessages } from "../src/grpc-locales.ts";
import { messages } from "../src/locales.ts";

for (const phase of [
  "navigation",
  "undefined",
  "unproven error",
  "new login",
  "unmount",
  "seen job",
  "cached job",
  "executed",
  "failed",
] as const) {
  test("gRPC configuration auth queue: " + phase, async (t) => {
    const barrier = Promise.withResolvers<void>();
    const calls: string[] = [],
      receipts: string[] = [];
    const context = {
      session: "a".repeat(64),
      owner: "b".repeat(64),
      version: 2,
      identity: 3,
      active: true,
      current: true,
      allowed: true,
      blocked: false,
    };
    const plan = {
      id: "c".repeat(48),
      digest: "d".repeat(64),
      actor: "owner",
      version: context.version,
      identityVersion: context.identity,
      before: service,
      after: { ...service, enabled: false },
      expires: new Date(Date.now() + 60000).toISOString(),
      cancelled: false,
    };
    const terminal = {
      id: "job",
      planId: plan.id,
      service: service.name,
      digest: plan.digest,
      actor: "owner",
      version: plan.version + 1,
      at: "2026-11-16T12:00:00Z",
      status: phase === "failed" ? "failed" : "succeeded",
      ...(phase === "failed" ? { code: "not_applied" } : {}),
    };
    const running = { ...terminal, status: "running" };
    let queued = false;
    const h = harness(
      async (path) => {
        calls.push(path);
        if (path === "preview") return plan;
        if (path === "execute") throw Error("authentication_superseded");
        throw Error("unexpected path");
      },
      async (action, current) => {
        if (queued && phase === "undefined") {
          await barrier.promise;
          if (!current?.()) return undefined;
        }
        if (queued && phase === "unproven error") {
          await barrier.promise;
          throw Error("authentication_superseded");
        }
        return authenticationRequest(
          {
            async request(key, callback) {
              assert.equal(key, "happy-auth-transition-v1");
              if (queued) await barrier.promise;
              return callback();
            },
          },
          action,
          current,
        );
      },
    );
    const v = h.mount("GrpcView.vue", {
      locale: "en",
      enrolled: true,
      active: true,
      blocked: false,
      readStatus: "current",
      recovery: null,
      currentContext: () => ({ ...context }),
      onReceipt: (r: string) => receipts.push(r),
      state: {
        version: context.version,
        identityVersion: context.identity,
        sessionStamp: context.session,
        ownerStamp: context.owner,
        canWrite: true,
        writeBlocked: false,
        services: [service],
        jobs: phase === "cached job" ? [running] : [],
        snapshots: [],
        runtime: {},
      },
    });
    let mounted = true;
    t.after(() => {
      if (mounted) v.app.unmount();
    });
    const confirm = () =>
      h
        .nodes()
        .find((n) => n.type === "button" && n.text === messages.en.execute)!;
    const has = (id: string) => h.nodes().some((n) => n.props.id === id);
    await flush();
    await click(h.id("grpc-stop-existing"));
    assert.ok(confirm());
    queued = true;
    const done = click(confirm());
    await flush();
    assert.deepEqual(calls, ["preview"]);
    assert.equal(receipts.at(-1), plan.id);
    const dispatched = phase === "executed" || phase === "failed";
    if (phase === "unmount") {
      v.app.unmount();
      mounted = false;
    } else if (!dispatched) {
      if (phase === "new login") {
        context.session = "e".repeat(64);
        v.props.state.sessionStamp = context.session;
      }
      if (phase === "seen job") {
        v.props.state.jobs = [running];
        await flush();
        v.props.state.jobs = [];
      }
      context.active = false;
      v.props.active = false;
      await flush();
    }
    barrier.resolve();
    await done;
    await flush();
    assert.deepEqual(calls, dispatched ? ["preview", "execute"] : ["preview"]);
    if (phase === "unmount") {
      assert.equal(receipts.at(-1), plan.id);
      return;
    }
    context.active = true;
    v.props.active = true;
    await flush();
    if (phase === "navigation") {
      assert.equal(receipts.at(-1), "");
      assert.equal(has("grpc-check"), false);
      assert.equal(has("grpc-review"), false);
      assert.ok(!h.id("grpc-stop-existing").props.disabled);
      await click(h.id("grpc-stop-existing"));
      assert.deepEqual(calls, ["preview", "preview"]);
      assert.ok(confirm());
      return;
    }
    assert.equal(receipts.at(-1), plan.id);
    assert.ok(has("grpc-check"));
    if (dispatched) {
      await click(h.id("grpc-check"));
      v.props.state.jobs = [terminal];
      await flush();
      assert.equal(receipts.at(-1), "");
      assert.ok(
        h
          .nodes()
          .some(
            (n) =>
              n.props.role === "status" &&
              n.text ===
                (phase === "failed"
                  ? grpcMessages.en.failed
                  : grpcMessages.en.success),
          ),
      );
      assert.ok(
        !h
          .nodes()
          .some(
            (n) =>
              n.props.role === "alert" && n.text === grpcMessages.en.invalid,
          ),
      );
      assert.deepEqual(calls, ["preview", "execute"]);
    }
  });
}

for (const phase of [
  "replaced",
  "removed",
  "nested",
  "reviewed",
  "waiting",
  "unrelated",
  "reordered",
]) {
  test(
    "gRPC edit stays bound to the opened saved configuration: " + phase,
    async (t) => {
      const original = { ...structuredClone(service), enabled: false };
      const context = {
        session: "a".repeat(64),
        owner: "b".repeat(64),
        version: 2,
        identity: 3,
        active: true,
        current: true,
        allowed: true,
        blocked: false,
      };
      let saved = original;
      const calls: string[] = [];
      const lock = Promise.withResolvers<void>();
      let waiting = false;
      const h = harness(
        async (path, payload) => {
          calls.push(path);
          if (path !== "preview") throw Error("not a preview");
          return {
            id: "c".repeat(48),
            digest: "d".repeat(64),
            actor: "owner",
            version: context.version,
            identityVersion: context.identity,
            before: saved,
            after: payload,
            expires: new Date(Date.now() + 60000).toISOString(),
            cancelled: false,
          };
        },
        async (action, current) => {
          if (waiting) await lock.promise;
          if (current && !current()) throw Error("authentication_superseded");
          return action();
        },
      );
      const view = h.mount("GrpcView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        enrolled: true,
        readStatus: "current",
        recovery: null,
        currentContext: () => ({ ...context }),
        state: {
          sessionStamp: context.session,
          ownerStamp: context.owner,
          version: 2,
          identityVersion: 3,
          canWrite: true,
          services: [original],
          snapshots: [],
          jobs: [],
          runtime: {},
        },
      });
      t.after(() => {
        lock.resolve();
        view.app.unmount();
      });
      const edit = () =>
        h
          .nodes()
          .find((n) => n.type === "button" && n.text === grpcMessages.en.edit)!;
      const confirm = () =>
        h
          .nodes()
          .find((n) => n.type === "button" && n.text === messages.en.execute);
      const submit = async () => {
        await h.id("grpc-editor-form").props.onSubmit({ preventDefault() {} });
        await flush();
      };
      await flush();
      await click(edit());
      await set(h.id("grpc-maxRPCSeconds"), 50);
      const beforeApproval = phase === "reviewed" || phase === "waiting";
      if (beforeApproval) {
        await submit();
        assert.ok(confirm());
      }
      let submitted: Promise<void> | undefined;
      if (phase === "waiting") {
        waiting = true;
        submitted = click(confirm()!);
        await flush();
      }
      if (!beforeApproval) {
        context.version++;
        view.props.state.version = context.version;
      }
      const replacement = { ...original, target: "127.0.0.1:25443" };
      if (phase === "nested")
        view.props.state.services[0].grpc.serverName = "changed.local";
      else if (phase === "unrelated")
        view.props.state.services = [
          structuredClone(original),
          { ...original, name: "other" },
        ];
      else if (phase === "reordered")
        view.props.state.services = [
          Object.fromEntries(Object.entries(original).reverse()),
        ];
      else view.props.state.services = phase === "removed" ? [] : [replacement];
      await flush();
      lock.resolve();
      await submitted;
      await flush();
      if (phase === "unrelated" || phase === "reordered") {
        assert.ok(!h.id("grpc-preview").props.disabled);
        await submit();
        assert.deepEqual(calls, ["preview"]);
        assert.ok(confirm());
        return;
      }
      if (!beforeApproval) await submit();
      assert.deepEqual(calls, beforeApproval ? ["preview"] : []);
      assert.ok(!confirm());
      assert.ok(h.id("grpc-preview").props.disabled);
      assert.ok(h.id("grpc-edit-stale"));
      assert.equal(String(h.id("grpc-maxRPCSeconds").value), "50");
      assert.equal(h.id("grpc-target").value, original.target);
      if (phase === "replaced") {
        saved = replacement;
        await click(edit());
        assert.equal(h.id("grpc-target").value, replacement.target);
        assert.ok(!h.id("grpc-preview").props.disabled);
        await set(h.id("grpc-maxRPCSeconds"), 55);
        await submit();
        assert.deepEqual(calls, ["preview"]);
        assert.ok(confirm());
      }
    },
  );
}
