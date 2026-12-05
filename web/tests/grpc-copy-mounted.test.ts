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
