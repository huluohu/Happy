import test from "node:test";
import assert from "node:assert/strict";
import {
  serviceWorkspaceRoute,
  isServiceWorkspaceRoute,
  workspaceServices,
  workspaceDefaultKind,
  configurationResult,
} from "../src/service-workspace.ts";
import { serviceReceipt } from "../src/service-receipt.ts";
import type { Spec, Plan, Job } from "../src/api.ts";
const s = (name: string, kind?: Spec["kind"]): Spec => ({
  name,
  kind,
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  enabled: false,
});
test("actual workspace routes classify only transport/site services and preserve loaded identities", () => {
  const rows = [
    s("legacy"),
    s("tcp", "tcp"),
    s("udp", "udp"),
    s("http", "http"),
    s("site", "static"),
    s("cert", "certificate"),
    s("wake", "wol"),
    s("rpc", "grpc"),
  ];
  assert.equal(isServiceWorkspaceRoute("web"), true);
  assert.equal(isServiceWorkspaceRoute("forwarding"), true);
  assert.equal(isServiceWorkspaceRoute("overview"), false);
  assert.deepEqual(
    workspaceServices(rows, "web").map((s) => s.name),
    ["http", "site"],
  );
  assert.deepEqual(
    workspaceServices(rows, "forwarding").map((s) => s.name),
    ["legacy", "tcp", "udp"],
  );
  assert.equal(workspaceServices(rows, "web")[0], rows[3]);
  assert.equal(serviceWorkspaceRoute(rows[6]!), null);
  assert.equal(workspaceDefaultKind("web"), "http");
  assert.equal(workspaceDefaultKind("forwarding"), "tcp");
});
test("configuration result belongs to its exact original receipt, never an old job or runtime inference", () => {
  const plan: Plan = {
    id: "original",
    actor: "owner",
    version: 3,
    before: null,
    after: s("svc", "tcp"),
    expires: "2099-01-01T00:00:00Z",
    digest: "d".repeat(64),
    cancelled: false,
  };
  const original = serviceReceipt(plan);
  const job: Job = {
    id: "job",
    planId: plan.id,
    service: "svc",
    digest: plan.digest,
    version: 4,
    status: "failed",
    code: "invalid_spec",
    actor: "owner",
    at: "2026-11-16T12:00:00Z",
  };
  assert.equal(
    configurationResult(original, [{ ...job, planId: "historical" }]).outcome,
    "unknown",
  );
  const failed = configurationResult(original, [job]);
  assert.equal(failed.outcome, "failed");
  assert.equal(failed.code, "invalid_spec");
  assert.equal(failed.receipt.jobId, "job");
  assert.equal(original.jobId, "");
  assert.equal(
    configurationResult(original, [
      { ...job, status: "succeeded", code: undefined },
    ]).outcome,
    "succeeded",
  );
  const wrong = configurationResult(original, [
    { ...job, digest: "0".repeat(64) },
  ]);
  assert.equal(wrong.outcome, "unknown");
  assert.equal(wrong.code, "");
});
