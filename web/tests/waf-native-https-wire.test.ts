import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseFileJSON } from "../src/file-browser-model.ts";
import {
  wafManagementRequest,
  setExpectedSession,
  type Spec,
} from "../src/api.ts";
import {
  parseWAFPolicy,
  parseWAFView,
  parseWAFStage,
  parseWAFPlan,
  wafDetachedReceipt,
  wafReceiptJob,
  type WAFContext,
} from "../src/waf-model.ts";
const wire = JSON.parse(
  readFileSync(
    new URL("./fixtures/waf-native-https-wire.json", import.meta.url),
    "utf8",
  ),
) as {
  qualification: string;
  sourceHead: string;
  observedAt: number;
  service: Spec;
  policy: unknown;
  stateBefore: {
    schema: number;
    version: number;
    identityVersion: number;
    sessionStamp: string;
    ownerStamp: string;
  };
  stateAfter: { schema: number; version: number };
  viewBefore: unknown;
  stage: unknown;
  plan: unknown;
  execute: unknown;
  receipt: unknown;
  viewAfter: unknown;
  observed: {
    formalCLI: boolean;
    trustedTLS: boolean;
    sqliHTTP: number;
    upstreamCalls: number;
  };
};
test("formal native CLI account and trusted HTTPS real Coraza HTTP outputs cross final strict frontend boundaries", async (t) => {
  t.mock.method(Date, "now", () => wire.observedAt);
  assert.match(wire.sourceHead, /^[a-f0-9]{40}$/);
  assert.match(wire.qualification, /Not a browser/);
  assert.equal(wire.observed.formalCLI, true);
  assert.equal(wire.observed.trustedTLS, true);
  assert.equal(wire.observed.sqliHTTP, 403);
  assert.equal(wire.observed.upstreamCalls, 1);
  assert.equal(wire.stateAfter.schema, 25);
  const state = wire.stateBefore,
    context: WAFContext = {
      session: state.sessionStamp,
      owner: state.ownerStamp,
      identity: state.identityVersion,
      version: state.version,
      active: true,
      current: true,
      allowed: true,
      blocked: false,
    };
  const policy = parseWAFPolicy(wire.policy),
    before = parseWAFView(wire.viewBefore, wire.service.name, state.version),
    stage = parseWAFStage(wire.stage, wire.service.name, state.version),
    plan = parseWAFPlan(wire.plan, {
      service: wire.service,
      version: state.version,
      identityVersion: state.identityVersion,
      enabled: true,
      policy,
      policyDigest: stage.digest,
      restartRestore: false,
      rollbackRevision: 0,
    });
  const original = wafDetachedReceipt(plan, context),
    job = wafReceiptJob(original, wire.receipt, {
      ...context,
      version: wire.stateAfter.version,
    });
  assert.ok(job);
  assert.deepEqual(wire.execute, wire.receipt);
  assert.equal(before.status, "unconfigured");
  const after = parseWAFView(
    wire.viewAfter,
    wire.service.name,
    wire.stateAfter.version,
  );
  assert.equal(after.status, "active");
  assert.equal(after.blocked, 1);
  assert.deepEqual(after.last.matches, [{ ruleID: 1001, phase: 2 }]);
  // The fixture contains semantic public responses captured from actual native
  // HTTPS, re-encoded as test JSON. No cookies/passwords/private TLS keys are kept.
  const old = globalThis.fetch;
  setExpectedSession(context.session);
  const replies: Record<string, unknown> = {
    stage: wire.stage,
    preview: wire.plan,
    execute: wire.execute,
    receipt: wire.receipt,
  };
  globalThis.fetch = async (url, init) => {
    assert.equal(
      (init?.headers as Record<string, string>)["X-Happy-Session"],
      context.session,
    );
    const path = String(url);
    const value = path.includes("?service=")
      ? wire.viewBefore
      : replies[path.split("/").at(-1)!];
    return new Response(JSON.stringify(value), {
      headers: { "Content-Type": "application/json" },
    });
  };
  try {
    const view = await wafManagementRequest(
      "http/waf?service=" + wire.service.name,
      undefined,
      context.owner,
    );
    assert.deepEqual(
      parseWAFView(view, wire.service.name, state.version),
      before,
    );
    assert.deepEqual(
      await wafManagementRequest(
        "http/waf/receipt",
        { jobId: job.id },
        context.owner,
      ),
      wire.receipt,
    );
    assert.deepEqual(parseFileJSON(JSON.stringify(wire.stage)), wire.stage);
  } finally {
    globalThis.fetch = old;
    setExpectedSession("");
  }
});
