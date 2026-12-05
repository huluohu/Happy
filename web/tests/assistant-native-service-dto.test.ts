/* eslint-disable @typescript-eslint/no-explicit-any -- Captured native DTOs and real App host renderer. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { harness, flush, click } from "./auth-static-harness.ts";
import { assistantServiceReviewMatches } from "../src/assistant-operation-model.ts";
import {
  serviceReceipt,
  serviceReceiptJob,
  serviceReceiptOutcome,
} from "../src/service-receipt.ts";
import { APIError } from "../src/api.ts";
const bytes = readFileSync(
  new URL(
    "./fixtures/assistant-native-service-dtos-04350.json",
    import.meta.url,
  ),
);
const capture = JSON.parse(bytes.toString());
const transitions: any[] = capture.transitions;

test("six unmodified native 04350 DTO groups preserve exact receipt and authorized state bindings", () => {
  assert.equal(
    createHash("sha256").update(bytes).digest("hex"),
    "97eb8bc4378a0b2668e82aad56c29f3e2de123cd0f3ab4a79c979b685592fe30",
  );
  assert.equal(transitions.length, 6);
  for (const { plan, receipt, state, label } of transitions) {
    const expected = serviceReceipt(plan);
    assert.equal(
      serviceReceiptOutcome(expected, [receipt]),
      "succeeded",
      label,
    );
    const stateJob = serviceReceiptJob(expected, state.jobs);
    assert.ok(stateJob, label);
    assert.equal(stateJob.id, receipt.id);
    assert.equal(stateJob.at, receipt.at);
    assert.equal(state.version, receipt.version);
    assert.deepEqual(
      state.services.find((s: any) => s.name === plan.after.name),
      plan.after,
    );
    assert.notEqual(
      stateJob.actor,
      receipt.actor,
      "public actor is deliberately pseudonymized",
    );
    for (const field of ["planId", "digest", "service", "version"] as const) {
      const changed = {
        ...receipt,
        [field]: field === "version" ? receipt.version + 1 : "wrong",
      };
      assert.equal(
        serviceReceiptJob(expected, [changed]),
        null,
        `${label}:${field}`,
      );
    }
    const intent = {
      kind: "service.set-enabled" as const,
      name: plan.after.name,
      enabled: plan.after.enabled,
    };
    if (plan.before) {
      assert.equal(
        assistantServiceReviewMatches(
          plan,
          intent,
          plan.before,
          plan.version,
          plan.identityVersion,
        ),
        true,
        label,
      );
      for (const changed of [
        { ...plan, extra: true },
        { ...plan, operation: null },
        { ...plan, after: { ...plan.after, extra: true } },
      ])
        assert.equal(
          assistantServiceReviewMatches(
            changed,
            intent,
            plan.before,
            plan.version,
            plan.identityVersion,
          ),
          false,
          label,
        );
    } else {
      assert.equal(
        assistantServiceReviewMatches(
          plan,
          intent,
          plan.after,
          plan.version,
          plan.identityVersion,
        ),
        false,
        "creation is not an enable/disable review",
      );
    }
  }
});

for (const label of ["tcp-enable", "tcp-disable"]) {
  test(`real App ${label}: native DTO replay requires explicit review and exactly one confirmed execute`, async (t) => {
    const index = transitions.findIndex((r) => r.label === label);
    assert.ok(index > 0, label);
    const step = transitions[index];
    // Historical DTOs are byte-for-byte unchanged. Only Date is frozen to the
    // captured receipt instant; this does not restore any real server authority.
    t.mock.timers.enable({ apis: ["Date"], now: new Date(step.receipt.at) });
    let current = structuredClone(transitions[index - 1].state);
    const calls: { path: string; body: any }[] = [];
    const h = harness(
      async (path, body) => {
        calls.push({ path, body: structuredClone(body) });
        if (path === "auth/mode") return { kind: "local-account" };
        if (path === "state") return structuredClone(current);
        if (path === "preview") return structuredClone(step.plan);
        if (path === "execute") {
          current = structuredClone(step.state);
          return structuredClone(step.receipt);
        }
        if (path === "cancel") return {};
        throw new APIError("not_found");
      },
      undefined,
      {
        components: ["./ConfigurationReview.vue", "./ApprovalReview.vue"],
        expose: [
          "prefs",
          "query",
          "ask",
          "assistantOpen",
          "plan",
          "uncertainPlan",
          "lastServiceResult",
        ],
        randomUUID: () => "12345678-1234-1234-1234-123456789012",
      },
    );
    const v = h.mount("App.vue");
    t.after(() => v.app.unmount());
    const root = () => v.exposed.value.testState;
    await flush();
    root().prefs.locale = "en";
    root().assistantOpen.value = true;
    root().query.value = `${step.plan.after.enabled ? "Enable" : "Disable"} service owned-tcp`;
    await flush();
    assert.equal(calls.filter((c) => c.path === "preview").length, 0);
    await root().ask();
    await flush();
    assert.equal(calls.filter((c) => c.path === "preview").length, 1);
    assert.equal(calls.filter((c) => c.path === "execute").length, 0);
    assert.equal(
      current.services.find((s: any) => s.name === "owned-tcp").enabled,
      step.plan.before.enabled,
    );
    assert.equal(root().plan.value?.id, step.plan.id);
    const review = h.id("assistant-service-review");
    const confirm = h
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.props.class === "primary" &&
          review.contains(n),
      );
    assert.ok(confirm);
    await Promise.all([click(confirm), click(confirm)]);
    await flush();
    const executions = calls.filter((c) => c.path === "execute");
    assert.equal(executions.length, 1);
    assert.deepEqual(executions[0].body, {
      planId: step.plan.id,
      key: "12345678-1234-1234-1234-123456789012",
      confirm: true,
    });
    assert.equal(calls.filter((c) => c.path === "assistant").length, 0);
    assert.equal(root().uncertainPlan.value, "");
    const result = root().lastServiceResult.value;
    assert.equal(result.outcome, "succeeded");
    for (const [field, value] of Object.entries({
      planId: step.plan.id,
      service: "owned-tcp",
      digest: step.plan.digest,
      version: step.receipt.version,
      jobId: step.receipt.id,
      jobAt: step.receipt.at,
    }))
      assert.equal(result.receipt[field], value, field);
    assert.equal(
      current.services.find((s: any) => s.name === "owned-tcp").enabled,
      step.plan.after.enabled,
    );
  });
}
