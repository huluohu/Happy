/* eslint-disable @typescript-eslint/no-explicit-any -- Real App host renderer and controlled HTTP boundary, not native delivery. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";
const captured = JSON.parse(
  readFileSync(
    new URL("./fixtures/assistant-native-udp-review.json", import.meta.url),
    "utf8",
  ),
);
function setup(
  t: test.TestContext,
  mutate?: (value: any) => any,
  options: { canWrite?: boolean; lose?: boolean } = {},
) {
  const current: any = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    version: captured.version,
    appliedVersion: captured.version,
    identityVersion: captured.identityVersion,
    canWrite: options.canWrite ?? true,
    canConfigurePrivateNetwork: true,
    canConfigureBackendDNS: true,
    writeBlocked: false,
    services: [structuredClone(captured.before)],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: { "native-udp": "stopped" },
  };
  const calls: { path: string; body: any }[] = [];
  let reviewed: any;
  const h = harness(
    async (path, body) => {
      calls.push({ path, body: structuredClone(body) });
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(current);
      if (path === "preview") {
        reviewed = {
          ...structuredClone(captured),
          // Actual Go Spec marshal omits zero/false websocket fields present in
          // the editor request; use the captured native response, not a JS echo.
          before: structuredClone(current.services[0]),
          version: current.version,
          after: { ...structuredClone(captured.after), enabled: body.enabled },
          expires: "2099-01-01T00:00:00Z",
        };
        return mutate ? mutate(reviewed) : reviewed;
      }
      if (path === "execute") {
        const job = {
          id: "d".repeat(48),
          planId: reviewed.id,
          service: reviewed.after.name,
          digest: reviewed.digest,
          version: reviewed.version + 1,
          actor: reviewed.actor,
          status: "succeeded",
          at: "2026-11-18T10:00:00Z",
        };
        current.services = [reviewed.after];
        current.version = current.appliedVersion = job.version;
        // Simulate a lost response with the exact job not yet available in readback.
        // A matching job would correctly settle the root receipt, not stay unknown.
        current.jobs = options.lose ? [] : [job];
        if (options.lose) throw Error("lost response");
        return job;
      }
      if (path === "cancel") return {};
      throw new APIError("not_found");
    },
    undefined,
    {
      components: ["./ConfigurationReview.vue", "./ApprovalReview.vue"],
      expose: [
        "prefs",
        "refresh",
        "query",
        "ask",
        "assistantOpen",
        "plan",
        "uncertainPlan",
        "mutations",
        "lastServiceResult",
        "jobHistoryCriteria",
        "historyView",
        "tab",
        "closePanel",
        "form",
        "serviceReplacement",
      ],
      randomUUID: () => "12345678-1234-1234-1234-123456789012",
    },
  );
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  return { h, v, calls, current, root: () => v.exposed.value.testState };
}
test("user explicit UDP enable reaches unique root preview and confirms exactly once through real receipt", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  await click(x.h.id("assistant-service-enable-command"));
  assert.equal(x.root().query.value, "Enable service native-udp");
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);
  await x.root().ask();
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "assistant").length, 0);
  assert.equal(x.current.services[0].enabled, false);
  assert.ok(x.root().plan.value, JSON.stringify(x.calls));
  assert.equal(x.root().plan.value.after.enabled, true);
  const review = x.h.id("assistant-service-review");
  const confirm = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        n.props.class === "primary" &&
        review.contains(n),
    );
  assert.ok(confirm);
  await click(confirm);
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  assert.equal(x.current.services[0].enabled, true);
  assert.equal(x.root().uncertainPlan.value, "");
  const reverse = x.h.id("assistant-service-reverse");
  assert.ok(reverse, "offer a fresh review to reverse the confirmed change");
  x.current.version++;
  x.current.appliedVersion++;
  await x.root().refresh();
  await flush();
  assert.equal(
    x.h.nodes().some((node) => node.props.id === "assistant-service-reverse"),
    false,
    "a new configuration version retires the reversal shortcut",
  );
  await click(reverse);
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
});

for (const corruption of ["target", "identity", "unknown-field"] as const) {
  test(`actual App refuses ${corruption} review drift and retires only original returned plan`, async (t) => {
    const x = setup(t, (p) =>
      corruption === "target"
        ? { ...p, after: { ...p.after, target: "127.0.0.1:22" } }
        : corruption === "identity"
          ? { ...p, identityVersion: p.identityVersion + 1 }
          : { ...p, wol: {} },
    );
    await flush();
    x.root().prefs.locale = "en";
    x.root().assistantOpen.value = true;
    await flush();
    x.root().query.value = "Enable service native-udp";
    await x.root().ask();
    await flush();
    assert.equal(x.root().plan.value, null);
    assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
    assert.deepEqual(
      x.calls.filter((c) => c.path === "cancel").map((c) => c.body),
      [{ planId: captured.id }],
    );
  });
}
test("closing an unsubmitted service conversation invalidates its original root review", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  x.root().query.value = "Enable service native-udp";
  await x.root().ask();
  await flush();
  assert.ok(x.root().plan.value);
  x.root().closePanel();
  await flush();
  x.root().assistantOpen.value = true;
  await flush();
  assert.equal(x.root().plan.value, null);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  assert.equal(x.calls.filter((c) => c.path === "cancel").length, 1);
});

test("late original preview after close is never published and is explicitly retired by its exact server id", async (t) => {
  let release!: () => void;
  const waiting = new Promise<void>((r) => {
    release = r;
  });
  const x = setup(t, async (p) => {
    await waiting;
    return p;
  });
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  x.root().query.value = "Enable service native-udp";
  await x.root().ask();
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  x.root().closePanel();
  release();
  await flush();
  assert.equal(x.root().plan.value, null);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  assert.deepEqual(
    x.calls.filter((c) => c.path === "cancel").map((c) => c.body),
    [{ planId: captured.id }],
  );
});

test("dirty original draft is kept or explicitly discarded before the conversation can request preview", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  x.root().form.name = "manual-draft";
  await flush();
  x.root().query.value = "Enable service native-udp";
  await x.root().ask();
  await flush();
  assert.ok(x.root().serviceReplacement.value);
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);
  await click(x.h.id("service-draft-keep"));
  await flush();
  assert.equal(x.root().form.name, "manual-draft");
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);
  await x.root().ask();
  await flush();
  await click(x.h.id("service-draft-discard"));
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
});
test("lost execute response and duplicate confirm retain the original root unknown without repeat or cancel on close", async (t) => {
  const x = setup(t, undefined, { lose: true });
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  x.root().query.value = "Enable service native-udp";
  await x.root().ask();
  await flush();
  const review = x.h.id("assistant-service-review");
  const confirm = x.h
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
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  assert.equal(x.root().uncertainPlan.value, captured.id);
  x.root().closePanel();
  await flush();
  x.root().assistantOpen.value = true;
  await flush();
  await x.root().ask();
  await flush();
  assert.equal(x.root().uncertainPlan.value, captured.id);
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "cancel").length, 0);
});
test("viewer cannot dispatch a service conversation or see service command suggestions", async (t) => {
  const x = setup(t, undefined, { canWrite: false });
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  x.root().query.value = "Enable service native-udp";
  await x.root().ask();
  await flush();
  assert.equal(
    x.calls.some((c) => ["preview", "execute"].includes(c.path)),
    false,
  );
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "assistant-service-enable-command"),
    false,
  );
});

test("read-only service question shows only authorized configured state, never requests model or a mutation", async (t) => {
  const x = setup(t, undefined, { canWrite: false });
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  const before = x.calls.length;
  await click(x.h.id("assistant-service-status-command"));
  assert.equal(x.root().query.value, "Show service status native-udp");
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "assistant-service-status-result"),
    false,
  );
  await x.root().ask();
  await flush();
  const text = () =>
    x.h
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  assert.match(text(), /native-udp.*Configured: disabled/);
  assert.equal(x.calls.length, before);
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "assistant-service-review"),
    false,
  );

  x.current.services = [];
  x.current.version++;
  await x.root().refresh();
  await flush();
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "assistant-service-status-result"),
    false,
  );
  const next = x.calls.length;
  await x.root().ask();
  await flush();
  assert.match(text(), /No status is available for this service/);
  assert.equal(x.calls.length, next);
});

test("RuiShou opens only the uniquely matched current change receipt on explicit click", async (t) => {
  const x = setup(t);
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  x.root().query.value = "Enable service native-udp";
  await x.root().ask();
  await flush();
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "assistant-service-audit"),
    false,
  );
  const review = x.h.id("assistant-service-review");
  const confirm = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        n.props.class === "primary" &&
        review.contains(n),
    );
  assert.ok(confirm);
  await click(confirm);
  await flush();
  const good = structuredClone(x.current.jobs[0]);
  const audit = x.h.id("assistant-service-audit");
  assert.notEqual(x.root().tab.value, "history");
  x.current.jobs = [{ ...good, digest: "0".repeat(64) }];
  await x.root().refresh();
  await flush();
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "assistant-service-audit"),
    false,
  );
  await click(audit);
  assert.notEqual(
    x.root().tab.value,
    "history",
    "old event handler cannot navigate",
  );
  x.current.jobs = [
    good,
    { ...good, id: good.id + "0", planId: "e".repeat(48) },
  ];
  await x.root().refresh();
  await flush();
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "assistant-service-audit"),
    false,
    "a colliding history prefix must not expose unrelated jobs",
  );
  x.current.jobs = [good];
  await x.root().refresh();
  await flush();
  await click(x.h.id("assistant-service-audit"));
  assert.equal(x.root().tab.value, "history");
  assert.equal(x.root().historyView.value, "audit");
  assert.equal(x.root().jobHistoryCriteria.idPrefix, good.id);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
});
