/* eslint-disable @typescript-eslint/no-explicit-any -- Real App host renderer and controlled HTTP boundary, not native delivery. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click, set } from "./auth-static-harness.ts";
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
  options: {
    canWrite?: boolean;
    lose?: boolean;
    tcp?: boolean;
    web?: boolean;
    running?: boolean;
    stateFailure?: () => boolean;
  } = {},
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
    services: [
      options.tcp
        ? {
            name: "owned-idle",
            kind: "tcp",
            enabled: !!options.running,
            listen: "127.0.0.1:18181",
            target: "127.0.0.1:19191",
            tcpIdleSeconds: 17,
            tcpMaxConnections: 9,
          }
        : structuredClone(captured.before),
    ],
    canManageAccounts: options.tcp === true,
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: options.tcp
      ? { "owned-idle": options.running ? "listening" : "stopped" }
      : { "native-udp": "stopped" },
  };
  if (options.web) {
    current.services.push({
      name: "web-one",
      kind: "http",
      enabled: true,
      listen: "127.0.0.1:18080",
      target: "127.0.0.1:19080",
      httpHost: "owner.example.test:18080",
      httpPathPrefix: "/files",
      httpStripPrefix: true,
    });
    current.runtime["web-one"] = "listening";
  }
  const calls: { path: string; body: any }[] = [];
  let reviewed: any;
  let requests = 0;
  const h = harness(
    async (path, body) => {
      calls.push({ path, body: structuredClone(body) });
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") {
        if (options.stateFailure?.()) throw new APIError("request_failed");
        return structuredClone(current);
      }
      if (path === "preview") {
        requests++;
        reviewed = {
          ...structuredClone(captured),
          ...(options.tcp && requests > 1 ? { id: "f".repeat(48) } : {}),
          // Actual Go Spec marshal omits zero/false websocket fields present in
          // the editor request; use the captured native response, not a JS echo.
          before: structuredClone(
            current.services.find((s: any) => s.name === body.name),
          ),
          ...(body.kind === "http"
            ? { httpDomainMode: "canonical", digest: "c".repeat(64) }
            : {}),
          version: current.version,
          after: options.tcp
            ? structuredClone(body)
            : { ...structuredClone(captured.after), enabled: body.enabled },
          expires: "2099-01-01T00:00:00Z",
        };
        return mutate ? mutate(reviewed) : reviewed;
      }
      if (path === "execute") {
        const job = {
          id: options.tcp
            ? (current.jobs.length ? "e" : "d").repeat(48)
            : "d".repeat(48),
          planId: reviewed.id,
          service: reviewed.after.name,
          digest: reviewed.digest,
          version: reviewed.version + 1,
          actor: reviewed.actor,
          status: "succeeded",
          at: "2026-11-18T10:00:00Z",
        };
        current.services = current.services.map((s: any) =>
          s.name === reviewed.after.name ? reviewed.after : s,
        );
        current.version = current.appliedVersion = job.version;
        // Simulate a lost response with the exact job not yet available in readback.
        // A matching job would correctly settle the root receipt, not stay unknown.
        current.jobs = options.lose
          ? []
          : options.tcp
            ? [...current.jobs, job]
            : [job];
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
  const current = x.h.id("assistant-service-audit");
  current.focus();
  const writes = x.calls.filter((c) =>
    ["preview", "execute", "cancel"].includes(c.path),
  );
  await click(current);
  assert.equal(
    x.root().assistantOpen.value,
    true,
    "inspection did not close the assistant or retire approvals",
  );
  assert.equal(x.root().tab.value, "history");
  assert.equal(x.root().jobHistoryCriteria.idPrefix, good.id);
  assert.equal(x.h.id("job-history-row-" + good.id).props.tabindex, "-1");
  assert.equal(x.h.focused, "job-history-row-" + good.id);
  assert.deepEqual(
    x.calls.filter((c) => ["preview", "execute", "cancel"].includes(c.path)),
    writes,
  );
  assert.equal(x.root().tab.value, "history");
  assert.equal(x.root().historyView.value, "audit");
  assert.equal(x.root().jobHistoryCriteria.idPrefix, good.id);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
});

async function idleCommand(x: ReturnType<typeof setup>, seconds: number) {
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  await flush();
  x.root().query.value = "Set TCP idle timeout owned-idle " + seconds;
  await x.root().ask();
  await flush();
}
function idleConfirm(x: ReturnType<typeof setup>) {
  const review = x.h.id("assistant-service-review");
  const node = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        n.props.class === "primary" &&
        review.contains(n),
    );
  assert.ok(node);
  return node;
}
for (const lose of [false, true]) {
  test(
    "changing assistant workspace after TCP approval, unknown=" + lose,
    async (t) => {
      const x = setup(t, undefined, { tcp: true, web: true, lose });
      await flush();
      await idleCommand(x, 123);
      await click(idleConfirm(x));
      await flush();
      const count = (path: string) =>
        x.calls.filter((c) => c.path === path).length;
      assert.equal(count("execute"), 1);
      assert.equal(x.root().tab.value, "forwarding");
      const proxy = structuredClone(x.current.services[1]);
      if (lose) {
        x.root().query.value = "Disable service web-one";
        await x.root().ask();
        await flush();
        assert.equal(x.root().uncertainPlan.value, captured.id);
        assert.equal(count("preview"), 1);
        assert.equal(count("cancel"), 0);
        assert.equal(count("execute"), 1);
        return;
      }
      assert.ok(x.h.id("assistant-service-audit"));
      await set(x.h.id("assistant-service-name"), "web-one");
      await click(x.h.id("assistant-service-disable-command"));
      assert.equal(x.root().query.value, "Disable service web-one");
      await x.root().ask();
      await flush();
      assert.equal(x.root().tab.value, "web");
      assert.equal(count("preview"), 2);
      assert.equal(count("execute"), 1);
      assert.equal(count("cancel"), 0);
      assert.deepEqual(x.current.services[1], proxy);
      assert.equal(x.root().plan.value.id, "f".repeat(48));
      await click(idleConfirm(x));
      await flush();
      assert.equal(count("execute"), 2);
      assert.deepEqual(
        x.calls.filter((c) => c.path === "execute").map((c) => c.body.planId),
        [captured.id, "f".repeat(48)],
      );
      assert.deepEqual(x.current.services[1], { ...proxy, enabled: false });
      assert.equal(x.current.services[0].tcpIdleSeconds, 123);
      await click(x.h.id("assistant-service-audit"));
      assert.equal(x.root().jobHistoryCriteria.idPrefix, "e".repeat(48));
    },
  );
}
test("a stopped owner's TCP idle setting changes only the approved timeout and inverse needs exact durable evidence and fresh approval", async (t) => {
  const x = setup(t, undefined, { tcp: true });
  await flush();
  const before = structuredClone(x.current.services[0]);
  await idleCommand(x, 123);
  const changed = { ...before, tcpIdleSeconds: 123 };
  assert.deepEqual(x.calls.find((c) => c.path === "preview")?.body, changed);
  assert.deepEqual(x.current.services[0], before);
  await click(idleConfirm(x));
  await flush();
  assert.deepEqual(x.current.services[0], changed);
  assert.ok(x.h.id("assistant-service-audit"));
  const inverse = x.h.id("assistant-service-reverse");
  const exact = x.current.jobs[0];
  x.current.jobs = [{ ...exact, digest: "0".repeat(64) }];
  await x.root().refresh();
  await flush();
  await click(inverse);
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  x.current.jobs = [exact];
  await x.root().refresh();
  await flush();
  await click(x.h.id("assistant-service-reverse"));
  await flush();
  assert.deepEqual(
    x.calls.filter((c) => c.path === "preview").map((c) => c.body),
    [changed, before],
  );
  assert.deepEqual(x.current.services[0], changed);
  await click(idleConfirm(x));
  await flush();
  assert.deepEqual(x.current.services[0], before);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 2);
  assert.ok(x.h.id("assistant-service-audit"));
});
test("idle command does not write or even preview another target, running service, no-op or out-of-range value", async (t) => {
  const run = setup(t, undefined, { tcp: true, running: true });
  await flush();
  await idleCommand(run, 80);
  assert.equal(
    run.calls.some((c) => ["preview", "execute"].includes(c.path)),
    false,
  );
  const stop = setup(t, undefined, { tcp: true });
  await flush();
  for (const seconds of [17, 0, 301]) await idleCommand(stop, seconds);
  assert.equal(
    stop.calls.some((c) => ["preview", "execute"].includes(c.path)),
    false,
  );
});
test("idle approval cannot execute after authorized version changes", async (t) => {
  const x = setup(t, undefined, { tcp: true });
  await flush();
  await idleCommand(x, 123);
  const stale = idleConfirm(x);
  x.current.version++;
  x.current.appliedVersion++;
  await x.root().refresh();
  await flush();
  await click(stale);
  assert.equal(
    x.calls.some((c) => c.path === "execute"),
    false,
  );
  assert.equal(x.current.services[0].tcpIdleSeconds, 17);
});

test("the local TCP idle review, execute and reversal require current stopped-runtime evidence", async (t) => {
  const x = setup(t, undefined, { tcp: true });
  await flush();
  delete x.current.runtime["owned-idle"];
  await x.root().refresh();
  await idleCommand(x, 123);
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);

  x.current.runtime["owned-idle"] = "stopped";
  x.current.appliedVersion--;
  await x.root().refresh();
  await idleCommand(x, 123);
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 0);

  x.current.appliedVersion = x.current.version;
  await x.root().refresh();
  await idleCommand(x, 123);
  const forward = idleConfirm(x);
  x.current.runtime["owned-idle"] = "listening";
  await x.root().refresh();
  await flush();
  assert.equal(forward.props.disabled, true);
  await click(forward);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 0);
  assert.equal(x.current.services[0].tcpIdleSeconds, 17);

  x.current.runtime["owned-idle"] = "stopped";
  await x.root().refresh();
  await flush();
  await click(idleConfirm(x));
  assert.equal(x.current.services[0].tcpIdleSeconds, 123);
  const inverse = x.h.id("assistant-service-reverse");
  x.current.runtime["owned-idle"] = "failed";
  await x.root().refresh();
  await flush();
  assert.ok(
    !x.h.nodes().some((n) => n.props.id === "assistant-service-reverse"),
  );
  await click(inverse);
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);

  x.current.runtime["owned-idle"] = "stopped";
  await x.root().refresh();
  await flush();
  await click(x.h.id("assistant-service-reverse"));
  await flush();
  assert.equal(x.current.services[0].tcpIdleSeconds, 123);
  await click(idleConfirm(x));
  assert.equal(x.current.services[0].tcpIdleSeconds, 17);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 2);
  assert.equal(x.current.services[0].enabled, false);
});

test("TCP idle confirmation rechecks the server before dispatch even without an intervening UI refresh", async (t) => {
  const x = setup(t, undefined, { tcp: true });
  await flush();
  await idleCommand(x, 123);
  const confirmation = idleConfirm(x);
  const checkpoint = x.calls.length;
  x.current.runtime["owned-idle"] = "listening";
  await click(confirmation);
  await flush();
  const requests = x.calls.slice(checkpoint).map((c) => c.path);
  assert.equal(requests[0], "state");
  assert.ok(!requests.includes("execute"));
  assert.equal(x.current.services[0].tcpIdleSeconds, 17);
  assert.ok(
    !x.h.nodes().some((n) => n.props.id === "assistant-service-review"),
  );
});

for (const drift of [
  "version",
  "target",
  "permission",
  "unreadable",
] as const) {
  test(`UDP enable confirmation rejects ${drift} before dispatch and retires the original review`, async (t) => {
    let unreadable = false;
    const x = setup(t, undefined, { stateFailure: () => unreadable });
    await flush();
    x.root().prefs.locale = "en";
    x.root().assistantOpen.value = true;
    await flush();
    x.root().query.value = "Enable service native-udp";
    await x.root().ask();
    await flush();
    assert.equal(x.root().plan.value.id, captured.id);

    if (drift === "version") x.current.version++;
    if (drift === "target") x.current.services[0].target = "127.0.0.1:19292";
    if (drift === "permission") x.current.canWrite = false;
    if (drift === "unreadable") unreadable = true;
    const checkpoint = x.calls.length;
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

    const requests = x.calls.slice(checkpoint);
    assert.equal(requests[0]?.path, "state");
    assert.equal(
      requests.some((c) => c.path === "execute"),
      false,
    );
    assert.equal(x.current.services[0].enabled, false);
    assert.equal(x.root().plan.value, null);
    assert.equal(x.root().uncertainPlan.value, "");
    assert.deepEqual(
      requests.filter((c) => c.path === "cancel").map((c) => c.body),
      drift === "permission" ? [] : [{ planId: captured.id }],
    );
  });
}

test("explicit RuiShou status distinguishes configured service from reported local listener", async (t) => {
  const x = setup(t, undefined, { canWrite: false });
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  x.current.services[0].enabled = true;
  const show = async () => {
    await x.root().refresh();
    await flush();
    const before = x.calls.length;
    x.root().query.value = "Show service status native-udp";
    await x.root().ask();
    await flush();
    assert.equal(
      x.calls.length,
      before,
      "status must not call a model, probe or writer",
    );
    return x.h
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  };
  x.current.appliedVersion = 0;
  x.current.runtime = {
    "native-udp": "failed",
    "private-sibling": "listening",
  };
  const failure = await show();
  assert.match(
    failure,
    /Configured: enabled.*Reported local listener: not confirmed for this configuration/,
  );
  assert.doesNotMatch(
    failure,
    /private-sibling|Reported local listener: (listening|failed)/,
  );
  x.current.appliedVersion = x.current.version;
  x.current.runtime = { "native-udp": "listening" };
  assert.match(await show(), /Reported local listener: listening/);
  x.current.appliedVersion = x.current.version - 1;
  assert.match(
    await show(),
    /Reported local listener: not confirmed for this configuration/,
  );
  x.current.appliedVersion = x.current.version;
  x.current.writeBlocked = true;
  assert.match(await show(), /Reported local listener: unavailable/);
  x.current.writeBlocked = false;
  x.current.runtime = { "native-udp": "provider-token-or-unrecognized-status" };
  const unknown = await show();
  assert.match(unknown, /Reported local listener: unavailable/);
  assert.doesNotMatch(unknown, /provider-token-or-unrecognized-status/);
});

test("TCP idle inverse opens the in-assistant approval and does not execute", async (t) => {
  const x = setup(t, undefined, { tcp: true });
  await flush();
  await idleCommand(x, 123);
  await click(idleConfirm(x));
  const inverse = x.h.id("assistant-service-reverse");
  inverse.focus();
  await click(inverse);
  assert.equal(x.h.id("assistant-service-review").props.tabindex, "-1");
  assert.equal(x.h.focused, "assistant-service-review");
  assert.equal(x.current.services[0].tcpIdleSeconds, 123);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
});
test("TCP idle inverse does not steal focus moved while the preview is pending", async (t) => {
  let finish: (() => void) | undefined;
  let previews = 0;
  const x = setup(
    t,
    (review) =>
      ++previews === 1
        ? review
        : new Promise((resolve) => {
            finish = () => resolve(review);
          }),
    { tcp: true },
  );
  await flush();
  await idleCommand(x, 123);
  await click(idleConfirm(x));
  const inverse = x.h.id("assistant-service-reverse");
  inverse.focus();
  await click(inverse);
  assert.ok(finish);
  x.h.id("top-theme").focus();
  finish();
  await flush();
  assert.ok(x.h.id("assistant-service-review"));
  assert.equal(x.h.focused, "top-theme");
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
});

test("RuiShou keeps the owner's service-selection intent through an unavailable state read without reusing observations", async (t) => {
  let fail = false;
  const x = setup(t, undefined, { tcp: true, stateFailure: () => fail });
  await flush();
  x.root().prefs.locale = "en";
  x.root().assistantOpen.value = true;
  x.current.services.push({
    ...x.current.services[0],
    name: "owned-secondary",
    listen: "127.0.0.1:18182",
    target: "127.0.0.1:19192",
  });
  await x.root().refresh();
  await flush();
  const byId = (id: string) => x.h.nodes().find((node) => node.props.id === id);
  await set(x.h.id("assistant-status-service"), "owned-secondary");
  await click(x.h.id("assistant-service-status-command"));
  await x.root().ask();
  await flush();
  assert.ok(byId("assistant-service-status-result"));

  fail = true;
  await x.root().refresh();
  await flush();
  assert.equal(byId("assistant-status-service"), undefined);
  assert.equal(byId("assistant-service-status-result"), undefined);
  assert.equal(x.root().query.value, "Show service status owned-secondary");

  fail = false;
  await x.root().refresh();
  await flush();
  assert.equal(byId("assistant-service-status-result"), undefined);
  const before = x.calls.length;
  await click(x.h.id("assistant-service-status-command"));
  assert.equal(x.root().query.value, "Show service status owned-secondary");
  await x.root().ask();
  await flush();
  assert.ok(byId("assistant-service-status-result"));
  assert.equal(
    x.calls.length,
    before,
    "picker and exact local status ask do not dispatch APIs",
  );

  x.current.identityVersion++;
  await x.root().refresh();
  await flush();
  assert.equal(byId("assistant-service-status-result"), undefined);
  assert.equal(
    x.root().query.value,
    "",
    "the unedited previous-identity command is withdrawn",
  );
  await click(x.h.id("assistant-service-status-command"));
  const generated = x.root().query.value;
  assert.equal(generated, "Show service status owned-idle");

  const draft = "Enable service owned-idle";
  await set(x.h.id("query"), draft);
  x.current.identityVersion++;
  await x.root().refresh();
  await flush();
  assert.equal(x.root().query.value, draft, "explicit edits remain user-owned");
  await click(x.h.id("assistant-service-status-command"));
  await set(x.h.id("query"), "Show service status owned-secondary");
  await set(x.h.id("query"), generated);
  x.current.identityVersion++;
  await x.root().refresh();
  await flush();
  assert.equal(
    x.root().query.value,
    generated,
    "edited-and-retyped text does not regain picker provenance",
  );
  assert.equal(byId("assistant-service-status-result"), undefined);
});

for (const permission of [
  "canWrite",
  "canManageAccounts",
  "writeBlocked",
] as const)
  test(
    "a restored grant requires a fresh RuiShou review after " + permission,
    async (t) => {
      const x = setup(t, undefined, { tcp: true });
      await flush();
      await idleCommand(x, 123);
      const original = idleConfirm(x);
      const count = (path: string) =>
        x.calls.filter((c) => c.path === path).length;
      assert.equal(count("preview"), 1);
      x.current[permission] = permission === "writeBlocked";
      await x.root().refresh();
      await flush();
      x.current[permission] = permission !== "writeBlocked";
      await x.root().refresh();
      await flush();
      await click(original);
      assert.equal(count("execute"), 0);
      assert.equal(count("cancel"), 0);
      assert.equal(x.root().plan.value, null);
      assert.equal(
        x.h.nodes().some((n) => n.props.id === "assistant-service-review"),
        false,
      );
      await idleCommand(x, 123);
      if (x.root().serviceReplacement.value)
        await click(x.h.id("service-draft-discard"));
      await flush();
      assert.equal(count("preview"), 2);
      assert.equal(count("execute"), 0);
      const fresh = idleConfirm(x);
      assert.equal(x.root().plan.value.id, "f".repeat(48));
      await click(original);
      assert.equal(count("execute"), 0);
      await click(fresh);
      await flush();
      assert.equal(count("execute"), 1);
      assert.equal(x.current.services[0].tcpIdleSeconds, 123);
      assert.equal(count("cancel"), 0);
    },
  );

for (const loss of ["identity", "write", "restored"] as const)
  test("late RuiShou preview cannot write after " + loss, async (t) => {
    let release!: () => void;
    const waiting = new Promise<void>((r) => {
      release = r;
    });
    const x = setup(
      t,
      async (p) => {
        await waiting;
        return p;
      },
      { tcp: true },
    );
    await flush();
    await idleCommand(x, 123);
    assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
    if (loss === "identity") x.current.identityVersion++;
    else x.current.canWrite = false;
    await x.root().refresh();
    if (loss === "restored") {
      x.current.canWrite = true;
      await x.root().refresh();
    }
    release();
    await flush();
    assert.equal(
      x.calls.some((c) => c.path === "cancel" || c.path === "execute"),
      false,
    );
    assert.equal(x.root().plan.value, null);
    assert.equal(x.root().uncertainPlan.value, "");
  });

test("revocation keeps an already sent RuiShou write available only for receipt reconciliation", async (t) => {
  const x = setup(t, undefined, { tcp: true, lose: true });
  await flush();
  await idleCommand(x, 123);
  const original = idleConfirm(x);
  const { id, after, digest, version, actor } = x.root().plan.value;
  await click(original);
  assert.equal(x.root().uncertainPlan.value, id);
  x.current.canWrite = false;
  await x.root().refresh();
  await flush();
  assert.equal(x.root().uncertainPlan.value, id);
  const before = x.calls.length;
  x.current.jobs = [
    {
      id: "d".repeat(48),
      planId: id,
      service: after.name,
      digest,
      version: version + 1,
      actor,
      status: "succeeded",
      at: "2026-11-18T10:00:00Z",
    },
  ];
  await x.root().refresh();
  await flush();
  assert.equal(x.root().uncertainPlan.value, "");
  assert.equal(x.root().lastServiceResult.value.outcome, "succeeded");
  x.current.canWrite = true;
  await x.root().refresh();
  await flush();
  await click(original);
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "assistant-service-reverse"),
    false,
  );
  assert.ok(x.calls.slice(before).every((c) => c.path === "state"));
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  assert.equal(x.calls.filter((c) => c.path === "cancel").length, 0);
});
