import test from "node:test";
import assert from "node:assert/strict";
import { nextTick } from "vue";
import type { Plan } from "../src/api.ts";
import { setup, fixture } from "./preview-mounted-harness.ts";
// A change removing the redirect predicate makes the redirect cases fail.
// A change removing the actual nextTick/focus makes the active cases fail.
const invalidSeconds: unknown[] = [
  "",
  0,
  -1,
  3601,
  1.5,
  undefined,
  NaN,
  Infinity,
  "600",
];
for (const seconds of invalidSeconds) {
  const label = `${typeof seconds}:${String(seconds)}`;
  test(`actual redirect preview ignores retained invalid WS ${label} and preserves input`, async () => {
    const h = await setup();
    await h.change({
      webSocketMaxSeconds: seconds as number,
      httpAction: "redirect",
    });
    const before = { ...h.form };
    await h.preview();
    assert.equal(h.errorCode.value, "");
    assert.equal(h.calls.length, 1);
    assert.equal(h.calls[0]!.path, "preview");
    assert.equal(h.calls[0]!.body.httpAction, "redirect");
    assert.equal(h.calls[0]!.body.webSocket, false);
    assert.equal(h.calls[0]!.body.webSocketMaxSeconds, 0);
    assert.equal(h.plan.value?.after.webSocket, false);
    assert.equal(h.plan.value?.after.webSocketMaxSeconds, 0);
    assert.equal(h.plan.value?.id, "synthetic-plan");
    assert.equal(h.key.value, "synthetic-execution-key");
    assert.deepEqual(h.focused, ["review"]);
    assert.deepEqual(h.form, before);
    assert.equal(h.busy.value, false);
  });
  for (const action of ["proxy", undefined] as const) {
    test(`actual ${action ?? "default proxy"} rejects WS ${label} and focuses visible timeout`, async () => {
      const h = await setup();
      await h.change({
        webSocketMaxSeconds: seconds as number,
        httpAction: action,
      });
      const before = { ...h.form };
      await h.preview();
      assert.equal(h.errorCode.value, "invalid_websocket_policy");
      assert.deepEqual(h.calls, []);
      assert.equal(h.plan.value, null);
      assert.equal(h.key.value, "");
      assert.deepEqual(h.focused, ["ws-seconds"]);
      assert.deepEqual(h.focusBusy, [false]);
      assert.deepEqual(h.form, before);
      assert.equal(h.busy.value, false);
    });
  }
}
for (const seconds of [1, 600, 3600])
  for (const action of ["proxy", undefined] as const) {
    test(`actual ${action ?? "default proxy"} binds valid WS ${seconds} in review payload`, async () => {
      const h = await setup();
      await h.change({ webSocketMaxSeconds: seconds, httpAction: action });
      await h.preview();
      assert.equal(h.calls.length, 1);
      assert.equal(h.calls[0]!.body.httpAction, "proxy");
      assert.equal(h.plan.value?.after.webSocket, true);
      assert.equal(h.plan.value?.after.webSocketMaxSeconds, seconds);
    });
  }
for (const kind of ["http", "static", "tcp", "udp"] as const) {
  test(`actual ${kind} with inactive WS omits retained invalid timeout`, async () => {
    const h = await setup();
    await h.change({
      kind,
      webSocket: kind !== "http",
      webSocketMaxSeconds: 3601,
    });
    await h.preview();
    assert.equal(h.errorCode.value, "");
    assert.equal(h.calls.length, 1);
    assert.equal(h.plan.value?.after.webSocket, false);
    assert.equal(h.plan.value?.after.webSocketMaxSeconds, 0);
    assert.equal(h.form.webSocketMaxSeconds, 3601);
    if (kind === "static") assert.equal(h.plan.value?.after.target, "");
  });
}
for (const enabled of [false, true]) {
  test(`same actual draft proxy→redirect→proxy preserves enabled=${enabled}, invalid value and approval invalidation`, async () => {
    const h = await setup();
    await h.change({ enabled, webSocketMaxSeconds: 3601 });
    const draft = h.form;
    await h.preview();
    assert.equal(h.errorCode.value, "invalid_websocket_policy");
    await h.change({ httpAction: "redirect" });
    await h.preview();
    assert.equal(h.plan.value?.after.enabled, enabled);
    assert.equal(h.calls.length, 1);
    await h.change({ httpAction: "proxy" });
    assert.equal(h.plan.value, null);
    await h.preview();
    assert.equal(h.errorCode.value, "invalid_websocket_policy");
    assert.equal(h.calls.length, 1);
    assert.deepEqual(h.focused, ["ws-seconds", "review", "ws-seconds"]);
    assert.equal(h.form, draft);
    assert.equal(h.form.webSocketMaxSeconds, 3601);
    assert.equal(h.form.enabled, enabled);
  });
  test(`actual load preserves enabled=${enabled}, copy starts stopped, neither leaks hidden WS into redirect preview`, async () => {
    const source = fixture();
    source.enabled = enabled;
    source.httpAction = "redirect";
    source.webSocketMaxSeconds = 3601;
    const before = structuredClone(source),
      h = await setup();
    await h.load(source);
    await h.preview();
    assert.equal(h.plan.value?.after.enabled, enabled);
    assert.equal(h.plan.value?.after.webSocketMaxSeconds, 0);
    await h.newService(source);
    assert.equal(h.form.enabled, false);
    assert.equal(h.form.name, "");
    await h.change({ name: "copy" });
    await h.preview();
    assert.equal(h.plan.value?.after.name, "copy");
    assert.equal(h.plan.value?.after.enabled, false);
    assert.equal(h.plan.value?.after.webSocket, false);
    assert.equal(h.form.webSocketMaxSeconds, 3601);
    assert.deepEqual(source, before);
  });
}
for (const [field, patch, code] of [
  ["name", { name: "" }, "invalid_spec"],
  [
    "http-redirect-url",
    { httpAction: "redirect", httpRedirectURL: "bad" },
    "invalid_http_redirect_policy",
  ],
  ["http-path", { httpPathPrefix: "bad" }, "invalid_http_path_policy"],
] as const) {
  test(`actual earlier ${field} error retains priority over invalid WS`, async () => {
    const h = await setup();
    await h.change({ webSocketMaxSeconds: 3601, ...patch });
    await h.preview();
    assert.equal(h.errorCode.value, code);
    assert.deepEqual(h.focused, [field]);
    assert.deepEqual(h.calls, []);
  });
}
for (const hold of [
  "busy",
  "pending",
  "unknown",
  "file-awaiting",
  "uncertain",
  "write-blocked",
  "read-only",
  "composition",
  "event-composition",
] as const) {
  test(`actual ${hold} guard prevents redirect admission and all side effects`, async () => {
    const h = await setup();
    await h.change({ httpAction: "redirect", webSocketMaxSeconds: 3601 });
    if (hold === "busy") h.busy.value = true;
    if (hold === "pending") h.mutations.state("sibling", true, false, false);
    if (hold === "unknown") h.mutations.state("sibling", false, true, false);
    if (hold === "file-awaiting")
      h.mutations.state("files", false, false, true);
    if (hold === "uncertain") h.uncertainPlan.value = "original";
    if (hold === "write-blocked") h.state.value.writeBlocked = true;
    if (hold === "read-only") h.state.value.canWrite = false;
    if (hold === "composition") h.serviceComposing.value = true;
    h.errorCode.value = "prior-error";
    h.notice.value = "prior-notice";
    await h.preview(
      hold === "event-composition" ? { isComposing: true } : undefined,
    );
    assert.deepEqual(h.calls, []);
    assert.deepEqual(h.focused, []);
    assert.equal(h.plan.value, null);
    assert.equal(h.tried.value, false);
    assert.equal(h.errorCode.value, "prior-error");
    assert.equal(h.notice.value, "prior-notice");
  });
}
for (const stale of ["draft", "version", "identity", "session"] as const)
  for (const result of ["success", "failure"] as const) {
    test(`actual ${stale} invalidation rejects late redirect ${result} after one admitted request`, async () => {
      const h = await setup();
      await h.change({ httpAction: "redirect", webSocketMaxSeconds: 3601 });
      let resolve!: (value: Plan) => void, reject!: (error: Error) => void;
      h.response(
        () =>
          new Promise<Plan>((done, fail) => {
            resolve = done;
            reject = fail;
          }),
      );
      const pending = h.preview();
      await nextTick();
      await nextTick();
      assert.equal(h.calls.length, 1);
      assert.equal(h.busy.value, true);
      await h.preview();
      assert.equal(
        h.calls.length,
        1,
        "actual busy guard blocks duplicate requests",
      );
      if (stale === "draft") await h.change({ httpAction: "proxy" });
      if (stale === "version") h.state.value.version++;
      if (stale === "identity") h.state.value.identityVersion++;
      if (stale === "session") h.invalidateSession();
      if (result === "failure") reject(new Error("late transport failure"));
      else
        resolve({
          id: "stale",
          actor: "synthetic-owner",
          version: 7,
          before: null,
          after: h.calls[0]!.body,
          digest: "synthetic",
          cancelled: false,
          expires: "2099-01-01T00:00:00Z",
        });
      await pending;
      assert.equal(h.plan.value, null);
      assert.equal(h.key.value, "");
      assert.deepEqual(h.focused, []);
      assert.equal(h.errorCode.value, "");
      // The mounted real workspace reset now participates and releases busy.
      assert.equal(h.busy.value, false);
    });
  }
