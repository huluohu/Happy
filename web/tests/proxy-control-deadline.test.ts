// Mount the complete real App; transport, deadlines and authority owners remain real.
import test from "node:test";
import assert from "node:assert/strict";
import { nextTick } from "vue";
import { APIError, api, setExpectedSession } from "../src/api.ts";
import type { Job, Plan, Spec, State } from "../src/api.ts";
import { serviceReceipt } from "../src/service-receipt.ts";
import { harness } from "./auth-static-harness.ts";
import {
  bounded,
  clock,
  deferred,
  flush,
  nativeBody,
} from "./helpers/json-deadline.ts";
const plain = <T>(value: T): T => JSON.parse(JSON.stringify(value));
const spec: Spec = {
  kind: "tcp",
  name: "route",
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  enabled: true,
};
const approved: Plan = {
  id: "original-plan",
  version: 7,
  actor: "owner",
  before: null,
  after: spec,
  digest: "a".repeat(64),
  expires: "2099-01-01T00:00:00Z",
  cancelled: false,
};
const originalJob: Job = {
  id: "original-job",
  planId: "original-plan",
  actor: "owner",
  service: "route",
  digest: "a".repeat(64),
  status: "succeeded",
  version: 8,
  at: "2026-11-13T12:00:00Z",
};
function loaded(jobs: Job[] = []): State {
  return {
    sessionStamp: "b".repeat(64),
    ownerStamp: "c".repeat(64),
    version: 8,
    appliedVersion: 8,
    identityVersion: 2,
    canWrite: true,
    canManageAccounts: true,
    writeBlocked: false,
    services: [],
    snapshots: [],
    jobs,
    audit: [],
    runtime: {},
  } as State;
}
async function setup(t: test.TestContext) {
  let live = false,
    uuids = 0;
  const focus: { id: string; busy: boolean }[] = [];
  const observed: { state?: { busy: { value: boolean } } } = {};
  const host = harness(
    async (path, body, signal) => {
      if (live) return api(path, body, signal);
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state")
        return { ...loaded(), version: 7, appliedVersion: 7, services: [spec] };
      return {};
    },
    undefined,
    {
      api: { APIError, setExpectedSession },
      expose: [
        "busy",
        "state",
        "plan",
        "key",
        "uncertainPlan",
        "executingReceipt",
        "rootReceipt",
        "errorCode",
        "notice",
        "mutations",
        "form",
        "workspace",
        "preview",
        "execute",
        "cancel",
        "refresh",
        "mutationHeld",
        "load",
      ],
      randomUUID: () => {
        uuids++;
        return "original-key";
      },
      onFocus: (id) =>
        focus.push({ id, busy: observed.state?.busy.value ?? false }),
    },
  );
  const view = host.mount("App.vue");
  t.after(() => view.app.unmount());
  await flush();
  await nextTick();
  host.id("nav-forwarding").props.onClick({ preventDefault() {} });
  await nextTick();
  host.id("service-edit-route").props.onClick({ preventDefault() {} });
  await nextTick();
  const actual = view.exposed.value.testState;
  observed.state = actual;
  focus.length = 0;
  live = true;
  return {
    ...actual,
    focus,
    get uuids() {
      return uuids;
    },
  };
}
function transport() {
  const calls: { path: string; init: RequestInit }[] = [];
  let reply: (path: string) => Promise<Response> = () =>
    Promise.resolve(new Response(JSON.stringify(approved)));
  globalThis.fetch = (input, init) => {
    const path = String(input).replace(/^\/api\//, "");
    calls.push({ path, init: init! });
    return reply(path);
  };
  return {
    calls,
    reply(next: typeof reply) {
      reply = next;
    },
  };
}
function request(
  call: ReturnType<typeof transport>["calls"][number],
  path: string,
  body?: string,
) {
  assert.equal(call.path, path);
  assert.equal(call.init.method, body === undefined ? "GET" : "POST");
  assert.equal(call.init.credentials, "same-origin");
  assert.equal(call.init.body, body);
  assert.deepEqual(Object.fromEntries(new Headers(call.init.headers)), {
    ...(body === undefined ? {} : { "content-type": "application/json" }),
    "x-happy-session": "b".repeat(64),
  });
}
const previewBytes =
  '{"name":"route","listen":"127.0.0.1:18080","target":"127.0.0.1:19090","enabled":true,"webSocket":false,"webSocketMaxSeconds":0,"kind":"tcp"}';
const executeBytes =
  '{"planId":"original-plan","key":"original-key","confirm":true}';

for (const action of ["preview", "cancel"] as const)
  for (const phase of ["headers", "body"] as const) {
    test(`actual App ${action} releases busy after ${phase} ignores abort`, async (t) => {
      const time = clock(t),
        h = await setup(t),
        wire = transport(),
        headers = deferred<Response>();
      const stream = nativeBody({ blocked: phase === "body" });
      if (action === "cancel") {
        h.plan.value = plain(approved);
        h.key.value = "original-key";
      }
      wire.reply(() =>
        phase === "headers"
          ? headers.promise
          : Promise.resolve(stream.response),
      );
      const pending = h[action]();
      assert.equal(h.busy.value, true);
      if (phase === "body") await bounded(stream.ready.promise);
      time.move(8000, 8000);
      time.fire();
      try {
        await bounded(pending);
        assert.equal(h.busy.value, false);
        assert.equal(h.errorCode.value, "connection_unknown");
        assert.equal(h.plan.value, null);
        assert.equal(h.key.value, "");
        assert.equal(h.notice.value, "");
        assert.deepEqual(
          h.focus,
          [],
          "unknown cancellation does not announce success/restore success focus",
        );
        assert.equal(wire.calls.length, 1);
        request(
          wire.calls[0]!,
          action,
          action === "preview" ? previewBytes : '{"planId":"original-plan"}',
        );
        assert.equal(time.active, 0);
      } finally {
        headers.resolve(stream.response);
        if (phase === "body" && stream.cancels === 0)
          (await stream.ready.promise).error(Error("test cleanup"));
        await flush();
      }
    });
  }
for (const phase of ["headers", "body"] as const)
  for (const readback of ["exact", "timeout"] as const) {
    test(`actual App execute ${phase} timeout + automatic state ${readback} retains original authority`, async (t) => {
      const time = clock(t),
        h = await setup(t),
        wire = transport();
      await h.preview();
      request(wire.calls[0]!, "preview", previewBytes);
      assert.equal(h.uuids, 1);
      assert.equal(h.key.value, "original-key");
      const headers = deferred<Response>(),
        stateHeaders = deferred<Response>();
      const stream = nativeBody({
        blocked: phase === "body",
        text: JSON.stringify(originalJob),
      });
      wire.reply((path) =>
        path === "execute"
          ? phase === "headers"
            ? headers.promise
            : Promise.resolve(stream.response)
          : readback === "exact"
            ? Promise.resolve(
                new Response(JSON.stringify(loaded([originalJob]))),
              )
            : stateHeaders.promise,
      );
      const pending = h.execute();
      assert.equal(h.uncertainPlan.value, "original-plan");
      assert.equal(h.executingReceipt.value, "original-plan");
      assert.deepEqual(plain(h.rootReceipt.value), {
        planId: "original-plan",
        service: "route",
        digest: "a".repeat(64),
        version: 8,
        operation: "",
        restoreVersion: 0,
        jobId: "",
        jobAt: "",
      });
      request(wire.calls[1]!, "execute", executeBytes);
      await h.execute();
      assert.equal(
        wire.calls.length,
        2,
        "second apply is blocked while pending",
      );
      if (phase === "body") await bounded(stream.ready.promise);
      time.move(8000, 8000);
      time.fire();
      await flush();
      try {
        assert.equal(
          wire.calls.length,
          3,
          "timeout proceeds to one readback, never execute replay",
        );
        request(wire.calls[2]!, "state");
        if (readback === "timeout") {
          assert.equal(h.busy.value, true);
          time.move(8000, 8000);
          time.fire();
        }
        await bounded(pending);
        assert.equal(h.busy.value, false);
        assert.equal(h.executingReceipt.value, "");
        if (readback === "exact") {
          assert.equal(h.uncertainPlan.value, "");
          assert.equal(h.notice.value, "succeeded");
          assert.equal(h.mutationHeld.value, false);
        } else {
          assert.equal(h.uncertainPlan.value, "original-plan");
          assert.equal(h.mutationHeld.value, true);
          assert.equal(h.errorCode.value, "connection_unknown");
          assert.equal(h.notice.value, "");
          await h.execute();
          await h.preview();
          await h.cancel();
          assert.equal(wire.calls.length, 3, "unknown admits no mutation");
          const retained = plain(h.rootReceipt.value);
          for (const patch of [
            { planId: "other" },
            { digest: "d".repeat(64) },
            { version: 7 },
            { service: "other" },
            { operation: "restore" },
            { restoreVersion: 6 },
          ]) {
            wire.reply(() =>
              Promise.resolve(
                new Response(
                  JSON.stringify(loaded([{ ...originalJob, ...patch }])),
                ),
              ),
            );
            await h.refresh();
            assert.equal(
              h.busy.value,
              false,
              "manual refresh does not acquire busy",
            );
            assert.equal(h.uncertainPlan.value, "original-plan");
            assert.deepEqual(plain(h.rootReceipt.value), retained);
          }
          wire.reply(() =>
            Promise.resolve(
              new Response(
                JSON.stringify(loaded([{ ...originalJob, status: "running" }])),
              ),
            ),
          );
          await h.refresh();
          assert.equal(h.uncertainPlan.value, "original-plan");
          assert.equal(h.rootReceipt.value!.jobId, "original-job");
          wire.reply(() =>
            Promise.resolve(
              new Response(
                JSON.stringify(
                  loaded([{ ...originalJob, id: "replaced-job" }]),
                ),
              ),
            ),
          );
          await h.refresh();
          assert.equal(
            h.uncertainPlan.value,
            "original-plan",
            "later status must belong to pinned original job",
          );
          wire.reply(() =>
            Promise.resolve(
              new Response(
                JSON.stringify(
                  loaded([{ ...originalJob, at: "2026-11-13T12:00:01Z" }]),
                ),
              ),
            ),
          );
          await h.refresh();
          assert.equal(
            h.uncertainPlan.value,
            "original-plan",
            "later status must retain original job time",
          );
          wire.reply(() =>
            Promise.resolve(
              new Response(JSON.stringify(loaded([originalJob, originalJob]))),
            ),
          );
          await h.refresh();
          assert.equal(
            h.uncertainPlan.value,
            "original-plan",
            "ambiguous duplicate evidence cannot unlock",
          );
          wire.reply(() =>
            Promise.resolve(
              new Response(JSON.stringify(loaded([originalJob]))),
            ),
          );
          await h.refresh();
          assert.equal(h.uncertainPlan.value, "");
          assert.equal(h.notice.value, "succeeded");
          assert.equal(h.rootReceipt.value, null);
          assert.equal(h.plan.value, null);
          assert.equal(h.key.value, "");
          assert.equal(h.mutationHeld.value, false);
        }
        assert.equal(
          wire.calls.filter((call) => call.path === "execute").length,
          1,
        );
        assert.equal(h.uuids, 1);
        assert.equal(time.active, 0);
      } finally {
        headers.resolve(stream.response);
        stateHeaders.resolve(new Response(JSON.stringify(loaded())));
        if (phase === "body" && stream.cancels === 0)
          (await stream.ready.promise).error(Error("test cleanup"));
        await flush();
      }
    });
  }

test("actual App timed-out manual state cannot publish late receipt or unlock unknown execution", async (t) => {
  const time = clock(t),
    h = await setup(t),
    wire = transport(),
    late = deferred<Response>();
  h.rootReceipt.value = serviceReceipt(approved);
  h.uncertainPlan.value = approved.id;
  wire.reply(() => late.promise);
  const pending = h.refresh();
  assert.equal(h.busy.value, false);
  time.move(8000, 8000);
  time.fire();
  try {
    await bounded(pending);
    assert.equal(h.uncertainPlan.value, approved.id);
    assert.equal(h.mutationHeld.value, true);
    late.resolve(new Response(JSON.stringify(loaded([originalJob]))));
    await flush();
    assert.equal(h.uncertainPlan.value, approved.id);
    assert.equal(h.notice.value, "");
    wire.reply(() =>
      Promise.resolve(
        new Response(
          JSON.stringify(
            loaded([{ ...originalJob, status: "failed", code: "conflict" }]),
          ),
        ),
      ),
    );
    await h.refresh();
    assert.equal(h.uncertainPlan.value, "");
    assert.equal(h.notice.value, "failed");
    assert.equal(h.errorCode.value, "conflict");
    assert.equal(h.mutationHeld.value, false);
    assert.ok(wire.calls.every((call) => call.path === "state"));
  } finally {
    late.resolve(new Response(JSON.stringify(loaded())));
    await flush();
  }
});

for (const reply of ["success", "business-error"] as const)
  test(`actual App late execute ${reply} cannot settle original receipt`, async (t) => {
    const time = clock(t),
      h = await setup(t),
      wire = transport(),
      late = deferred<Response>();
    await h.preview();
    wire.reply((path) =>
      path === "execute"
        ? late.promise
        : Promise.resolve(new Response(JSON.stringify(loaded()))),
    );
    const pending = h.execute();
    time.move(-60_000, 8000);
    late.resolve(
      new Response(
        JSON.stringify(
          reply === "success" ? originalJob : { code: "conflict" },
        ),
        { status: reply === "success" ? 200 : 409 },
      ),
    );
    await bounded(pending);
    assert.equal(h.busy.value, false);
    assert.equal(h.uncertainPlan.value, "original-plan");
    assert.equal(h.rootReceipt.value?.digest, "a".repeat(64));
    assert.equal(h.rootReceipt.value?.version, 8);
    assert.equal(h.errorCode.value, "connection_unknown");
    assert.equal(h.notice.value, "");
    assert.equal(h.mutationHeld.value, true);
    assert.deepEqual(
      wire.calls.map((call) => call.path),
      ["preview", "execute", "state"],
    );
  });
