/* eslint-disable @typescript-eslint/no-explicit-any -- Owned Vue host and synthetic API, not browser/server qualification. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
function setup(options: any = {}) {
  const calls: any[] = [];
  const pending: any[] = [];
  const receipts: string[] = [];
  const recoveries: unknown[] = [];
  let plan: any;
  const host = harness(
    async (path, body) => {
      calls.push({ path, body });
      if (path === "schedules")
        return {
          version: 1,
          status: "ready",
          items: options.items ?? [],
          runs: [],
        };
      if (path === "schedules/preview") {
        if (options.wait) await new Promise((r) => pending.push(r));
        plan = {
          id: "cron-plan",
          version: 1,
          configVersion: 2,
          before: null,
          after: body.spec,
          expires: new Date(Date.now() + 60000).toISOString(),
          ...(options.noNext
            ? {}
            : { nextAt: options.estimates?.[0] ?? "2026-11-19T01:05:00Z" }),
          ...(options.estimates ? { estimatedRuns: options.estimates } : {}),
        };
        if (options.change)
          plan.after = {
            ...plan.after,
            timing: { ...plan.after.timing, expression: "* * * * *" },
          };
        return plan;
      }
      if (path === "schedules/execute") {
        if (options.waitExecute) await new Promise((r) => pending.push(r));
        return {
          id: "receipt",
          planId: plan.id,
          status: "succeeded",
          version: 2,
        };
      }
      if (path === "schedules/cancel") return { cancelled: true };
      throw Error(path);
    },
    options.transaction,
    { components: ["./ApprovalReview.vue"] },
  );
  const view = host.mount("ScheduleView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    onReceipt: (id: string) => receipts.push(id),
    onRecovery: (value: unknown) => recoveries.push(value),
    state: {
      version: 2,
      identityVersion: 1,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      canManageSchedules: options.owner !== false,
      writeBlocked: false,
      services: [{ name: "web" }],
    },
  });
  return { host, view, calls, pending, receipts, recoveries };
}
async function prepare(x: ReturnType<typeof setup>) {
  await flush();
  await set(x.host.id("schedule-name"), "cron-status");
  await set(x.host.id("schedule-service"), "web");
  await set(x.host.id("schedule-mode"), "cron");
  await set(x.host.id("schedule-zone"), "Asia/Shanghai");
  await set(x.host.id("schedule-expression"), " */5  9-17 * * 1-5 ");
}
async function submit(x: ReturnType<typeof setup>) {
  await x.host
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
}
const text = (x: ReturnType<typeof setup>) =>
  x.host
    .nodes()
    .map((n) => n.text)
    .join(" ");
test("mounted cron validates, submits exact timing, shows server nextAt and separately executes original plan", async () => {
  const x = setup();
  try {
    await prepare(x);
    assert.ok(!x.host.nodes().some((n) => n.props.id === "schedule-at"));
    await submit(x);
    assert.deepEqual(
      x.calls.find((c) => c.path === "schedules/preview").body.spec.timing,
      { mode: "cron", zone: "Asia/Shanghai", expression: "*/5 9-17 * * 1-5" },
    );
    assert.ok(text(x).includes("*/5 9-17 * * 1-5"));
    assert.ok(text(x).includes("Asia/Shanghai"));
    assert.ok(text(x).includes(messages.en.scheduleNext));
    const next = x.host
      .nodes()
      .find((n) => n.props.datetime === "2026-11-19T01:05:00Z");
    assert.ok(next);
    assert.match(next.text, /GMT\+8.*Asia\/Shanghai/);
    assert.equal(
      x.calls.filter((c) => c.path === "schedules/execute").length,
      0,
    );
    const button = x.host
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          (n.text === messages.en.execute ||
            n.children.some((c) => c.text === messages.en.execute)),
      )!;
    await button.props.onClick();
    await flush();
    assert.deepEqual(
      JSON.parse(
        JSON.stringify(
          x.calls.find((c) => c.path === "schedules/execute").body,
        ),
      ),
      {
        planId: "cron-plan",
        key: "root-test-key",
        confirm: true,
      },
    );
  } finally {
    x.view.app.unmount();
  }
});
test("mounted list distinguishes fall-back instants in the configured zone, retaining server datetime", async (t) => {
  const oldZone = process.env.TZ;
  process.env.TZ = "UTC";
  t.after(() => {
    if (oldZone === undefined) delete process.env.TZ;
    else process.env.TZ = oldZone;
  });
  const rows = [
    { name: "first-fold", at: "2026-11-01T05:30:00Z", offset: "GMT-4" },
    { name: "second-fold", at: "2026-11-01T06:30:00Z", offset: "GMT-5" },
  ];
  const x = setup({
    items: rows.map(({ name, at }) => ({
      spec: {
        name,
        service: "web",
        type: "service_status",
        enabled: true,
        timing: { mode: "daily", zone: "America/New_York", at: "01:30" },
        until: "2026-11-04T08:00:00Z",
      },
      revision: 1,
      condition: "scheduled",
      nextAt: at,
    })),
  });
  try {
    await flush();
    for (const row of rows) {
      const cell = x.host.nodes().find((n) => n.props.datetime === row.at);
      assert.ok(cell, "server next timestamp is preserved");
      assert.match(cell.text, /1:30/);
      assert.ok(cell.text.includes(row.offset));
      assert.ok(cell.text.includes("America/New_York"));
    }
    assert.deepEqual(
      x.calls.map((c) => c.path),
      ["schedules"],
    );
  } finally {
    x.view.app.unmount();
  }
});

test("mounted no-next explanations reflect existing conditions and do not infer a time", async () => {
  const conditions = [
    {
      condition: "disabled",
      name: "disabled-job",
      reason: messages.en.schedule_disabled,
    },
    {
      condition: "blocked",
      name: "expired-job",
      code: "grant_expired",
      reason: messages.en.scheduleReasonGrantExpired,
    },
    { condition: "scheduled", name: "unreported-job" },
  ] as const;
  const x = setup({
    noNext: true,
    items: conditions.map((row) => ({
      spec: {
        name: row.name,
        service: "web",
        type: "service_status",
        enabled: row.condition !== "disabled",
        timing: { mode: "daily", zone: "America/New_York", at: "01:30" },
        until: "2026-11-04T08:00:00Z",
      },
      revision: 1,
      condition: row.condition,
      ...("code" in row ? { code: row.code } : {}),
    })),
  });
  try {
    await prepare(x);
    const cells = x.host
      .nodes()
      .filter((n) => n.type === "span")
      .map((n) => n.text)
      .filter((value) => value?.startsWith("No next occurrence"));
    assert.equal(cells.length, conditions.length);
    for (const [i, row] of conditions.entries()) {
      assert.equal(
        cells[i],
        "reason" in row
          ? "No next occurrence · " + row.reason
          : "No next occurrence",
      );
    }
    assert.equal(x.host.nodes().filter((n) => n.type === "time").length, 0);
    await submit(x);
    const disabledExplanations = x.host
      .nodes()
      .filter(
        (n) =>
          n.type === "span" &&
          n.text === "No next occurrence · " + messages.en.schedule_disabled,
      );
    assert.equal(
      disabledExplanations.length,
      2,
      "disabled preview states why there is no future occurrence",
    );
    assert.equal(
      x.calls.filter((c) => c.path === "schedules/preview").length,
      1,
    );
    assert.equal(
      x.calls.filter((c) => c.path === "schedules/execute").length,
      0,
    );
  } finally {
    x.view.app.unmount();
  }
});

test("mounted invalid cron focuses associated field and preserves draft without sending preview", async () => {
  const x = setup();
  try {
    await prepare(x);
    await set(x.host.id("schedule-expression"), "@daily");
    await submit(x);
    assert.equal(x.host.focused, "schedule-expression");
    assert.equal(x.host.id("schedule-expression").props["aria-invalid"], true);
    assert.equal(x.host.id("schedule-expression").value, "@daily");
    assert.equal(
      x.calls.filter((c) => c.path === "schedules/preview").length,
      0,
    );
  } finally {
    x.view.app.unmount();
  }
});
test("mounted altered cron preview fails binding and never exposes execute", async () => {
  const x = setup({ change: true });
  try {
    await prepare(x);
    await submit(x);
    assert.ok(!x.host.nodes().some((n) => n.props.id === "schedule-review"));
    assert.equal(
      x.calls.filter((c) => c.path === "schedules/execute").length,
      0,
    );
  } finally {
    x.view.app.unmount();
  }
});
test("mounted stale cron preview cannot return after deactivation", async () => {
  const x = setup({ wait: true });
  try {
    await prepare(x);
    const p = submit(x);
    await flush();
    x.view.props.active = false;
    await flush();
    x.pending[0]();
    await p;
    assert.ok(!x.host.nodes().some((n) => n.props.id === "schedule-review"));
  } finally {
    x.view.app.unmount();
  }
});
test("mounted viewer has no cron editor", async () => {
  const x = setup({ owner: false });
  try {
    await flush();
    assert.ok(!x.host.nodes().some((n) => n.props.id === "schedule-mode"));
  } finally {
    x.view.app.unmount();
  }
});

test("bounded owner review renders server estimates as advisory and does not execute", async () => {
  const estimates = [1, 2, 3].map((i) =>
    new Date(Date.now() + i * 60000).toISOString(),
  );
  const x = setup({ estimates });
  try {
    await prepare(x);
    await set(
      x.host
        .nodes()
        .find((n) => n.type === "input" && n.props.type === "checkbox")!,
      true,
    );
    await submit(x);
    assert.ok(x.host.id("schedule-estimated-runs"));
    for (const dt of estimates)
      assert.equal(
        x.host.nodes().filter((node) => node.props.datetime === dt).length,
        1,
      );
    assert.deepEqual(
      x.calls.map((c) => c.path),
      ["schedules", "schedules/preview"],
    );
  } finally {
    x.view.app.unmount();
  }
});

function confirmSave(x: ReturnType<typeof setup>) {
  const button = x.host
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        (n.text === messages.en.execute ||
          n.children.some((c) => c.text === messages.en.execute)),
    );
  assert.ok(button);
  return button.props.onClick();
}
test("queued schedule confirmation cannot submit or publish recovery after its owner changes", async (t) => {
  let hold = false;
  let release!: () => void;
  const transaction: NonNullable<Parameters<typeof harness>[1]> = (
    action,
    current,
  ) => {
    const run = () => {
      if (current && !current())
        return Promise.reject(new Error("authentication_superseded"));
      return action();
    };
    if (!hold) return run();
    hold = false;
    return new Promise((resolve, reject) => {
      release = () => void run().then(resolve, reject);
    });
  };
  const x = setup({ transaction });
  t.after(() => x.view.app.unmount());
  await prepare(x);
  await submit(x);
  hold = true;
  const confirmation = confirmSave(x);
  await flush();
  const recoveryWhileWaiting = x.recoveries.slice();
  x.view.props.state = { ...x.view.props.state, ownerStamp: "c".repeat(64) };
  await flush();
  release();
  await confirmation;
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "schedules/execute").length, 0);
  assert.deepEqual(recoveryWhileWaiting, []);
  assert.deepEqual(x.recoveries, []);
  assert.deepEqual(x.receipts, []);
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "schedule-review"),
    false,
  );
  // The new owner must be able to preview and explicitly confirm a fresh save.
  await prepare(x);
  await submit(x);
  await confirmSave(x);
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "schedules/execute").length, 1);
  assert.deepEqual(x.receipts, ["cron-plan", ""]);
});
test("already dispatched save keeps its original receipt evidence when authority changes", async (t) => {
  const x = setup({ waitExecute: true });
  t.after(() => x.view.app.unmount());
  await prepare(x);
  await submit(x);
  const confirmation = confirmSave(x);
  await flush();
  assert.deepEqual(x.receipts, ["cron-plan"]);
  x.view.props.state = { ...x.view.props.state, ownerStamp: "d".repeat(64) };
  await flush();
  x.pending.shift()!();
  await confirmation;
  await flush();
  assert.deepEqual(x.receipts, ["cron-plan"]);
  assert.equal(x.recoveries.length, 1);
  assert.equal(x.calls.filter((c) => c.path === "schedules/execute").length, 1);
});

test("cold list keeps other schedules readable when the host lacks one saved zone", async (t) => {
  const zone = "America/Coyhaique";
  // Simulate an older browser timezone database after switching devices.
  t.mock.method(
    Intl,
    "DateTimeFormat",
    new Proxy(Intl.DateTimeFormat, {
      construct(target, args) {
        if (args[1]?.timeZone === zone) throw new RangeError("missing zone");
        return Reflect.construct(target, args);
      },
    }),
  );
  const x = setup({
    items: [zone, "UTC"].map((z, i) => ({
      spec: {
        name: i ? "local-status" : "remote-status",
        service: "web",
        type: "service_status",
        enabled: false,
        timing: { mode: "daily", zone: z, at: "09:00" },
        until: "2026-11-04T08:00:00Z",
      },
      revision: 1,
      condition: "disabled",
    })),
  });
  try {
    await flush();
    const selects = x.host
      .nodes()
      .filter(
        (n) => n.type === "button" && n.text === messages.en.scheduleSelect,
      );
    assert.equal(selects.length, 2);
    await selects[0]!.props.onClick();
    await flush();
    assert.equal(x.host.id("schedule-zone").value, zone);
    await submit(x);
    assert.equal(x.host.focused, "schedule-zone");
    await selects[1]!.props.onClick();
    await flush();
    assert.equal(x.host.id("schedule-zone").value, "UTC");
    assert.deepEqual(
      x.calls.map((c) => c.path),
      ["schedules"],
    );
  } finally {
    x.view.app.unmount();
  }
});

for (const readback of [
  "exact",
  "earlier",
  "replacement",
  "unavailable",
  "edited",
  "owner changed",
] as const) {
  test(
    "restored schedule save adopts only exact durable configuration: " +
      readback,
    async (t) => {
      const spec = {
        name: "saved-check",
        service: "web",
        type: "service_status",
        enabled: true,
        timing: { mode: "daily", zone: "Asia/Shanghai", at: "07:15" },
        until: "2030-01-01T00:00:00Z",
      };
      let checked = false;
      const releaseReceipt = Promise.withResolvers<void>();
      const calls: { path: string; body: unknown }[] = [];
      const host = harness(
        async (path, body) => {
          calls.push({ path, body: structuredClone(body) });
          if (path === "schedules/receipt") {
            if (readback === "edited" || readback === "owner changed")
              await releaseReceipt.promise;
            checked = true;
            return {
              id: "owned-saving",
              planId: "original-review",
              status: "succeeded",
              version: 7,
            };
          }
          if (path !== "schedules") throw Error("unexpected write: " + path);
          if (!checked)
            return { version: 6, status: "ready", items: [], runs: [] };
          if (readback === "unavailable")
            throw Error("owned listing unavailable");
          const revision =
            readback === "earlier" ? 6 : readback === "replacement" ? 8 : 7;
          return {
            version: Math.max(7, revision),
            status: "ready",
            items: [
              {
                spec:
                  readback === "replacement"
                    ? { ...spec, timing: { ...spec.timing, at: "08:30" } }
                    : spec,
                revision,
                instanceId: "f".repeat(48),
                condition: "scheduled",
              },
            ],
            runs: [],
          };
        },
        undefined,
        { components: ["./ApprovalReview.vue"] },
      );
      const view = host.mount("ScheduleView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        state: {
          version: 2,
          identityVersion: 1,
          sessionStamp: "a".repeat(64),
          ownerStamp: "b".repeat(64),
          canManageSchedules: true,
          writeBlocked: false,
          services: [{ name: "web" }],
        },
        recovery: {
          plan: {
            id: "original-review",
            version: 6,
            configVersion: 2,
            before: null,
            after: spec,
            expires: "2099-01-01T00:00:00Z",
          },
          key: "original-key",
        },
      });
      t.after(() => view.app.unmount());
      await flush();
      assert.equal(host.id("schedule-name").value, "");
      const check = host.id("schedule-receipt").props.onClick();
      if (readback === "edited" || readback === "owner changed") {
        await flush();
        if (readback === "edited") {
          await set(host.id("schedule-name"), "other-draft");
        } else {
          view.props.state = {
            ...view.props.state,
            ownerStamp: "c".repeat(64),
          };
          await flush();
        }
        releaseReceipt.resolve();
      }
      await check;
      await flush();
      if (readback === "owner changed") {
        assert.equal(host.id("schedule-name").value, "");
        assert.ok(
          !host
            .nodes()
            .some((n) => n.text?.includes("Schedule configuration saved.")),
        );
        assert.deepEqual(
          calls.map((c) => c.path),
          ["schedules", "schedules/receipt", "schedules"],
        );
        return;
      }
      assert.deepEqual(calls, [
        { path: "schedules", body: undefined },
        {
          path: "schedules/receipt",
          body: { planId: "original-review", key: "original-key" },
        },
        { path: "schedules", body: undefined },
      ]);
      if (readback === "exact") {
        assert.equal(host.id("schedule-name").value, spec.name);
        assert.equal(host.id("schedule-name").props.readonly, true);
        assert.equal(host.id("schedule-service").value, spec.service);
        assert.equal(host.id("schedule-at").value, spec.timing.at);
        assert.ok(
          host.nodes().some((n) => n.text === messages.en.scheduleNoRuns),
        );
      } else {
        assert.equal(
          host.id("schedule-name").value,
          readback === "edited" ? "other-draft" : "",
        );
        assert.equal(host.id("schedule-name").props.readonly, false);
      }
      assert.ok(!host.nodes().some((n) => n.props.id === "schedule-receipt"));
      assert.ok(
        host
          .nodes()
          .some(
            (n) =>
              n.text ===
              "Schedule configuration saved. This receipt does not show that the task ran.",
          ),
      );
    },
  );
}

for (const boundary of [
  "identityVersion",
  "sessionStamp",
  "ownerStamp",
] as const) {
  test(
    "a held schedule recovery button cannot use a replacement " + boundary,
    async (t) => {
      const calls: { path: string; body: unknown }[] = [];
      const spec = {
        name: "owner-check",
        service: "web",
        type: "service_status",
        enabled: false,
        timing: { mode: "interval", zone: "UTC", everySeconds: 60 },
        until: "2030-01-01T00:00:00Z",
      };
      const host = harness(
        async (path, body) => {
          calls.push({ path, body: structuredClone(body) });
          if (path === "schedules")
            return {
              version: 7,
              status: "ready",
              items: [{ spec, revision: 7, condition: "disabled" }],
              runs: [],
            };
          if (path === "schedules/receipt")
            return {
              id: "stored",
              planId: "reviewed",
              status: "succeeded",
              version: 7,
            };
          throw Error("unexpected request: " + path);
        },
        undefined,
        { components: ["./ApprovalReview.vue"] },
      );
      const state = {
        version: 2,
        identityVersion: 1,
        sessionStamp: "a".repeat(64),
        ownerStamp: "b".repeat(64),
        canManageSchedules: true,
        writeBlocked: false,
        services: [{ name: "web" }],
      };
      const recovery = {
        plan: {
          id: "reviewed",
          version: 6,
          configVersion: 2,
          before: null,
          after: spec,
          expires: "2099-01-01T00:00:00Z",
        },
        key: "reviewed-key",
      };
      const mounted = (state: Record<string, unknown>, recovery: unknown) =>
        host.mount("ScheduleView.vue", {
          locale: "en",
          active: true,
          blocked: false,
          state,
          recovery,
        });
      const view = mounted(state, recovery);
      t.after(() => view.app.unmount());
      await flush();
      const old = host.id("schedule-receipt").props.onClick;
      view.props.state = {
        ...state,
        [boundary]: boundary === "identityVersion" ? 2 : "c".repeat(64),
      };
      await flush();
      await old();
      await flush();
      assert.equal(
        calls.filter((c) => c.path === "schedules/receipt").length,
        0,
      );
      if (boundary === "identityVersion") {
        await host.id("schedule-receipt").props.onClick();
        await flush();
        assert.deepEqual(
          calls.filter((c) => c.path === "schedules/receipt"),
          [
            {
              path: "schedules/receipt",
              body: { planId: "reviewed", key: "reviewed-key" },
            },
          ],
        );
        assert.equal(host.id("schedule-name").value, spec.name);
      } else {
        assert.equal(host.id("schedule-receipt").props.disabled, true);
        const fresh = mounted(view.props.state, null);
        t.after(() => fresh.app.unmount());
        await flush();
        assert.ok(host.nodes().some((n) => n.text?.includes(spec.name)));
        assert.ok(!host.nodes().some((n) => n.props.id === "schedule-receipt"));
        assert.ok(calls.every((c) => c.path === "schedules"));
      }
    },
  );
}
