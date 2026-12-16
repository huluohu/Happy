import test from "node:test";
import assert from "node:assert/strict";
import { flush, harness } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import type { ScheduleList } from "../src/schedule-model.ts";

const schedule = (name: string): ScheduleList => ({
  version: 3,
  status: "ready",
  items: [
    {
      spec: {
        name,
        type: "service_status",
        service: "owned-service",
        enabled: false,
        timing: { mode: "interval", zone: "UTC", everySeconds: 60 },
        until: new Date(Date.now() + 86400000).toISOString(),
      },
      revision: 2,
      condition: "disabled",
    },
  ],
  runs: [],
});

function setup(
  api: (path: string) => Promise<ScheduleList>,
  transaction?: Parameters<typeof harness>[1],
) {
  const host = harness(api, transaction);
  const view = host.mount("ScheduleView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
    state: {
      version: 2,
      identityVersion: 1,
      sessionStamp: "a".repeat(64),
      ownerStamp: "b".repeat(64),
      canManageSchedules: true,
      writeBlocked: false,
      services: [{ name: "owned-service" }],
    },
  });
  const text = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  const button = (label: string) =>
    host.nodes().find((n) => n.type === "button" && n.text === label)!;
  return { host, view, text, button };
}

test("a replacement owner sees neither the cached schedule snapshot nor the previous draft while its read is pending", async (t) => {
  let request = 0;
  const reads: ((value: ScheduleList) => void)[] = [];
  const x = setup(async (path) => {
    assert.equal(path, "schedules");
    if (++request === 1) return schedule("previous-owner");
    return new Promise<ScheduleList>((resolve) => {
      reads.push(resolve);
    });
  });
  t.after(() => x.view.app.unmount());
  await flush();
  assert.match(x.text(), /previous-owner/);
  x.button(messages.en.scheduleSelect).props.onClick();
  await flush();
  assert.equal(x.host.id("schedule-name").value, "previous-owner");

  const late = x.button(messages.en.refresh).props.onClick();
  await flush();
  x.view.props.state = { ...x.view.props.state, ownerStamp: "c".repeat(64) };
  await flush();
  assert.equal(reads.length, 2, "fresh authority requests a fresh snapshot");
  assert.doesNotMatch(x.text(), /previous-owner/);
  assert.equal(x.host.id("schedule-name").value, "");
  assert.equal(x.host.id("schedule-preview").parent?.props.disabled, true);

  reads.shift()!(schedule("obsolete-delayed"));
  await late;
  await flush();
  assert.doesNotMatch(x.text(), /obsolete-delayed/);
  reads.shift()!(schedule("replacement-owner"));
  await flush();
  assert.match(x.text(), /replacement-owner/);
});

test("a queued previous-session read is never dispatched using the replacement session", async (t) => {
  let hold = false;
  let calls = 0;
  const queued: (() => Promise<void>)[] = [];
  const x = setup(
    async (path) => {
      assert.equal(path, "schedules");
      return schedule(++calls === 1 ? "initial-scope" : "new-scope");
    },
    (action, current) => {
      if (!hold) return action();
      return new Promise((resolve, reject) => {
        queued.push(async () => {
          if (current && !current()) resolve(undefined);
          else {
            try {
              resolve(await action());
            } catch (e) {
              reject(e);
            }
          }
        });
      });
    },
  );
  t.after(() => x.view.app.unmount());
  await flush();
  hold = true;
  const first = x.button(messages.en.refresh).props.onClick();
  await flush();
  x.view.props.state = { ...x.view.props.state, sessionStamp: "d".repeat(64) };
  await flush();
  assert.equal(queued.length, 2);
  await queued.shift()!();
  await first;
  assert.equal(calls, 1, "no old read was sent with the latest session");
  await queued.shift()!();
  await flush();
  assert.equal(calls, 2);
  assert.match(x.text(), /new-scope/);
});

test("failed refresh hides the previous task state until a new read succeeds", async (t) => {
  let requests = 0;
  const x = setup(async (path) => {
    assert.equal(path, "schedules");
    if (++requests === 2) throw Error("request_failed");
    const snapshot = schedule("owned-schedule");
    if (requests === 1) {
      snapshot.items[0]!.spec.enabled = true;
      snapshot.items[0]!.condition = "scheduled";
      snapshot.items[0]!.nextAt = "2026-12-17T10:00:00Z";
    }
    return snapshot;
  });
  t.after(() => x.view.app.unmount());
  await flush();
  assert.match(x.text(), /owned-schedule/);
  assert.ok(
    x.host.nodes().some((n) => n.props.datetime === "2026-12-17T10:00:00Z"),
  );
  await x.button(messages.en.refresh).props.onClick();
  await flush();
  assert.ok(x.host.id("schedule-error"));
  assert.doesNotMatch(x.text(), /owned-schedule/);
  assert.equal(x.host.id("schedule-preview").parent?.props.disabled, true);
  assert.ok(!x.text().includes(messages.en.scheduleEmpty));
  x.view.props.active = false;
  await flush();
  x.view.props.active = true;
  await flush();
  assert.match(x.text(), /owned-schedule/);
  assert.ok(x.text().includes(messages.en.schedule_disabled));
  assert.equal(x.host.id("schedule-preview").parent?.props.disabled, false);
  assert.ok(!x.host.nodes().some((n) => n.props.id === "schedule-error"));
  assert.equal(requests, 3);
});
