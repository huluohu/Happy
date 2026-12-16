import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click } from "./auth-static-harness.ts";
import { assistantEventText } from "../src/assistant-event-locales.ts";
import type { Locale } from "../src/preferences.ts";
const job = {
  id: "a".repeat(48),
  at: "2026-11-18T08:00:00Z",
  service: "alpha",
  status: "unknown",
  operation: "SECRET",
  actor: "SECRET",
  digest: "SECRET",
  code: "SECRET",
};
for (const locale of Object.keys(assistantEventText) as Locale[])
  test(`safe passive event projection ${locale}`, async (t) => {
    const calls: string[] = [];
    const h = harness(async () => {
      throw new Error("no HTTP allowed");
    });
    const v = h.mount("AssistantEvents.vue", {
      locale,
      active: true,
      sessionKey: "owner.1",
      readStatus: "current",
      jobs: [job],
      onInspect: (id: string) => calls.push(id),
    });
    t.after(() => v.app.unmount());
    await flush();
    const all = h
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
    assert.ok(!all.includes("SECRET"));
    assert.ok(all.includes(assistantEventText[locale].unknown));
    assert.ok(all.includes(job.at));
    assert.ok(
      !h
        .nodes()
        .some(
          (n) =>
            n.props["aria-live"] ||
            n.props.role === "alert" ||
            n.props.role === "status",
        ),
    );
    const buttons = h.nodes().filter((n) => n.type === "button");
    assert.equal(buttons.length, 1);
    assert.equal(buttons[0].props.type, "button");
    await click(buttons[0]);
    assert.deepEqual(calls, [job.id]);
    v.props.jobs = [{ ...job }];
    await flush();
    assert.equal(h.nodes().filter((n) => n.type === "button").length, 1);
    assert.deepEqual(calls, [job.id]);
  });
test("session boundary blocks stale props and saved click; same-session reopen recovers snapshot", async (t) => {
  const calls: string[] = [];
  const h = harness(async () => {
    throw new Error("no HTTP");
  });
  const v = h.mount("AssistantEvents.vue", {
    locale: "en",
    active: true,
    sessionKey: "owner.1",
    readStatus: "current",
    jobs: [job],
    onInspect: (id: string) => calls.push(id),
  });
  t.after(() => v.app.unmount());
  await flush();
  const old = h.nodes().find((n) => n.type === "button")!;
  v.props.active = false;
  await flush();
  await click(old);
  assert.deepEqual(calls, []);
  assert.equal(h.nodes().filter((n) => n.type === "button").length, 0);
  v.props.active = true;
  await flush();
  assert.equal(h.nodes().filter((n) => n.type === "button").length, 1);
  v.props.sessionKey = "owner.2";
  await flush();
  assert.equal(h.nodes().filter((n) => n.type === "button").length, 0);
  await click(old);
  assert.deepEqual(calls, []);
  v.props.locale = "fr";
  await flush();
  assert.equal(h.nodes().filter((n) => n.type === "button").length, 0);
  v.props.jobs = [{ ...job, id: "b".repeat(48) }];
  await flush();
  assert.equal(h.nodes().filter((n) => n.type === "button").length, 1);
});
test("reading and failure hide old snapshot and never signal current success", async (t) => {
  const h = harness(async () => {
    throw new Error("no HTTP");
  });
  const v = h.mount("AssistantEvents.vue", {
    locale: "en",
    active: true,
    sessionKey: "owner.1",
    readStatus: "current",
    jobs: [job],
  });
  t.after(() => v.app.unmount());
  await flush();
  for (const status of ["reading", "failed", "idle"]) {
    v.props.readStatus = status;
    await flush();
    assert.equal(h.nodes().filter((n) => n.type === "button").length, 0);
  }
  v.props.readStatus = "current";
  await flush();
  assert.equal(h.nodes().filter((n) => n.type === "button").length, 1);
});

test("reopening across a session change distinguishes unverified jobs from an empty read", async (t) => {
  const h = harness(async () =>
    assert.fail("passive events cannot make a request"),
  );
  const v = h.mount("AssistantEvents.vue", {
    locale: "en",
    active: true,
    sessionKey: "owner.1",
    readStatus: "current",
    jobs: [job],
  });
  t.after(() => v.app.unmount());
  const visible = () =>
    h
      .nodes()
      .map((n) => n.text)
      .join(" ");
  await flush();
  assert.equal(h.nodes().filter((n) => n.type === "button").length, 1);
  v.props.active = false;
  v.props.sessionKey = "owner.2";
  await flush();
  v.props.active = true;
  await flush();
  assert.ok(visible().includes(assistantEventText.en.idle));
  assert.ok(!visible().includes(assistantEventText.en.empty));
  assert.equal(h.nodes().filter((n) => n.type === "button").length, 0);
  v.props.readStatus = "failed";
  await flush();
  assert.ok(visible().includes(assistantEventText.en.failed));
  assert.ok(!visible().includes(assistantEventText.en.empty));
  v.props.jobs = [];
  v.props.readStatus = "current";
  await flush();
  assert.ok(visible().includes(assistantEventText.en.empty));
  assert.ok(!visible().includes(assistantEventText.en.idle));
});
