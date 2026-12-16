import assert from "node:assert/strict";
import test from "node:test";
import { messages } from "../src/locales.ts";
import { click, flush, harness } from "./auth-static-harness.ts";

const service = (name: string) => ({
  name,
  kind: "ddns",
  enabled: true,
  ddns: {
    provider: "fixture-v1",
    endpoint: "127.0.0.1:16674",
    domain: name + ".owned.test",
    ipv4: "192.0.2.25",
    ipv6: "",
    ttl: 300,
  },
});
const job = (name: string, id: string, plan: string, digest: string) => ({
  id: id.repeat(48),
  planId: plan.repeat(48),
  digest: digest.repeat(64),
  operation: "ddns.fixture_sync",
  service: name,
  status: "unknown",
  code: "ddns_receipt_unknown",
  version: 6,
  at: "2026-11-01T00:00:00Z",
});
const a = job("alpha", "a", "c", "e");
const b = job("beta", "b", "d", "f");
const state = (jobs: (typeof a)[]) => ({
  schema: 35,
  version: 6,
  appliedVersion: 6,
  identityVersion: 1,
  sessionStamp: "1".repeat(64),
  ownerStamp: "2".repeat(64),
  canWrite: true,
  canManageAccounts: true,
  writeBlocked: false,
  services: [service("alpha"), service("beta")],
  jobs,
});

test("an exact durable DDNS fixture receipt updates only the verified job while the state list remains stale", async (t) => {
  const calls: string[] = [];
  let answer = { ...a, status: "succeeded", code: "" };
  let refreshes = 0;
  let live = state([a, b]);
  const h = harness(async (path, body) => {
    assert.equal(
      path,
      "ddns/verify-fixture",
      "no DDNS write or retry is allowed",
    );
    assert.deepEqual(Object.keys(body), ["jobId"]);
    calls.push(body.jobId);
    return answer;
  });
  const view = h.mount("DDNSView.vue", {
    state: live,
    locale: "en",
    blocked: false,
    currentState: () => live,
    onRefresh: () => refreshes++,
  });
  t.after(() => view.app.unmount());
  const verify = (id: string) =>
    h
      .nodes()
      .find(
        (n) =>
          n.props["data-observation-id"] === id &&
          n.children.some((k) => k.type === "button"),
      )
      ?.children.find((k) => k.type === "button");
  const history = (id: string) =>
    h
      .nodes()
      .find(
        (n) =>
          n.props["data-observation-id"] === id &&
          !n.children.some((k) => k.type === "button"),
      );
  const fieldset = () => h.nodes().find((n) => n.type === "fieldset");
  const includes = (id: string, value: string) => {
    const row = history(id);
    return h.nodes().some((n) => row?.contains(n) && n.text?.includes(value));
  };
  await flush();
  const staleA = verify(a.id);
  assert.ok(staleA);
  assert.ok(verify(b.id));
  await click(staleA);
  assert.ok(!verify(a.id), "proved A must not stay under unresolved jobs");
  assert.ok(verify(b.id), "independent B still requires evidence");
  assert.ok(includes(a.id, messages.en.succeeded));
  assert.equal(
    fieldset()?.props.disabled,
    true,
    "unresolved B must keep the DDNS gate",
  );
  // Refresh failed to obtain a newer server state and delivered the stale list.
  live = state([{ ...a }, { ...b }]);
  view.props.state = live;
  await flush();
  await staleA.props.onClick();
  assert.deepEqual(calls, [a.id], "old control must not repeat verification");
  for (const candidate of [
    { ...b, status: "unknown" },
    { ...b, status: "succeeded", service: a.service },
    { ...b, status: "succeeded", version: b.version + 1 },
    { ...b, status: "succeeded", digest: a.digest },
    { ...b, status: "succeeded", planId: a.planId },
    { ...b, status: "succeeded", id: a.id },
    { ...b, status: "succeeded", operation: "stun.binding" },
  ]) {
    answer = candidate;
    await click(verify(b.id)!);
    assert.ok(verify(b.id));
    assert.equal(fieldset()?.props.disabled, true);
  }
  answer = { ...b, status: "failed", code: "ddns_fixture_rejected" };
  view.props.blocked = true;
  await flush();
  await click(verify(b.id)!);
  assert.ok(!verify(b.id));
  assert.ok(includes(b.id, messages.en.failed));
  assert.equal(
    fieldset()?.props.disabled,
    true,
    "one module receipt cannot release the existing global block",
  );
  view.props.blocked = false;
  await flush();
  assert.equal(fieldset()?.props.disabled, false);
  live = { ...live, writeBlocked: true };
  view.props.state = live;
  await flush();
  assert.equal(
    fieldset()?.props.disabled,
    true,
    "the persistent write fence is never released",
  );
  assert.deepEqual(calls, [a.id, ...Array(8).fill(b.id)]);
  assert.ok(refreshes >= 2);
});

test("a delayed DDNS receipt cannot settle a different login or a newer loaded configuration", async (t) => {
  let live = state([a]);
  let finish: (reply: typeof a) => void = () => {};
  const calls: string[] = [];
  const h = harness(async (path, body) => {
    assert.equal(path, "ddns/verify-fixture");
    calls.push(body.jobId);
    return new Promise<typeof a>((resolve) => {
      finish = resolve;
    });
  });
  const view = h.mount("DDNSView.vue", {
    state: live,
    locale: "en",
    blocked: false,
    currentState: () => live,
  });
  t.after(() => view.app.unmount());
  const verify = () =>
    h
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.ddnsVerify)!;
  const text = () =>
    h
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  await flush();
  for (const change of [
    { ownerStamp: "3".repeat(64) },
    { version: 7, appliedVersion: 7 },
  ]) {
    const initial = verify();
    const stale = initial.props.onClick;
    const reading = click(initial);
    await flush();
    live = { ...live, ...change };
    view.props.state = live;
    await flush();
    finish({ ...a, status: "succeeded", code: "" });
    await reading;
    assert.ok(verify(), "the loaded unresolved job must remain visible");
    assert.ok(
      !text().includes(messages.en.succeeded),
      "no result from the retired scope",
    );
    await stale();
  }
  assert.deepEqual(calls, [a.id, a.id]);
});
