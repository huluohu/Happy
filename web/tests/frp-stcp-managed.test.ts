import assert from "node:assert/strict";
import test, { type TestContext } from "node:test";
import { click, flush, harness } from "./auth-static-harness.ts";

const owner = "a".repeat(64),
  session = "b".repeat(64);
const approved = {
  service: "service-A",
  otherService: "service-B",
  digest: "d".repeat(64),
  version: 1,
  port: 18443,
};
const token = "P".repeat(26);

function setup(
  t: TestContext,
  status: string,
  origin = "https://127.0.0.1:8443",
  service = approved.service,
  override: Partial<
    Record<"GET" | "preview" | "receipt", Record<string, unknown>>
  > = {},
) {
  const calls: RequestInit[] = [];
  const h = harness(
    async () => {
      throw Error("unexpected generic API");
    },
    undefined,
    {
      origin,
      api: { managementHeaders: () => ({ "X-Happy-Session": session }) },
      globals: {
        AbortSignal,
        fetch: async (path: string, r: RequestInit) => {
          assert.equal(path, "/api/frp-peer/managed-stcp");
          assert.equal(r.redirect, "error");
          assert.equal(
            (r.headers as Record<string, string>)["X-Happy-Owner"],
            owner,
          );
          calls.push(r);
          const body = JSON.parse(String(r.body ?? "{}"));
          const value =
            r.method === "GET"
              ? { ...approved, status }
              : body.confirm
                ? { ...approved, status: "retired", version: 2 }
                : { ...approved, status: "preview", preview: token, service };
          const phase =
            r.method === "GET" ? "GET" : body.confirm ? "receipt" : "preview";
          return {
            ok: true,
            json: async () => ({ ...value, ...override[phase] }),
          };
        },
      },
    },
  );
  const mounted = h.mount("FRPManagedSTCPPanel.vue", {
    locale: "en",
    owner,
    session,
  });
  t.after(() => mounted.app.unmount());
  const has = (id: string) => h.nodes().some((n) => n.props.id === id);
  return { h, calls, has, props: mounted.props };
}

test("a bound listener only allows the approved target after a separate review", async (t) => {
  const { h, calls, has } = setup(t, "bound");
  await flush();
  assert.equal(calls.length, 1);
  assert.equal(has("stcp-confirm"), false);
  await click(h.id("stcp-review"));
  assert.equal(has("stcp-confirm"), true);
  assert.deepEqual(JSON.parse(String(calls[1]?.body)), { action: "retire" });
  await click(h.id("stcp-confirm"));
  assert.deepEqual(JSON.parse(String(calls[2]?.body)), {
    action: "retire",
    confirm: true,
    preview: token,
  });
  assert.equal(has("stcp-confirm"), false);
  assert.equal(has("stcp-review"), false);
  assert.equal(has("stcp-result"), true);
});
test("not an approved native listener: no controls and no mutation", async (t) => {
  const { calls, has } = setup(t, "bound", "https://management.test");
  await flush();
  assert.equal(calls.length, 0);
  assert.equal(has("stcp-review"), false);
});
test("a different returned target cannot be confirmed", async (t) => {
  const { h, has, calls } = setup(t, "bound", undefined, "service-B");
  await flush();
  await click(h.id("stcp-review"));
  assert.equal(has("stcp-confirm"), false);
  assert.equal(calls.length, 2);
});
test("hiding or replacing a session drops the prior confirmation", async (t) => {
  const { h, calls, has, props } = setup(t, "bound");
  await flush();
  await click(h.id("stcp-review"));
  h.setVisibility("hidden");
  h.setVisibility("visible");
  await flush();
  assert.equal(has("stcp-confirm"), false);
  await click(h.id("stcp-review"));
  props.session = "c".repeat(64);
  await flush();
  assert.equal(has("stcp-confirm"), false);
  assert.equal(
    calls.filter((r) => r.body && JSON.parse(String(r.body)).confirm).length,
    0,
  );
});
for (const [status, action] of [
  ["new", "enroll"],
  ["enrolled", "start"],
  ["resume", "start"],
  ["recorded", ""],
  ["unconfirmed", ""],
  ["stopped", ""],
]) {
  test("only the reviewed next action for " + status, async (t) => {
    const { h, has, calls } = setup(t, status!);
    await flush();
    assert.equal(has("stcp-review"), !!action);
    if (action) {
      await click(h.id("stcp-review"));
      assert.deepEqual(JSON.parse(String(calls[1]?.body)), { action });
      await click(h.id("stcp-cancel"));
      assert.equal(calls.length, 2);
    } else assert.equal(calls.length, 1);
  });
}

test("owner can compare the approved pair and exact config after restart, without contacting either proxy", async (t) => {
  const { h, calls, props } = setup(t, "resume");
  const { locales } = await import("../src/preferences.ts");
  for (const locale of locales) {
    props.locale = locale;
    await flush();
    assert.equal(h.id("stcp-target").text, approved.service);
    assert.equal(h.id("stcp-other").text, approved.otherService);
    assert.equal(h.id("stcp-digest").text, approved.digest);
  }
  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.method, "GET");
});
for (const [phase, change] of [
  ["GET", { otherService: approved.service }],
  ["GET", { digest: null }],
  ["preview", { otherService: "another-service" }],
  ["preview", { digest: "e".repeat(64) }],
  ["receipt", { otherService: "another-service" }],
  ["receipt", { digest: "e".repeat(64) }],
] as const) {
  test(
    phase +
      ": no confirmation or success with a changed " +
      Object.keys(change)[0],
    async (t) => {
      const { h, calls, has } = setup(t, "bound", undefined, undefined, {
        [phase]: change,
      });
      await flush();
      if (phase !== "GET") await click(h.id("stcp-review"));
      if (phase === "receipt") await click(h.id("stcp-confirm"));
      assert.equal(has("stcp-confirm"), false);
      assert.equal(has("stcp-review"), false);
      if (phase !== "GET")
        assert.match(h.id("stcp-result").text ?? "", /unconfirmed/i);
      assert.equal(
        calls.length,
        phase === "GET" ? 1 : phase === "preview" ? 2 : 3,
      );
    },
  );
}

for (const [status, receipt, version, more] of [
  ["new", "enrolled", 1, true],
  ["enrolled", "bound", 1, true],
  ["resume", "bound", 2, false],
] as const) {
  test(
    status + ": an exact review and receipt preserve the pair scope",
    async (t) => {
      const { h, calls, has } = setup(t, status, undefined, undefined, {
        GET: { version },
        preview: { version },
        receipt: { status: receipt, version },
      });
      await flush();
      await click(h.id("stcp-review"));
      await click(h.id("stcp-confirm"));
      assert.equal(calls.length, 3);
      assert.equal(has("stcp-review"), more);
      assert.equal(h.id("stcp-target").text, approved.service);
      assert.equal(h.id("stcp-other").text, approved.otherService);
      assert.equal(h.id("stcp-digest").text, approved.digest);
      if (status === "resume")
        assert.match(h.id("stcp-result").text ?? "", /recorded/i);
    },
  );
}
