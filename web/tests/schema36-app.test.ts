/* eslint-disable @typescript-eslint/no-explicit-any -- Actual compiled App with synthetic captured public state; no browser or native execution. */
import test from "node:test";
import assert from "node:assert/strict";
import { wire, hashes } from "./schema36-wire.ts";
import { harness, flush } from "./auth-static-harness.ts";
for (const role of Object.keys(hashes) as (keyof typeof hashes)[])
  test(`actual App adopts real36 ${role} without granting extra authority`, async (t) => {
    const s = wire(role);
    const h = harness(
      async (path) => {
        if (path === "auth/mode") return { kind: "local-account" };
        if (path === "state") return structuredClone(s);
        throw Error("unexpected endpoint");
      },
      undefined,
      {
        expose: [
          "state",
          "stateReadStatus",
          "installedManagementSchema",
          "centralModuleContext",
          "publishState",
          "refresh",
          "authenticated",
        ],
      },
    );
    const m = h.mount("App.vue");
    t.after(() => m.app.unmount());
    await flush();
    const r = m.exposed.value.testState;
    assert.equal(r.state.value.schema, 36);
    assert.equal(r.stateReadStatus.value, "current");
    assert.equal(r.installedManagementSchema(), true);
    assert.equal(r.centralModuleContext("ddns").allowed, role === "owner");
    assert.deepEqual(r.state.value.jobs, s.jobs);
  });
test("actual App rejects each private auto alias before adoption and failed refresh disables old authority", async (t) => {
  let state: any = wire("owner");
  const h = harness(
    async (path) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(state);
      throw Error("unexpected endpoint");
    },
    undefined,
    {
      expose: [
        "state",
        "stateReadStatus",
        "publishState",
        "refresh",
        "centralModuleContext",
      ],
    },
  );
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  assert.equal(r.state.value.schema, 36);
  for (const key of [
    "autoDNS",
    "AutoDNS",
    "privateAuto",
    "privateAutoDNS",
    "PrivateAutoDNS",
  ]) {
    assert.throws(() =>
      r.publishState({ ...state, [key]: { private: "synthetic" } }),
    );
    assert.equal(Object.hasOwn(r.state.value, key), false);
  }
  state = { ...state, autoDNS: { private: "synthetic" } };
  await r.refresh();
  await flush();
  assert.equal(r.stateReadStatus.value, "failed");
  assert.equal(r.centralModuleContext("ddns").current, false);
  assert.equal(Object.hasOwn(r.state.value, "autoDNS"), false);
});
