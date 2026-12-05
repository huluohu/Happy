/* eslint-disable @typescript-eslint/no-explicit-any -- Controlled actual App harness and explicitly mutated public wire. */
import test from "node:test";
import assert from "node:assert/strict";
import { wire } from "./schema36-wire.ts";
import { harness, flush } from "./auth-static-harness.ts";
import { assertMCPStateBoundary } from "../src/mcp-model.ts";
import { assertCloudflareDNSStateBoundary } from "../src/cloudflare-dns-model.ts";

test("independent36 rejects malformed retained snapshot and CF version without dropping history", () => {
  const s = wire("owner");
  const snapshot = structuredClone(s);
  snapshot.snapshots[0].services = [structuredClone(s.services[0])];
  assert.doesNotThrow(() => assertCloudflareDNSStateBoundary(snapshot));
  (snapshot.snapshots[0].services[0] as any).cloudflareDNS.recordId = "invalid";
  assert.throws(() => assertCloudflareDNSStateBoundary(snapshot));
  const future = structuredClone(s);
  future.jobs.find((j) => j.operation === "ddns.cloudflare_update")!.version =
    s.version + 1;
  assert.throws(() => assertMCPStateBoundary(future));
  assert.deepEqual(wire("owner"), s);
});
test("independent36 each alias failure fences prior owner and valid viewer re-read never upgrades", async (t) => {
  let current: any = wire("owner");
  const calls: string[] = [];
  const h = harness(
    async (path) => {
      calls.push(path);
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(current);
      throw Error("unexpected write");
    },
    undefined,
    { expose: ["state", "refresh", "stateReadStatus", "centralModuleContext"] },
  );
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  for (const alias of [
    "autoDNS",
    "AutoDNS",
    "privateAuto",
    "privateAutoDNS",
    "PrivateAutoDNS",
  ]) {
    current = wire("owner");
    await r.refresh();
    await flush();
    assert.equal(r.centralModuleContext("ddns").allowed, true);
    const before = JSON.stringify(r.state.value.jobs);
    current = { ...current, [alias]: null };
    await r.refresh();
    await flush();
    assert.equal(r.stateReadStatus.value, "failed");
    assert.equal(r.centralModuleContext("ddns").current, false);
    assert.equal(Object.hasOwn(r.state.value, alias), false);
    assert.equal(JSON.stringify(r.state.value.jobs), before);
    current = wire("viewer");
    await r.refresh();
    await flush();
    assert.equal(r.stateReadStatus.value, "current");
    assert.equal(r.centralModuleContext("ddns").allowed, false);
    assert.deepEqual(r.state.value.jobs, current.jobs);
  }
  assert.equal(
    calls.every((p) => p === "state" || p === "auth/mode"),
    true,
  );
});
