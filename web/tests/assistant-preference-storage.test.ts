// Actual App and stateful storage adapter; no browser multi-process CAS claim.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";
const state = JSON.parse(
  readFileSync(
    new URL("./fixtures/terminal-native-cli-https-wire.json", import.meta.url),
    "utf8",
  ),
).stateBefore;
async function setup(t: test.TestContext) {
  const values = new Map<string, string>();
  let unreadable = false,
    writes = 0;
  const h = harness(
    async (path) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(state);
      throw new APIError("not_found");
    },
    undefined,
    {
      expose: [
        "prefs",
        "query",
        "ask",
        "assistantOpen",
        "assistantPreference",
        "assistantPreferenceNotice",
        "confirmAssistantPreference",
      ],
      globals: {
        localStorage: {
          getItem: (k: string) => {
            if (unreadable) throw Error("unreadable");
            return values.get(k) ?? null;
          },
          setItem: (k: string, v: string) => {
            writes++;
            values.set(k, v);
          },
        },
      },
    },
  );
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  await flush();
  const r = v.exposed.value.testState;
  r.prefs.locale = "en";
  r.assistantOpen.value = true;
  await flush();
  return {
    r,
    values,
    writes: () => writes,
    unreadable: () => {
      unreadable = true;
    },
    preview: async () => {
      r.query.value = "Set assistant name to 墨麟";
      await r.ask();
      await flush();
    },
  };
}
test("external preference changed before preview is not silently adopted as an unshown baseline", async (t) => {
  const x = await setup(t);
  const external = JSON.stringify({ ...x.r.prefs, theme: "cangqiu" });
  x.values.set("happy.preferences", external);
  const n = x.writes();
  await x.preview();
  assert.equal(x.r.assistantPreference.value, null);
  assert.equal(x.r.assistantPreferenceNotice.value, "storageChanged");
  assert.equal(x.values.get("happy.preferences"), external);
  assert.equal(x.writes(), n);
});
test("unreadable storage at confirmation is not null and refuses application", async (t) => {
  const x = await setup(t);
  await x.preview();
  const n = x.writes();
  x.unreadable();
  await x.r.confirmAssistantPreference();
  await flush();
  assert.equal(x.r.prefs.name, "");
  assert.equal(x.r.assistantPreferenceNotice.value, "storageUnreadable");
  assert.equal(x.writes(), n);
});
test("external write between confirmation and existing persistence watcher is preserved with truthful page-only result", async (t) => {
  const x = await setup(t);
  await x.preview();
  const n = x.writes();
  const promise = x.r.confirmAssistantPreference();
  const external = JSON.stringify({
    ...x.r.prefs,
    theme: "cangqiu",
    name: "other-tab",
  });
  x.values.set("happy.preferences", external);
  await promise;
  await flush();
  assert.equal(x.r.prefs.name, "墨麟");
  assert.equal(x.r.assistantPreferenceNotice.value, "unsaved");
  assert.equal(x.values.get("happy.preferences"), external);
  assert.equal(x.writes(), n);
});
