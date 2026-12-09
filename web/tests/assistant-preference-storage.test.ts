// Actual App and stateful storage adapter; no browser multi-process CAS claim.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click } from "./auth-static-harness.ts";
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
    h,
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

test("saved theme offers one explicit inverse; decline and stale storage do not write", async (t) => {
  const x = await setup(t);
  const original = x.r.prefs.theme;
  x.r.query.value = "Set theme to molin";
  await x.r.ask();
  await flush();
  await click(x.h.id("assistant-preference-confirm"));
  await flush();
  assert.equal(x.r.prefs.theme, "molin");
  const stored = x.values.get("happy.preferences");
  const settledWrites = x.writes();
  assert.equal(JSON.parse(stored!).theme, "molin");
  const result = x.h.id("assistant-theme-change");
  assert.equal(result.props["data-from"], original);
  assert.equal(result.props["data-to"], "molin");

  await click(x.h.id("assistant-theme-reverse"));
  await flush();
  assert.equal(x.r.assistantPreference.value.before.theme, "molin");
  assert.equal(x.r.assistantPreference.value.after.theme, original);
  assert.equal(x.writes(), settledWrites);
  await click(x.h.id("assistant-preference-cancel"));
  await flush();
  assert.equal(x.writes(), settledWrites);
  assert.equal(x.values.get("happy.preferences"), stored);

  await click(x.h.id("assistant-theme-reverse"));
  await flush();
  const foreign = JSON.stringify({ ...x.r.prefs, name: "other-tab" });
  x.values.set("happy.preferences", foreign);
  await click(x.h.id("assistant-preference-confirm"));
  await flush();
  assert.equal(x.r.prefs.theme, "molin");
  assert.equal(x.writes(), settledWrites);
  assert.equal(x.values.get("happy.preferences"), foreign);
  assert.equal(x.r.assistantPreferenceNotice.value, "storageChanged");
  assert.ok(!x.h.nodes().some((n) => n.props.id === "assistant-theme-reverse"));
});
test("confirmed local theme reversal restores only the exact previous theme and is one-step", async (t) => {
  const x = await setup(t);
  const before = { ...x.r.prefs };
  x.r.query.value = "Set theme to molin";
  await x.r.ask();
  await flush();
  await click(x.h.id("assistant-preference-confirm"));
  await flush();
  await click(x.h.id("assistant-theme-reverse"));
  await flush();
  await click(x.h.id("assistant-preference-confirm"));
  await flush();
  assert.deepEqual(JSON.parse(x.values.get("happy.preferences")!), before);
  assert.deepEqual({ ...x.r.prefs }, before);
  assert.ok(x.h.id("assistant-theme-change"));
  assert.ok(!x.h.nodes().some((n) => n.props.id === "assistant-theme-reverse"));
  x.r.assistantOpen.value = false;
  await flush();
  x.r.assistantOpen.value = true;
  await flush();
  assert.ok(!x.h.nodes().some((n) => n.props.id === "assistant-theme-change"));
});
