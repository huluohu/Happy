// Actual App and existing preference persistence boundary; owned synthetic state.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";
const state = JSON.parse(
  readFileSync(
    new URL("./fixtures/terminal-native-cli-https-wire.json", import.meta.url),
    "utf8",
  ),
).stateBefore;
async function setup(t: test.TestContext) {
  const storage = new Map<string, string>();
  let writes = 0;
  let ignoreWrites = false;
  let replaceWrite: string | null = null;
  const h = harness(
    async (path) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(state);
      if (path === "assistant")
        return {
          source: "assistant",
          text: "Set assistant name to injected",
          intent: { kind: "preferences.set-name", name: "injected" },
        };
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
        "confirmAssistantPreference",
        "cancelAssistantPreference",
      ],
      globals: {
        localStorage: {
          getItem: (k: string) => storage.get(k) ?? null,
          setItem: (k: string, v: string) => {
            writes++;
            if (!ignoreWrites) storage.set(k, replaceWrite ?? v);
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
  async function preview(command = "Set assistant name to 墨麟") {
    r.query.value = command;
    await r.ask();
    await flush();
    assert.ok(h.id("assistant-preference-review"));
  }
  const themeTokens = new Map<string, string>();
  h.id("top-theme").getRootNode().documentElement.style.setProperty = (
    key: string,
    value: string,
  ) => themeTokens.set(key, value);
  return {
    themeTokens,
    h,
    r,
    storage,
    preview,
    writes: () => writes,
    replace: (v: string) => {
      replaceWrite = v;
    },
    ignore: () => {
      ignoreWrites = true;
    },
  };
}
test("independent cancel consumes local review without applying, with owned focus restored", async (t) => {
  const x = await setup(t);
  await x.preview();
  const n = x.writes();
  x.h.id("assistant-preference-confirm").focus();
  await x.r.cancelAssistantPreference();
  await flush();
  assert.equal(x.r.prefs.name, "");
  assert.equal(x.writes(), n);
  assert.equal(x.h.focused, "query");
  await x.r.confirmAssistantPreference();
  await flush();
  assert.equal(x.r.prefs.name, "");
  assert.equal(x.writes(), n);
});
test("independent preference confirm and cancel do not steal intervening foreign focus", async (t) => {
  const x = await setup(t);
  for (const cancel of [true, false]) {
    await x.preview();
    x.h.id("assistant-preference-confirm").focus();
    const p = cancel
      ? x.r.cancelAssistantPreference()
      : x.r.confirmAssistantPreference();
    x.h.id("top-theme").focus();
    await p;
    await flush();
    assert.equal(x.h.focused, "top-theme");
  }
  assert.equal(x.r.prefs.name, "墨麟");
});
test("independent model response cannot become a user preference intent", async (t) => {
  const x = await setup(t);
  const n = x.writes();
  x.r.query.value = "What is the current status?";
  await x.r.ask();
  await flush();
  assert.equal(x.r.prefs.name, "");
  assert.equal(x.r.assistantPreference.value, null);
  assert.equal(x.writes(), n);
});
test("independent stale preference review must not overwrite a newer other-tab stored preference", async (t) => {
  const x = await setup(t);
  await x.preview();
  const other = { ...x.r.prefs, theme: "cangqiu", name: "other-tab" };
  // Another tab commits storage; notification may not have reached this tab yet.
  x.storage.set("happy.preferences", JSON.stringify(other));
  const n = x.writes();
  await x.r.confirmAssistantPreference();
  await flush();
  assert.deepEqual(
    JSON.parse(x.storage.get("happy.preferences")!),
    other,
    "stale review overwrote external preference",
  );
  assert.equal(
    x.writes(),
    n,
    "stale review must not persist an undisclosed baseline",
  );
});

test("exact theme utterance confirms and reads back the stored reviewed theme", async (t) => {
  const x = await setup(t);
  const old = x.storage.get("happy.preferences");
  const attempts = x.writes();
  await x.preview("Set theme to molin");
  assert.equal(x.r.prefs.theme, "jize");
  assert.equal(x.storage.get("happy.preferences"), old);
  const reviewed = x.r.assistantPreference.value.after;
  await click(x.h.id("assistant-preference-confirm"));
  await flush();
  assert.equal(x.r.prefs.theme, "molin");
  assert.equal(x.themeTokens.get("--bg"), "#171B1C");
  assert.deepEqual(JSON.parse(x.storage.get("happy.preferences")!), reviewed);
  assert.equal(x.writes(), attempts + 1);
  assert.ok(x.h.nodes().some((n) => n.text?.includes("Applied and saved")));
});

test("ignored browser storage write leaves the live theme and query untouched", async (t) => {
  const x = await setup(t);
  const old = x.storage.get("happy.preferences");
  const command = "Set theme to molin";
  await x.preview(command);
  x.ignore();
  await click(x.h.id("assistant-preference-confirm"));
  await flush();
  assert.equal(x.r.prefs.theme, "jize");
  assert.equal(x.r.query.value, command);
  assert.equal(x.themeTokens.has("--bg"), false);
  assert.equal(x.storage.get("happy.preferences"), old);
  assert.ok(!x.h.nodes().some((n) => n.text?.includes("Applied and saved")));
  assert.ok(x.h.nodes().some((n) => n.text?.includes("Could not verify")));
});

test("readback refuses a competing whole preference snapshot even when its theme matches", async (t) => {
  const x = await setup(t);
  const command = "Set theme to molin";
  await x.preview(command);
  const other = JSON.stringify({
    ...x.r.assistantPreference.value.after,
    name: "other tab",
  });
  const attempts = x.writes();
  x.replace(other);
  await click(x.h.id("assistant-preference-confirm"));
  await flush();
  assert.equal(x.r.prefs.theme, "jize");
  assert.equal(x.r.query.value, command);
  assert.equal(x.storage.get("happy.preferences"), other);
  assert.equal(x.writes(), attempts + 1);
  assert.ok(!x.h.nodes().some((n) => n.text?.includes("Applied and saved")));
});

test("direct presentation controls retain ordinary browser storage behavior", async (t) => {
  const x = await setup(t);
  const attempts = x.writes();
  await set(x.h.id("top-theme"), "yaolu");
  assert.equal(x.themeTokens.get("--bg"), "#F4F6ED");
  assert.equal(JSON.parse(x.storage.get("happy.preferences")!).theme, "yaolu");
  assert.equal(x.writes(), attempts + 1);
});
