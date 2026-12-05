// Actual compiled App and host renderer; not native/browser qualification.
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
function persistentGlobals() {
  const values = new Map<string, string>();
  return {
    localStorage: {
      getItem: (k: string) => values.get(k) ?? null,
      setItem: (k: string, v: string) => values.set(k, v),
    },
  };
}
test("user preference command requires explicit local review and never reaches model endpoint", async (t) => {
  const calls: string[] = [];
  const h = harness(
    async (path) => {
      calls.push(path);
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(state);
      if (path === "assistant") return { adapter: "test-readonly" };
      throw new APIError("not_found");
    },
    undefined,
    {
      globals: persistentGlobals(),
      expose: ["prefs", "query", "ask", "assistantOpen"],
    },
  );
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  await flush();
  const root = v.exposed.value.testState;
  root.prefs.locale = "en";
  root.assistantOpen.value = true;
  await flush();
  root.query.value = "Set assistant name to 墨麟";
  await root.ask();
  await flush();
  assert.equal(calls.includes("assistant"), false);
  assert.equal(root.prefs.name, "");
  assert.ok(h.id("assistant-preference-review"));
  h.id("assistant-preference-confirm").focus();
  await click(h.id("assistant-preference-confirm"));
  await flush();
  assert.equal(root.prefs.name, "墨麟");
  assert.equal(h.focused, "query");
  assert.ok(
    !h.nodes().some((n) => n.props.id === "assistant-preference-review"),
  );
});

for (const transition of ["navigation", "identity", "hidden"] as const) {
  test(`pending local preference review cannot survive ${transition}`, async (t) => {
    const h = harness(
      async (path) => {
        if (path === "auth/mode") return { kind: "local-account" };
        if (path === "state") return structuredClone(state);
        throw new APIError("not_found");
      },
      undefined,
      {
        globals: persistentGlobals(),
        expose: [
          "prefs",
          "query",
          "ask",
          "assistantOpen",
          "state",
          "tab",
          "confirmAssistantPreference",
        ],
      },
    );
    const v = h.mount("App.vue");
    t.after(() => v.app.unmount());
    await flush();
    const root = v.exposed.value.testState;
    root.prefs.locale = "en";
    root.assistantOpen.value = true;
    await flush();
    root.query.value = "Set assistant name to 墨麟";
    await root.ask();
    await flush();
    assert.ok(h.id("assistant-preference-review"));
    if (transition === "navigation") root.tab.value = "services";
    else if (transition === "identity")
      root.state.value = {
        ...root.state.value,
        identityVersion: (root.state.value.identityVersion ?? 0) + 1,
      };
    else root.prefs.orb = false;
    await root.confirmAssistantPreference();
    await flush();
    assert.equal(root.prefs.name, "");
  });
}

test("six-language preference suggestions are discoverable, preview-only, and use actual theme and mascot settings", async (t) => {
  const { locales } = await import("../src/preferences.ts");
  const { assistantCommandText } = await import(
    "../src/assistant-operation-model.ts"
  );
  const h = harness(
    async (path) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(state);
      throw new APIError("not_found");
    },
    undefined,
    {
      globals: persistentGlobals(),
      expose: ["prefs", "query", "ask", "assistantOpen"],
    },
  );
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  await flush();
  const root = v.exposed.value.testState;
  root.assistantOpen.value = true;
  for (const locale of locales) {
    root.prefs.locale = locale;
    root.prefs.candidate = "qilin";
    root.prefs.theme = "molin";
    await flush();
    const sample = h.id("assistant-command-candidate");
    await click(sample);
    await flush();
    assert.equal(
      root.query.value,
      assistantCommandText(locale, {
        kind: "preferences.set-candidate",
        candidate: "baize",
      }),
    );
    assert.equal(root.prefs.candidate, "qilin");
    await root.ask();
    await flush();
    await click(h.id("assistant-preference-confirm"));
    await flush();
    assert.equal(root.prefs.candidate, "baize");
    root.query.value = assistantCommandText(locale, {
      kind: "preferences.set-theme",
      theme: "jize",
    });
    await root.ask();
    await flush();
    await click(h.id("assistant-preference-confirm"));
    await flush();
    assert.equal(root.prefs.theme, "jize");
  }
});

test("failed preference storage reports page-only application, never a saved account change", async (t) => {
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
        "assistantPreferenceNotice",
      ],
      globals: {
        localStorage: {
          getItem: () => null,
          setItem: () => {
            throw Error("storage unavailable");
          },
        },
      },
    },
  );
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  await flush();
  const root = v.exposed.value.testState;
  root.prefs.locale = "en";
  root.assistantOpen.value = true;
  await flush();
  root.query.value = "Set assistant name to 墨麟";
  await root.ask();
  await flush();
  await click(h.id("assistant-preference-confirm"));
  await flush();
  assert.equal(root.prefs.name, "墨麟");
  assert.equal(root.assistantPreferenceNotice.value, "unsaved");
});
