// Actual App and stateful storage adapter; no browser multi-process CAS claim.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click, type N } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";
const state = JSON.parse(
  readFileSync(
    new URL("./fixtures/terminal-native-cli-https-wire.json", import.meta.url),
    "utf8",
  ),
).stateBefore;
async function setup(
  t: test.TestContext,
  values = new Map<string, string>(),
  open = true,
) {
  let ignore = false,
    unreadable = false,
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
        "authenticated",
        "state",
        "tab",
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
            if (!ignore) values.set(k, v);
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
  if (open) r.assistantOpen.value = true;
  await flush();
  return {
    r,
    h,
    values,
    writes: () => writes,
    ignore: (value: boolean) => {
      ignore = value;
    },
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

test("saved local mascot offers a separately reviewed one-step inverse", async (t) => {
  const x = await setup(t);
  const before = { ...x.r.prefs };
  const n = x.writes();
  x.r.query.value = "Set mascot to baize";
  await x.r.ask();
  await flush();
  assert.equal(x.r.prefs.candidate, before.candidate);
  assert.equal(x.writes(), n);
  await click(x.h.id("assistant-preference-confirm"));
  assert.deepEqual(JSON.parse(x.values.get("happy.preferences")!), {
    ...before,
    candidate: "baize",
  });
  const receipt = x.h.id("assistant-mascot-change");
  assert.equal(receipt.props["data-from"], before.candidate);
  assert.equal(receipt.props["data-to"], "baize");
  assert.equal(x.writes(), n + 1);

  await click(x.h.id("assistant-mascot-reverse"));
  assert.equal(
    x.h.id("assistant-mascot-review").props.id,
    "assistant-mascot-review",
  );
  assert.equal(x.r.assistantPreference.value.after.candidate, before.candidate);
  assert.equal(x.writes(), n + 1);
  await click(x.h.id("assistant-preference-cancel"));
  assert.equal(x.r.prefs.candidate, "baize");
  assert.equal(x.writes(), n + 1);
  await click(x.h.id("assistant-mascot-reverse"));
  await click(x.h.id("assistant-preference-confirm"));
  assert.deepEqual({ ...x.r.prefs }, before);
  assert.deepEqual(JSON.parse(x.values.get("happy.preferences")!), before);
  assert.equal(x.writes(), n + 2);
  assert.ok(
    !x.h.nodes().some((node) => node.props.id === "assistant-mascot-reverse"),
  );
});

test("mascot inverse preserves a foreign-tab edit and writes nothing", async (t) => {
  const x = await setup(t);
  x.r.query.value = "Set mascot to baize";
  await x.r.ask();
  await click(x.h.id("assistant-preference-confirm"));
  await click(x.h.id("assistant-mascot-reverse"));
  const n = x.writes();
  const foreign = JSON.stringify({ ...x.r.prefs, name: "other-tab" });
  x.values.set("happy.preferences", foreign);
  await click(x.h.id("assistant-preference-confirm"));
  assert.equal(x.values.get("happy.preferences"), foreign);
  assert.equal(x.r.prefs.candidate, "baize");
  assert.equal(x.r.assistantPreferenceNotice.value, "storageChanged");
  assert.equal(x.writes(), n);
  assert.ok(
    !x.h.nodes().some((node) => node.props.id === "assistant-mascot-reverse"),
  );
});

test("theme change does not claim the stored result after a competing write or unreadable storage", async (t) => {
  for (const changed of [true, false]) {
    await t.test(
      changed ? "other tab wrote" : "storage became unreadable",
      async (t) => {
        const x = await setup(t);
        x.r.query.value = "Set theme to molin";
        await x.r.ask();
        await flush();
        const expected = JSON.stringify(x.r.assistantPreference.value.after);
        const n = x.writes();
        // The initial write and matching readback are synchronous; the
        // confirmation yields to Vue before rereading current persistence.
        const pending = x.r.confirmAssistantPreference();
        assert.equal(x.values.get("happy.preferences"), expected);
        assert.equal(x.r.prefs.theme, "molin", "initial readback passed");
        assert.equal(x.writes(), n + 1);
        const competing = JSON.stringify({
          ...x.r.prefs,
          theme: "yaolu",
          name: "other tab",
        });
        if (changed) x.values.set("happy.preferences", competing);
        else x.unreadable();

        await pending;
        await flush();
        assert.equal(
          x.r.assistantPreferenceNotice.value,
          "storageCurrentUnverified",
        );
        assert.equal(
          x.values.get("happy.preferences"),
          changed ? competing : expected,
        );
        assert.equal(x.r.prefs.theme, "molin");
        assert.equal(
          x.writes(),
          n + 1,
          "must not retry or undo a competing write",
        );
        assert.ok(
          !x.h.nodes().some((n) => n.props.id === "assistant-theme-change"),
        );
        assert.ok(
          !x.h.nodes().some((n) => n.props.id === "assistant-theme-reverse"),
        );
      },
    );
  }
});

test("operator opt-out stays after App remount with same storage", async (t) => {
  const x = await setup(t);
  assert.ok(
    x.h.nodes().some((n) => n.props["aria-controls"] === "assistant-panel"),
  );
  const label = (n: N): string =>
    (n.text ?? "") + n.children.map(label).join("");
  const hide = x.h
    .nodes()
    .find(
      (n) => n.type === "button" && label(n).trim() === "Hide floating entry",
    );
  assert.ok(hide, "actual hide button is present");
  await click(hide);
  await flush();
  const stored = x.values.get("happy.preferences");
  assert.ok(stored);
  assert.equal(JSON.parse(stored).orb, false);
  assert.ok(
    !x.h.nodes().some((n) => n.props["aria-controls"] === "assistant-panel"),
  );

  // The shared preferences module reads storage in the outer test realm.
  // Seed that same store only while mounting the fresh application.
  const previous = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: { getItem: (key: string) => x.values.get(key) ?? null },
  });
  try {
    const y = await setup(t, x.values, false);
    assert.equal(y.r.prefs.orb, false);
    assert.ok(
      !y.h.nodes().some((n) => n.props["aria-controls"] === "assistant-panel"),
    );
  } finally {
    if (previous) Object.defineProperty(globalThis, "localStorage", previous);
    else Reflect.deleteProperty(globalThis, "localStorage");
  }
});

test("an ignored opt-out stays hidden, warns outside the panel, and only an explicit retry saves it", async (t) => {
  const x = await setup(t);
  const before = JSON.parse(x.values.get("happy.preferences")!);
  assert.equal(x.r.authenticated.value, true);
  x.ignore(true);
  const label = (n: N): string =>
    (n.text ?? "") + n.children.map(label).join("");
  const hide = x.h
    .nodes()
    .find(
      (n) => n.type === "button" && label(n).trim() === "Hide floating entry",
    );
  assert.ok(hide);
  const writes = x.writes();
  await click(hide);
  assert.equal(x.r.assistantOpen.value, false);
  assert.equal(x.r.prefs.orb, false);
  assert.equal(x.writes(), writes + 1);
  assert.deepEqual(JSON.parse(x.values.get("happy.preferences")!), before);
  assert.equal(x.h.id("orb-save-notice").props.role, "status");
  assert.ok(!x.h.id("assistant-panel").contains(x.h.id("orb-save-notice")));
  x.ignore(false);
  await click(x.h.id("orb-save-retry"));
  assert.equal(x.writes(), writes + 2);
  assert.deepEqual(JSON.parse(x.values.get("happy.preferences")!), {
    ...before,
    orb: false,
  });
  assert.ok(!x.h.nodes().some((n) => n.props.id === "orb-save-notice"));
});
test("settings opt-out closes the panel, and retry never overwrites another tab's settings", async (t) => {
  const x = await setup(t);
  x.r.tab.value = "settings";
  await flush();
  x.r.assistantOpen.value = true;
  await flush();
  x.ignore(true);
  const toggle = x.h.id("orb-visibility");
  toggle.props["onUpdate:modelValue"](false);
  await flush();
  assert.equal(x.r.assistantOpen.value, false);
  const writes = x.writes();
  x.ignore(false);
  const other = JSON.stringify({
    ...x.r.prefs,
    orb: true,
    theme: "yaolu",
    name: "松声",
  });
  x.values.set("happy.preferences", other);
  await click(x.h.id("orb-save-retry"));
  assert.equal(x.writes(), writes);
  assert.equal(x.values.get("happy.preferences"), other);
  assert.ok(x.h.id("orb-save-notice"));
  assert.ok(!x.h.nodes().some((n) => n.props.id === "orb-save-retry"));
});
test("a failed visibility write cannot be retried after the active identity changes", async (t) => {
  const x = await setup(t);
  x.ignore(true);
  x.r.prefs.orb = false;
  await flush();
  const retry = x.h.id("orb-save-retry");
  const writes = x.writes();
  x.ignore(false);
  x.r.state.value = {
    ...x.r.state.value,
    identityVersion: (x.r.state.value.identityVersion ?? 0) + 1,
  };
  await flush();
  await click(retry);
  assert.equal(x.writes(), writes);
  assert.ok(!x.h.nodes().some((n) => n.props.id === "orb-save-retry"));
});
test("all six languages can recover a failed restore without reopening the panel or changing the theme", async (t) => {
  const { locales, themes } = await import("../src/preferences.ts");
  const { assistantOperationText } = await import(
    "../src/assistant-operation-locales.ts"
  );
  const label = (n: N): string =>
    (n.text ?? "") + n.children.map(label).join("");
  const x = await setup(t);
  x.r.tab.value = "settings";
  for (const [i, locale] of locales.entries()) {
    x.r.prefs.locale = locale;
    x.r.prefs.theme = themes[i % themes.length];
    x.r.prefs.orb = false;
    await flush();
    const before = JSON.parse(x.values.get("happy.preferences")!);
    assert.equal(before.orb, false);
    x.ignore(true);
    x.h.id("orb-visibility").props["onUpdate:modelValue"](true);
    await flush();
    assert.equal(x.r.prefs.orb, true);
    assert.equal(x.r.assistantOpen.value, false);
    assert.ok(
      label(x.h.id("orb-save-notice")).includes(
        assistantOperationText[locale].unsaved,
      ),
    );
    x.ignore(false);
    await click(x.h.id("orb-save-retry"));
    assert.deepEqual(JSON.parse(x.values.get("happy.preferences")!), {
      ...before,
      orb: true,
    });
    assert.ok(!x.h.nodes().some((n) => n.props.id === "orb-save-notice"));
  }
});
