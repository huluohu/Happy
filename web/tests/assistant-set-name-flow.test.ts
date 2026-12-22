// Actual App and existing preference persistence boundary; owned synthetic state.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click, type N } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";
import { assistantCommandText } from "../src/assistant-operation-model.ts";
import { assistantOperationText } from "../src/assistant-operation-locales.ts";
import { locales, safeName } from "../src/preferences.ts";
const state = JSON.parse(
  readFileSync(
    new URL("./fixtures/terminal-native-cli-https-wire.json", import.meta.url),
    "utf8",
  ),
).stateBefore;
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
const inner = (n: N): N[] => n.children.flatMap((c) => [c, ...inner(c)]);
async function setup(t: test.TestContext) {
  const storage = new Map<string, string>();
  let writes = 0;
  const h = harness(
    async (path) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(state);
      throw new APIError("not_found");
    },
    undefined,
    {
      expose: ["prefs", "query", "ask", "assistantOpen", "assistantPreference"],
      globals: {
        localStorage: {
          getItem: (k: string) => storage.get(k) ?? null,
          setItem: (k: string, v: string) => {
            writes++;
            storage.set(k, v);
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
    h,
    r,
    storage,
    writes: () => writes,
    shown: () => h.nodes().map(text).join("\n"),
    async preview(command: string) {
      r.query.value = command;
      await r.ask();
      await flush();
      assert.ok(h.id("assistant-preference-review"));
      return r.assistantPreference.value;
    },
  };
}
test("filtered or over-long name is reviewed with its final value, and only confirmation saves that value", async (t) => {
  const x = await setup(t);
  const raw = "  墨\u202e麟\n" + "🐉".repeat(40) + "  ";
  const final = safeName(raw);
  assert.equal(Array.from(final).length, 32);
  assert.ok(
    final.startsWith("  墨麟") && !final.includes("\n"),
    "spaces stay, control characters go",
  );
  const stored = x.storage.get("happy.preferences");
  const writes = x.writes();
  const command = "Set assistant name to " + raw;
  const review = await x.preview(command);
  assert.equal(review.normalized, true);
  assert.equal(review.before.name, "");
  assert.equal(review.after.name, final);
  const evidence = x.h
    .nodes()
    .find((n) => n.type === "pre" && n.props.class === "evidence");
  assert.ok(evidence, "the review shows the exact before and after values");
  assert.ok(text(evidence).includes(JSON.stringify(final)));
  assert.ok(x.shown().includes(assistantOperationText.en.normalized));
  assert.ok(
    !x.shown().includes("\u202e"),
    "control and format characters are never shown",
  );
  // Cancelling keeps the name, the stored value and the typed command.
  x.h.id("assistant-preference-confirm").focus();
  await click(x.h.id("assistant-preference-cancel"));
  assert.equal(x.r.prefs.name, "");
  assert.equal(x.storage.get("happy.preferences"), stored);
  assert.equal(x.writes(), writes);
  assert.equal(x.r.query.value, command);
  assert.equal(x.h.focused, "query");
  await x.preview(command);
  await click(x.h.id("assistant-preference-confirm"));
  await flush();
  assert.equal(x.r.prefs.name, final);
  assert.deepEqual(
    JSON.parse(x.storage.get("happy.preferences")!),
    review.after,
  );
  assert.equal(x.writes(), writes + 1);
  assert.ok(x.shown().includes(assistantOperationText.en.applied));
  assert.equal(x.r.assistantPreference.value, null);
  const panel = x.h.id("assistant-panel");
  assert.equal(panel.props["aria-label"], final);
  assert.ok(inner(panel).some((n) => n.type === "h2" && text(n) === final));
});
test("markup in a saved name is plain text everywhere the name is shown", async (t) => {
  const x = await setup(t);
  const name = "<b>墨麟</b>&x";
  assert.equal(safeName(name), name);
  await x.preview("Set assistant name to " + name);
  await click(x.h.id("assistant-preference-confirm"));
  await flush();
  assert.equal(x.r.prefs.name, name);
  assert.equal(JSON.parse(x.storage.get("happy.preferences")!).name, name);
  // The heading shows it as its own text; the orb and panel carry it as labels.
  const owners = x.h.nodes().filter((n) => n.text?.includes(name));
  assert.equal(owners.length, 1);
  assert.deepEqual([owners[0].type, owners[0].children.length], ["h2", 0]);
  assert.equal(x.h.id("assistant-panel").props["aria-label"], name);
  assert.ok(
    x.h
      .nodes()
      .find((n) => n.props.class === "orb")!
      .props["aria-label"].startsWith(name),
  );
  assert.ok(
    !x.h
      .nodes()
      .some((n) => n.type === "b" || n.props.onerror || n.props.src === "x"),
  );
});
test("name command, review and confirmation read in the page language for all six languages", async (t) => {
  const x = await setup(t);
  for (const locale of locales) {
    const t9n = assistantOperationText[locale];
    const name = "名·" + locale;
    x.r.prefs.locale = locale;
    await flush();
    const suggested = assistantCommandText(locale, {
      kind: "preferences.set-name",
      name: "墨麟",
    });
    // The suggestion only fills the input; nothing is reviewed or sent.
    assert.equal(text(x.h.id("assistant-command-name")), suggested);
    const writes = x.writes();
    await click(x.h.id("assistant-command-name"));
    assert.equal(x.r.query.value, suggested);
    assert.equal(x.r.assistantPreference.value, null);
    await x.r.ask();
    await flush();
    const review = inner(x.h.id("assistant-preference-review")).map(text);
    for (const expected of [t9n.review, t9n.local, t9n.confirm, t9n.cancel])
      assert.ok(
        review.includes(expected),
        locale + " review shows " + expected,
      );
    assert.equal(x.writes(), writes);
    await click(x.h.id("assistant-preference-cancel"));
    // A name typed in the page language is parsed, reviewed, then saved exactly.
    await x.preview(
      assistantCommandText(locale, { kind: "preferences.set-name", name }),
    );
    await click(x.h.id("assistant-preference-confirm"));
    await flush();
    assert.equal(x.r.prefs.name, name);
    assert.equal(JSON.parse(x.storage.get("happy.preferences")!).name, name);
    assert.equal(x.h.id("assistant-panel").props["aria-label"], name);
    assert.ok(x.shown().includes(t9n.applied));
  }
});
