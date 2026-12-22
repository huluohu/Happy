import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, set } from "./auth-static-harness.ts";
import { firstRunError } from "../src/first-run-model.ts";
import { locales, themes } from "../src/preferences.ts";
import themeData from "../src/themes.json" with { type: "json" };

const ids = [
  "first-run-ticket",
  "first-run-username",
  "first-run-display-name",
  "first-run-password",
  "first-run-confirm",
];
const text = (h: ReturnType<typeof harness>) =>
  h
    .nodes()
    .map((n) => n.text)
    .join(" ");
const setupForm = (h: ReturnType<typeof harness>) =>
  h.nodes().find((n) => n.type === "form" && n.props.id === "first-run-form") ??
  undefined;
// A form node links back to the whole page; never hand one to assert.equal as
// the actual value, because printing a failure would walk that graph forever.
const setupFormId = (h: ReturnType<typeof harness>) => setupForm(h)?.props.id;
async function submitSetup(h: ReturnType<typeof harness>) {
  const form = setupForm(h);
  assert.ok(form, "the setup form exists");
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
}
// The page polls the public mode while the service restarts into sign-in.
async function signInShown(h: ReturnType<typeof harness>) {
  for (
    let round = 0;
    round < 6 && !h.nodes().some((n) => n.props.id === "login-username");
    round++
  )
    await flush();
  return h.nodes().some((n) => n.props.id === "login-username");
}
async function open(
  respond: (path: string, body: unknown) => Promise<unknown>,
  file = "App.vue",
  props: Record<string, unknown> = {},
  globals: Record<string, unknown> = {},
  imports?: Record<string, unknown>,
) {
  const calls: { path: string; body: unknown }[] = [];
  const h = harness(
    async (path, body) => {
      calls.push({ path, body });
      return respond(path, body);
    },
    undefined,
    {
      components: ["./FirstRunSetup.vue"],
      globals: {
        setTimeout: (run: () => void) => setTimeout(run, 0),
        ...globals,
      },
      ...(imports ? { imports } : {}),
    },
  );
  h.mount(file, props);
  await flush();
  return { h, calls };
}
const draft = {
  ticket: "aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aaaa",
  username: "alice",
  displayName: "Alice",
  password: "violet lantern river stone",
  confirm: "violet lantern river stone",
};
async function fill(
  h: ReturnType<typeof harness>,
  values: Record<string, string> = draft,
) {
  const elements: Record<string, string> = {
    ticket: "ticket",
    username: "username",
    displayName: "display-name",
    password: "password",
    confirm: "confirm",
  };
  for (const [field, value] of Object.entries(values))
    await set(h.id("first-run-" + elements[field]), value);
}

test("first-run mode offers the setup form instead of sign-in or the terminal guide", async () => {
  const { h, calls } = await open(async (path) => {
    if (path === "auth/mode") return { kind: "first-run" };
    throw new Error("unauthorized");
  });
  for (const id of ids) assert.ok(h.id(id), id);
  assert.equal(
    h.nodes().find((n) => n.props.id === "login-username"),
    undefined,
  );
  assert.equal(
    h.nodes().find((n) => n.props.id === "token"),
    undefined,
  );
  assert.match(text(h), /docker compose logs happy/);
  assert.doesNotMatch(text(h), /-identity-action/);
  assert.equal(calls.filter((c) => c.path === "setup/claim").length, 0);
  for (const field of ["password", "confirm"])
    assert.equal(h.id("first-run-" + field).props.type, "password");
  assert.equal(h.id("first-run-ticket").props.autocomplete, "off");
});

test("submitting the setup code creates the first owner and the page moves on to sign-in", async () => {
  let mode = "first-run";
  const { h, calls } = await open(async (path) => {
    if (path === "auth/mode") return { kind: mode };
    if (path === "setup/claim") {
      mode = "local-account";
      return { status: "enrolled" };
    }
    throw new Error("unauthorized");
  });
  await fill(h);
  await setupForm(h)!.props.onSubmit({ preventDefault() {} });
  for (
    let round = 0;
    round < 6 && !h.nodes().some((n) => n.props.id === "login-username");
    round++
  )
    await flush();
  const claims = calls.filter((c) => c.path === "setup/claim");
  assert.deepEqual(claims, [
    {
      path: "setup/claim",
      body: {
        ticket: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        username: "alice",
        displayName: "Alice",
        password: draft.password,
        confirm: draft.confirm,
      },
    },
  ]);
  assert.ok(h.id("login-username"), "the sign-in form replaces the setup form");
  assert.equal(
    h.nodes().find((n) => n.props.id === "first-run-ticket"),
    undefined,
  );
  assert.doesNotMatch(text(h), /violet lantern river stone/);
});

test("a refused setup code is explained and can be retried without retyping the account", async () => {
  let attempts = 0;
  let finished = 0;
  const { h, calls } = await open(
    async (path) => {
      if (path === "setup/claim") {
        attempts++;
        if (attempts === 1) throw new Error("first_run_ticket_invalid");
        return { status: "enrolled" };
      }
      throw new Error("unexpected " + path);
    },
    "FirstRunSetup.vue",
    { locale: "en", onDone: () => void finished++ },
  );
  await fill(h);
  await submitSetup(h);
  assert.match(text(h), new RegExp("Copy it again from"));
  assert.doesNotMatch(text(h), /first_run_ticket_invalid/);
  assert.equal(finished, 0);
  assert.equal(h.id("first-run-username").value, "alice");
  assert.equal(h.id("first-run-password").value, draft.password);
  await set(
    h.id("first-run-ticket"),
    "bbbb-bbbb-bbbb-bbbb-bbbb-bbbb-bbbb-bbbb",
  );
  await submitSetup(h);
  assert.equal(finished, 1);
  assert.equal(calls.length, 2);
  assert.match(text(h), /docker compose logs happy|sign-in|sign in|Sign in/i);
  assert.equal(setupFormId(h), undefined);
  assert.equal(text(h).includes(draft.password), false);
});

test("input the service would refuse is reported before any request is made", async () => {
  const { h, calls } = await open(
    async () => {
      throw new Error("unexpected request");
    },
    "FirstRunSetup.vue",
    { locale: "en" },
  );
  await fill(h, { ...draft, confirm: "violet lantern river stoner" });
  await submitSetup(h);
  assert.equal(calls.length, 0);
  assert.ok(text(h).includes(firstRunError("invalid_input", "en")));
  assert.equal(setupForm(h).props.id, "first-run-form");
});

test("every product locale renders the complete first-run form and its own finished text", async () => {
  const finished: string[] = [];
  for (const locale of locales) {
    const { h } = await open(
      async () => ({ status: "enrolled" }),
      "FirstRunSetup.vue",
      { locale },
    );
    for (const id of ids) assert.ok(h.id(id), locale + " " + id);
    assert.match(text(h), /docker compose logs happy/);
    assert.doesNotMatch(text(h), /first_run_|invalid_input/);
    await fill(h);
    await setupForm(h).props.onSubmit({ preventDefault() {} });
    await flush();
    assert.equal(setupForm(h), undefined, locale);
    const shown = text(h);
    assert.doesNotMatch(shown, /first_run_|invalid_input/);
    finished.push(shown);
    await flush();
  }
  assert.equal(new Set(finished).size, locales.length);
});

test("the App renders the first-run form for every stored theme and locale at phone width", async () => {
  // The harness window is 390 by 844: every mount below is the narrow layout.
  const shown = new Set<string>();
  for (const theme of themes)
    for (const locale of locales) {
      const label = theme + " " + locale;
      let mode = "first-run";
      // A page left over from an earlier installation at this origin may
      // already hold a theme and a language; setup must honor both.
      const applied: string[] = [];
      const { h, calls } = await open(
        async (path) => {
          if (path === "auth/mode") return { kind: mode };
          if (path === "setup/claim") {
            mode = "local-account";
            return { status: "enrolled" };
          }
          throw new Error("unexpected " + path);
        },
        "App.vue",
        // main.ts hands the stored document to the App.
        { initialPreferences: { raw: JSON.stringify({ theme, locale }) } },
        {},
        {
          "./themes.json": {
            default: {
              themes: new Proxy(themeData.themes, {
                get(target, key) {
                  applied.push(String(key));
                  return target[key as keyof typeof target];
                },
              }),
            },
          },
        },
      );
      assert.equal(setupFormId(h), "first-run-form", label);
      for (const id of ids) assert.ok(h.id(id), label + " " + id);
      assert.deepEqual(applied, [theme], label + " paints its stored theme");
      assert.equal(
        h.id("first-run-form").getRootNode().documentElement.lang,
        locale,
        label + " uses its stored language",
      );
      const page = text(h);
      assert.doesNotMatch(page, /first_run_|invalid_input/);
      assert.equal(calls.filter((c) => c.path === "setup/claim").length, 0);
      shown.add(page);
      await fill(h);
      await setupForm(h)!.props.onSubmit({ preventDefault() {} });
      await flush();
      assert.equal(setupFormId(h), undefined, label);
      assert.ok(await signInShown(h), label + " reaches sign-in");
      assert.equal(text(h).includes(draft.password), false, label);
      assert.equal(text(h).includes(draft.ticket), false, label);
    }
  // The form carries the locale's copy: 24 combinations, six distinct texts.
  assert.equal(shown.size, locales.length);
});
