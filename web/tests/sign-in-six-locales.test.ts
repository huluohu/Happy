// Actual App sign-in page in every product language; owned synthetic state.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, set, click, type N } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";
import { messages } from "../src/locales.ts";
import { locales } from "../src/preferences.ts";

const state = JSON.parse(
  readFileSync(
    new URL("./fixtures/terminal-native-cli-https-wire.json", import.meta.url),
    "utf8",
  ),
).stateBefore;
const account = { username: "alice", password: "violet lantern river stone" };
const shown = [
  "authTitle",
  "authLead",
  "authUsername",
  "authPassword",
  "authShowPassword",
  "signIn",
] as const;
const pageText = (h: ReturnType<typeof harness>) =>
  h
    .nodes()
    .map((n) => n.text ?? "")
    .join("\n");
// A form node links back to the whole page; never hand it to assert.equal.
function formOf(n: N): N | undefined {
  for (let p: N | undefined = n; p; p = p.parent)
    if (p.type === "form") return p;
  return undefined;
}
const button = (h: ReturnType<typeof harness>, text: string) =>
  h.nodes().find((n) => n.type === "button" && (n.text ?? "") === text);
const sendButton = (h: ReturnType<typeof harness>, m: Record<string, string>) =>
  button(h, m.signIn);
async function submit(form: N | undefined) {
  assert.ok(form, "the sign-in form exists");
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
}
async function open(locale: (typeof locales)[number], accept: () => boolean) {
  const calls: string[] = [];
  const h = harness(
    async (path) => {
      calls.push(path);
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "login") {
        if (!accept()) throw new APIError("unauthorized");
        return {};
      }
      if (path === "state") {
        // The console state exists only for a signed-in session.
        if (!accept()) throw new APIError("unauthorized");
        return structuredClone(state);
      }
      throw new APIError("not_found");
    },
    undefined,
    {
      // The page must recognise the error class the responder throws.
      api: { APIError },
      globals: { setTimeout: (run: () => void) => setTimeout(run, 0) },
    },
  );
  // main.ts hands the stored document to the App.
  h.mount("App.vue", {
    initialPreferences: { raw: JSON.stringify({ locale }) },
  });
  // The form appears once the sign-in method has been read.
  for (
    let round = 0;
    round < 6 && !h.nodes().some((n) => n.props.id === "login-username");
    round++
  )
    await flush();
  assert.ok(
    h.nodes().some((n) => n.props.id === "login-username"),
    locale + " shows the account form",
  );
  return { h, calls };
}

test("the sign-in page reads in the stored language and nothing is left untranslated", async () => {
  const english = shown.map((key) => messages.en[key]);
  for (const locale of locales) {
    const m = messages[locale];
    const { h } = await open(locale, () => false);
    const user = h.id("login-username");
    assert.equal(
      user.getRootNode().documentElement.lang,
      locale,
      "page language",
    );
    // Title, lead, both labels, the reveal toggle and the submit button.
    assert.equal(h.nodes().find((n) => n.type === "h2")?.text, m.authTitle);
    const form = formOf(user);
    assert.ok(form, "local accounts sign in through the account form");
    assert.equal(
      h.nodes().find((n) => n.type === "p" && n.props.class === "muted")?.text,
      m.authLead,
    );
    assert.equal(
      h
        .nodes()
        .find((n) => n.type === "label" && n.props.for === "login-username")
        ?.text,
      m.authUsername,
    );
    assert.equal(
      h
        .nodes()
        .find((n) => n.type === "label" && n.props.for === "login-password")
        ?.text,
      m.authPassword,
    );
    assert.ok(
      h
        .nodes()
        .some((n) => n.type === "button" && n.text === m.authShowPassword),
      locale + " toggle",
    );
    assert.ok(sendButton(h, m), locale + " submit button");
    assert.equal(user.props.autocomplete, "username");
    assert.equal(h.id("login-password").props.type, "password");
    assert.equal(h.id("login-password").props.autocomplete, "current-password");
    assert.equal(
      h.nodes().some((n) => n.props.id === "token"),
      false,
    );
    // A signed-out session is the normal starting state, not an error.
    assert.equal(
      h.nodes().some((n) => n.props.role === "alert"),
      false,
      locale + " opens without an alert",
    );
    if (locale !== "en")
      assert.notDeepEqual(
        shown.map((key) => m[key]),
        english,
        locale + " is not English",
      );
    const text = pageText(h);
    assert.doesNotMatch(
      text,
      /\b(auth(Title|Lead|Username|Password|ShowPassword|HidePassword|Retry)|signIn|login(Rejected|RateLimited|NetworkFailed)|invalid_input|unauthorized)\b/,
    );
  }
});

test("rejected and accepted sign-in are reported and completed in the page language", async () => {
  let accepted = false;
  const finished: string[] = [];
  for (const locale of locales) {
    const m = messages[locale];
    accepted = false;
    const { h, calls } = await open(locale, () => accepted);
    const toggle = () =>
      h
        .nodes()
        .find(
          (n) =>
            n.type === "button" &&
            [m.authShowPassword, m.authHidePassword].includes(n.text ?? ""),
        );
    const send = () => sendButton(h, m);
    assert.equal(send()?.props.disabled, true);
    // Revealing the password changes the field type and the toggle's own label.
    await set(h.id("login-username"), account.username);
    await set(h.id("login-password"), account.password);
    assert.equal(send()?.props.disabled, false);
    await click(toggle()!);
    assert.equal(h.id("login-password").props.type, "text");
    assert.equal(toggle()?.text, m.authHidePassword);
    await click(toggle()!);
    assert.equal(h.id("login-password").props.type, "password");
    const before = calls.length;
    await submit(formOf(h.id("login-username")));
    assert.equal(
      calls.slice(before).filter((p) => p === "login").length,
      1,
      "one request",
    );
    assert.equal(
      h.nodes().find((n) => n.props.role === "alert")?.text,
      m.loginRejected,
    );
    assert.ok(
      h.nodes().some((n) => n.type === "button" && n.text === m.authRetry),
      locale + " retry",
    );
    assert.equal(
      h.id("login-username").value,
      account.username,
      "the account is kept",
    );
    assert.equal(h.id("login-password").value, "", "the password is not kept");
    assert.equal(pageText(h).includes(account.password), false);
    assert.doesNotMatch(
      pageText(h),
      /unauthorized|invalid_input|loginRejected/,
    );
    accepted = true;
    await set(h.id("login-password"), account.password);
    await submit(formOf(h.id("login-username")));
    assert.equal(
      h.nodes().some((n) => n.props.id === "login-username"),
      false,
      locale + " signed in",
    );
    assert.equal(
      h.nodes().some((n) => n.props.role === "alert"),
      false,
      "an accepted sign-in clears the rejection",
    );
    assert.equal(pageText(h).includes(account.password), false);
    finished.push(locale);
  }
  assert.equal(new Set(finished).size, locales.length);
});
