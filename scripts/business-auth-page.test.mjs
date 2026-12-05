import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import vm from "node:vm";

class Element {
  constructor(value = "", dataset = {}) {
    this.value = value;
    this.dataset = dataset;
    this.listeners = {};
    this.attributes = {};
    this.textContent = "";
    this.type = "";
    this.hidden = false;
    this.disabled = false;
  }
  set innerHTML(_) {
    throw new Error("DOM replacement is forbidden");
  }
  replaceChildren() {
    throw new Error("DOM replacement is forbidden");
  }
  replaceWith() {
    throw new Error("DOM replacement is forbidden");
  }
  remove() {
    throw new Error("DOM removal is forbidden");
  }
  querySelector(selector) {
    return selector === '[type="submit"]' ? this.submit : null;
  }
  querySelectorAll(selector) {
    return selector === "[required]" ? (this.fields ?? []) : [];
  }
  addEventListener(name, fn) {
    this.listeners[name] = fn;
  }
  setAttribute(key, value) {
    this.attributes[key] = String(value);
  }
  getAttribute(key) {
    return this.attributes[key];
  }
  removeAttribute(key) {
    delete this.attributes[key];
  }
  focus() {
    this.onFocus?.();
  }
  fire(name) {
    let prevented = false;
    this.listeners[name]?.({
      preventDefault() {
        prevented = true;
      },
    });
    return prevented;
  }
}
async function fixture(
  kind = "login",
  token = "",
  unrelatedCredentials = false,
) {
  const messages = JSON.parse(
    await readFile(
      new URL(
        "../internal/core/business_auth_ui/messages.json",
        import.meta.url,
      ),
      "utf8",
    ),
  );
  const names = JSON.parse(
    await readFile(
      new URL("../web/src/theme-names.json", import.meta.url),
      "utf8",
    ),
  ).locales;
  const nodes = {
    "auth-data": new Element(),
    "auth-preferences": new Element(),
    "auth-lang": new Element("en"),
    "auth-theme": new Element("system"),
    "auth-form": new Element(),
    "auth-username": new Element("KEEP USER"),
    "auth-username-error": new Element("", { i18n: "usernameRequired" }),
    "auth-password": new Element("KEEP SECRET"),
    "auth-password-error": new Element("", { i18n: "passwordRequired" }),
    "auth-password-toggle": new Element(),
    "auth-submit": new Element(),
    "auth-heading": new Element("", {
      i18n:
        {
          "return-unavailable": "returnUnavailableTitle",
          "session-expired": "sessionExpiredTitle",
        }[kind] ?? kind + "Title",
    }),
    "auth-retry": new Element("", { authPath: "/site/.happy-auth/login" }),
  };
  nodes["auth-form"].dataset.authPath = "/site/.happy-auth/login";
  nodes["auth-password"].type = "password";
  nodes["auth-data"].textContent = JSON.stringify({ messages, names });
  const texts = [
    nodes["auth-heading"],
    new Element("", { i18n: "username" }),
    new Element("", { i18n: "system" }),
    nodes["auth-username-error"],
    nodes["auth-password-error"],
  ];
  const themeOptions = ["molin", "jize", "cangqiu", "yaolu"].map(
    (k) => new Element("", { themeName: k }),
  );
  const html = new Element("", { kind });
  html.dataset.returnIntent = token;
  html.lang = "en";
  html.dataset.theme = "system";
  const user = nodes["auth-username"],
    csrf = new Element("unchanged-token");
  const listeners = {};
  if (kind === "session") {
    if (token) {
      nodes["continue-form"] = new Element("", {
        authPath: "/site/.happy-auth/login",
        authPurpose: "continue",
      });
      nodes["continue-submit"] = new Element();
    }
    nodes["auth-form"].dataset.authPath = "/site/.happy-auth/logout";
  }
  if (kind !== "login" && !unrelatedCredentials) {
    delete nodes["auth-username"];
    delete nodes["auth-username-error"];
    delete nodes["auth-password-error"];
    delete nodes["auth-password"];
    delete nodes["auth-password-toggle"];
  }
  if (unrelatedCredentials) {
    nodes["auth-username"].value = "";
    nodes["auth-password"].value = "";
  }
  if (!["login", "session"].includes(kind)) {
    delete nodes["auth-form"];
    delete nodes["auth-submit"];
  }
  if (kind === "locked") delete nodes["auth-retry"];
  for (const id of ["auth-form", "continue-form"]) {
    const form = nodes[id];
    if (!form) continue;
    form.setAttribute("method", "post");
    form.dataset.authPurpose ??= kind === "login" ? "login" : "logout";
    form.submit = nodes[id === "auth-form" ? "auth-submit" : "continue-submit"];
    form.fields =
      kind === "login" ? [nodes["auth-username"], nodes["auth-password"]] : [];
    form.csrf = new Element(id === "auth-form" ? "auth-csrf" : "continue-csrf");
    form.ri = new Element(token);
  }
  const document = {
    documentElement: html,
    activeElement: user,
    title: "",
    getElementById: (id) => nodes[id] ?? null,
    querySelectorAll: (selector) =>
      selector === "[data-i18n]"
        ? texts
        : selector === "[data-theme-name]"
          ? themeOptions
          : selector === "[data-auth-path]"
            ? [
                nodes["auth-form"],
                nodes["continue-form"],
                nodes["auth-retry"],
              ].filter(Boolean)
            : selector === "form[data-auth-path]"
              ? [nodes["auth-form"], nodes["continue-form"]].filter(Boolean)
              : [],
  };
  for (const [id, node] of Object.entries(nodes)) {
    node.id = id;
    node.onFocus = () => {
      document.activeElement = node;
    };
  }
  if (nodes["auth-username-error"]) nodes["auth-username-error"].hidden = true;
  if (nodes["auth-password-error"]) nodes["auth-password-error"].hidden = true;
  const sandbox = {
    document,
    window: { addEventListener: (n, f) => (listeners[n] = f) },
    URLSearchParams,
    location: {
      search:
        "?next=https://evil.test/&ri=" +
        "f".repeat(48) +
        "&password=NEVER_COPY&arbitrary=NEVER_COPY",
    },
  };
  for (const key of [
    "fetch",
    "XMLHttpRequest",
    "WebSocket",
    "localStorage",
    "sessionStorage",
    "indexedDB",
    "navigator",
    "history",
  ])
    for (const target of [sandbox, sandbox.window])
      Object.defineProperty(target, key, {
        get() {
          throw new Error("Forbidden " + key);
        },
        set() {
          throw new Error("Forbidden " + key);
        },
      });
  Object.defineProperty(document, "cookie", {
    get() {
      throw new Error("Cookie access is forbidden");
    },
    set() {
      throw new Error("Cookie access is forbidden");
    },
  });
  vm.runInNewContext(
    await readFile(
      new URL("../internal/core/business_auth_ui/page.js", import.meta.url),
      "utf8",
    ),
    sandbox,
  );
  return {
    nodes,
    html,
    user,
    csrf,
    document,
    listeners,
    messages,
    names,
    texts,
    themeOptions,
  };
}
test("all preferences update the same DOM without network, storage, focus or credential changes", async () => {
  const f = await fixture();
  const password = f.nodes["auth-password"];
  for (const locale of ["zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"])
    for (const theme of ["system", "molin", "jize", "cangqiu", "yaolu"]) {
      f.nodes["auth-lang"].value = locale;
      f.nodes["auth-theme"].value = theme;
      assert.equal(f.nodes["auth-preferences"].fire("submit"), true);
      assert.equal(f.html.lang, locale);
      assert.equal(f.html.dataset.theme, theme);
      assert.equal(
        f.document.title,
        f.messages[locale].loginTitle + " · Happy",
      );
      assert.equal(f.nodes["auth-password"], password);
      assert.equal(password.value, "KEEP SECRET");
      assert.equal(f.user.value, "KEEP USER");
      assert.equal(f.csrf.value, "unchanged-token");
      assert.equal(f.document.activeElement, f.user);
      assert.equal(
        f.nodes["auth-form"].attributes.action,
        `/site/.happy-auth/login?lang=${locale}&theme=${theme}`,
      );
      assert.equal(
        f.nodes["auth-retry"].attributes.href,
        `/site/.happy-auth/login?lang=${locale}&theme=${theme}`,
      );
      assert.equal(f.texts[1].textContent, f.messages[locale].username);
      assert.equal(f.themeOptions[2].textContent, f.names[locale].cangqiu);
    }
  f.nodes["auth-lang"].value = "evil&password=SECRET";
  f.nodes["auth-theme"].value = "invalid";
  f.nodes["auth-lang"].fire("change");
  assert.equal(f.html.lang, "en");
  assert.equal(f.html.dataset.theme, "system");
});
test("visibility, single-submit busy state, pageshow recovery and pagehide clearing", async () => {
  const f = await fixture();
  const toggle = f.nodes["auth-password-toggle"],
    pw = f.nodes["auth-password"],
    form = f.nodes["auth-form"],
    submit = f.nodes["auth-submit"];
  assert.equal(toggle.hidden, false);
  toggle.fire("click");
  assert.equal(pw.type, "text");
  assert.equal(toggle.attributes["aria-pressed"], "true");
  assert.equal(toggle.textContent, f.messages.en.hidePassword);
  assert.equal(form.fire("submit"), false);
  assert.equal(submit.disabled, true);
  assert.equal(form.attributes["aria-busy"], "true");
  assert.equal(submit.textContent, f.messages.en.signingIn);
  assert.equal(form.fire("submit"), true);
  f.listeners.pageshow();
  assert.equal(submit.disabled, false);
  assert.equal(form.attributes["aria-busy"], "false");
  assert.equal(form.fire("submit"), false);
  f.listeners.pagehide();
  assert.equal(pw.value, "");
  assert.equal(pw.type, "password");
  assert.equal(toggle.attributes["aria-pressed"], "false");
});

test("signed-in page submits logout once and keeps its destination on preference changes", async () => {
  const f = await fixture("session");
  f.nodes["auth-lang"].value = "fr";
  f.nodes["auth-lang"].fire("change");
  assert.equal(
    f.nodes["auth-form"].attributes.action,
    "/site/.happy-auth/logout?lang=fr&theme=system",
  );
  assert.equal(f.nodes["auth-form"].fire("submit"), false);
  assert.equal(f.nodes["auth-submit"].textContent, f.messages.fr.signingOut);
  assert.equal(f.nodes["auth-form"].fire("submit"), true);
});
test("error pages change presentation without requiring a credential form", async () => {
  for (const kind of [
    "required",
    "credentials",
    "forbidden",
    "busy",
    "locked",
  ]) {
    const f = await fixture(kind);
    f.nodes["auth-lang"].value = "eo";
    f.nodes["auth-theme"].value = "yaolu";
    f.nodes["auth-theme"].fire("change");
    assert.equal(f.document.title, f.messages.eo[kind + "Title"] + " · Happy");
    assert.equal(f.html.dataset.theme, "yaolu");
    assert.equal(f.nodes["auth-form"], undefined);
    f.listeners.pageshow();
    f.listeners.pagehide();
  }
});

test("empty required fields do not submit, explain the error and focus the first field", async () => {
  const f = await fixture();
  const form = f.nodes["auth-form"],
    username = f.nodes["auth-username"],
    password = f.nodes["auth-password"];
  username.value = "";
  password.value = "";
  assert.equal(form.fire("submit"), true);
  assert.equal(f.nodes["auth-submit"].disabled, false);
  assert.equal(f.document.activeElement, username);
  assert.equal(username.attributes["aria-invalid"], "true");
  assert.equal(username.attributes["aria-describedby"], "auth-username-error");
  assert.equal(f.nodes["auth-username-error"].hidden, false);
  assert.equal(
    f.nodes["auth-username-error"].textContent,
    f.messages.en.usernameRequired,
  );
  assert.equal(password.attributes["aria-invalid"], "true");
  username.value = "visitor";
  username.fire("input");
  assert.equal(username.attributes["aria-invalid"], "false");
  assert.equal(username.attributes["aria-describedby"], undefined);
  assert.equal(f.nodes["auth-username-error"].hidden, true);
  assert.equal(form.fire("submit"), true);
  assert.equal(f.document.activeElement, password);
  assert.equal(password.attributes["aria-describedby"], "auth-password-error");
  f.nodes["auth-lang"].value = "fr";
  f.nodes["auth-lang"].fire("change");
  assert.equal(
    f.nodes["auth-password-error"].textContent,
    f.messages.fr.passwordRequired,
  );
  assert.equal(f.document.activeElement, password);
  password.value = "synthetic value";
  password.fire("input");
  assert.equal(form.fire("submit"), false);
  assert.equal(f.nodes["auth-submit"].disabled, true);
  assert.equal(form.noValidate, true);
});
test("new error documents focus their explained heading, while preferences do not refocus", async () => {
  for (const kind of [
    "required",
    "credentials",
    "forbidden",
    "busy",
    "locked",
  ]) {
    const f = await fixture(kind);
    assert.equal(f.document.activeElement, f.nodes["auth-heading"], kind);
    f.nodes["auth-theme"].focus();
    f.nodes["auth-theme"].value = "cangqiu";
    f.nodes["auth-theme"].fire("change");
    assert.equal(f.document.activeElement, f.nodes["auth-theme"]);
  }
});

test("preferences preserve return intent without copying arbitrary query", async () => {
  const token = "b".repeat(48);
  for (const kind of ["login", "session", "credentials", "session-expired"]) {
    const f = await fixture(kind, token);
    const active = f.document.activeElement;
    const inputs = Object.values(f.nodes).filter((node) => node.ri);
    for (const locale of ["zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"])
      for (const theme of ["system", "molin", "jize", "cangqiu", "yaolu"]) {
        f.nodes["auth-lang"].value = locale;
        f.nodes["auth-theme"].value = theme;
        f.nodes["auth-preferences"].fire("submit");
        const query = `lang=${locale}&theme=${theme}`;
        assert.equal(
          f.nodes["auth-retry"].attributes.href,
          `/site/.happy-auth/login?${query}&ri=${token}`,
        );
        for (const form of inputs) {
          assert.equal(
            form.attributes.action,
            `${form.dataset.authPath}?${query}`,
          );
          assert.equal(form.ri.value, token);
          assert.ok(!form.attributes.action.includes("ri="));
        }
        assert.equal(f.document.activeElement, active);
      }
  }
  const invalid = await fixture("credentials", "evil&next=https://evil.test");
  assert.equal(
    invalid.nodes["auth-retry"].attributes.href,
    "/site/.happy-auth/login?lang=en&theme=system",
  );
});

test("continue and logout use independent pending states", async () => {
  for (const purpose of ["continue", "logout"]) {
    const f = await fixture("session", "b".repeat(48), true);
    const cont = f.nodes["continue-form"],
      logout = f.nodes["auth-form"];
    const first = purpose === "continue" ? cont : logout;
    const other = purpose === "continue" ? logout : cont;
    const firstButton = first.submit;
    assert.equal(cont.submit.textContent, f.messages.en.continueOriginal);
    assert.equal(logout.submit.textContent, f.messages.en.signOut);
    assert.equal(first.fire("submit"), false);
    assert.equal(cont.submit.disabled, true);
    assert.equal(logout.submit.disabled, true);
    assert.equal(first.attributes["aria-busy"], "true");
    assert.equal(other.attributes["aria-busy"], "false");
    assert.equal(
      firstButton.textContent,
      f.messages.en[
        purpose === "continue" ? "continuingOriginal" : "signingOut"
      ],
    );
    assert.equal(other.fire("submit"), true);
    f.nodes["auth-lang"].value = "fr";
    f.nodes["auth-lang"].fire("change");
    assert.equal(
      firstButton.textContent,
      f.messages.fr[
        purpose === "continue" ? "continuingOriginal" : "signingOut"
      ],
    );
    assert.equal(
      other.submit.textContent,
      f.messages.fr[purpose === "continue" ? "signOut" : "continueOriginal"],
    );
    assert.equal(cont.csrf.value, "continue-csrf");
    assert.equal(logout.csrf.value, "auth-csrf");
    f.listeners.pagehide();
    f.listeners.pageshow();
    for (const form of [cont, logout]) {
      assert.equal(form.submit.disabled, false);
      assert.equal(form.attributes["aria-busy"], "false");
      assert.equal(form.ri.value, "b".repeat(48));
    }
    assert.equal(other.fire("submit"), false);
  }
});

test("return recovery titles and heading focus use explicit catalog keys in all languages", async () => {
  for (const [kind, key] of [
    ["return-unavailable", "returnUnavailableTitle"],
    ["session-expired", "sessionExpiredTitle"],
  ]) {
    const f = await fixture(kind);
    assert.equal(f.document.activeElement, f.nodes["auth-heading"]);
    for (const locale of ["zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"]) {
      f.nodes["auth-lang"].focus();
      f.nodes["auth-lang"].value = locale;
      f.nodes["auth-lang"].fire("change");
      assert.ok(f.messages[locale][key]);
      assert.equal(f.document.title, f.messages[locale][key] + " · Happy");
      assert.equal(
        f.nodes["auth-heading"].textContent,
        f.messages[locale][key],
      );
      assert.equal(f.document.activeElement, f.nodes["auth-lang"]);
    }
  }
});
