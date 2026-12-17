import test from "node:test";
import assert from "node:assert/strict";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import * as strings from "../src/locales.ts";
import type { Locale } from "../src/preferences.ts";

test("actual App keeps a typed sign-in draft and persisted locale when selected dictionary fails; retry commits once", async (t) => {
  const calls: string[] = [];
  const loads: Locale[] = [];
  const saved = new Map<string, string>();
  let settle: (() => void) | undefined;
  const host = harness(
    async (path) => {
      calls.push(path);
      if (path === "auth/mode") return { kind: "local-account" };
      const candidate = new Error("owned test signed out");
      throw candidate;
    },
    undefined,
    {
      globals: {
        localStorage: {
          getItem: (key: string) => saved.get(key) ?? null,
          setItem: (key: string, value: string) => saved.set(key, value),
        },
      },
      imports: {
        "./locales": {
          ...strings,
          prepareCentralLocale(locale: Locale): Promise<void> {
            loads.push(locale);
            if (loads.length === 1)
              return Promise.reject(new Error("owned dictionary unavailable"));
            return new Promise((resolve) => {
              settle = resolve;
            });
          },
        },
      },
    },
  );
  const view = host.mount("App.vue", {});
  t.after(() => view.app.unmount());
  await flush();
  const name = host.id("login-username");
  await set(name, "owned-local-draft");
  const beforeCalls = calls.length;
  await set(host.id("top-locale"), "fr");
  assert.deepEqual(loads, ["fr"]);
  assert.equal(host.id("language-load-error").props.role, "alert");
  assert.equal(host.id("top-locale").value, "zh-Hans");
  assert.equal(host.id("login-username"), name);
  assert.equal(name.value, "owned-local-draft");
  assert.equal(JSON.parse(saved.get("happy.preferences")!).locale, "zh-Hans");
  const retry = click(host.id("language-load-retry"));
  await flush();
  assert.ok(settle);
  assert.equal(host.id("top-locale").value, "zh-Hans");
  settle();
  await retry;
  await flush();
  assert.deepEqual(loads, ["fr", "fr"]);
  assert.equal(host.id("top-locale").value, "fr");
  assert.equal(JSON.parse(saved.get("happy.preferences")!).locale, "fr");
  assert.equal(host.id("login-username"), name);
  assert.equal(name.value, "owned-local-draft");
  assert.equal(calls.length, beforeCalls);
});

test("changing the theme in an older page does not erase another page's saved language on reload", async (t) => {
  const saved = new Map<string, string>();
  let storeWrites = true;
  const calls: string[] = [];
  const options = {
    globals: {
      localStorage: {
        getItem: (key: string) => saved.get(key) ?? null,
        setItem: (key: string, value: string) => {
          if (storeWrites) saved.set(key, value);
        },
      },
    },
    imports: {
      "./locales": {
        ...strings,
        prepareCentralLocale: async () => {},
      },
    },
  };
  function page() {
    const host = harness(
      async (path) => {
        calls.push(path);
        if (path === "auth/mode") return { kind: "local-account" };
        throw Error("no account or backend action expected");
      },
      undefined,
      options,
    );
    const view = host.mount("App.vue", {
      initialPreferences: { raw: saved.get("happy.preferences") ?? null },
    });
    t.after(() => view.app.unmount());
    return host;
  }
  const early = page(),
    later = page();
  await flush();
  const before = calls.length;
  await set(later.id("top-locale"), "fr");
  assert.equal(JSON.parse(saved.get("happy.preferences")!).locale, "fr");
  const approved = saved.get("happy.preferences");

  await set(early.id("top-theme"), "molin");
  assert.equal(early.id("top-theme").value, "molin");
  assert.equal(saved.get("happy.preferences"), approved);
  assert.equal(early.id("preferences-save-notice").props.role, "status");
  assert.equal(calls.length, before);

  const reopened = page();
  await flush();
  assert.equal(reopened.id("top-locale").value, "fr");
  assert.equal(reopened.id("top-theme").value, "jize");
  storeWrites = false;
  await set(reopened.id("top-theme"), "yaolu");
  assert.equal(saved.get("happy.preferences"), approved);
  assert.equal(reopened.id("preferences-save-notice").props.role, "status");
  storeWrites = true;
  await set(reopened.id("top-theme"), "molin");
  assert.equal(JSON.parse(saved.get("happy.preferences")!).theme, "molin");
  assert.equal(JSON.parse(saved.get("happy.preferences")!).locale, "fr");
  assert.ok(
    !reopened.nodes().some((n) => n.props.id === "preferences-save-notice"),
  );
});

test("actual App labels literary Chinese separately from modern Traditional Chinese", async (t) => {
  const host = harness(async (path) => {
    if (path === "auth/mode") return { kind: "local-account" };
    throw Error("no session expected");
  });
  const view = host.mount("App.vue", {
    initialPreferences: { raw: JSON.stringify({ locale: "lzh-Hant" }) },
  });
  t.after(() => view.app.unmount());
  await flush();
  const selector = host.id("top-locale");
  const root = selector.getRootNode().documentElement;
  assert.equal(selector.value, "lzh-Hant");
  assert.equal(root.lang, "lzh-Hant");
  for (const option of selector.children.filter(
    (node) => node.type === "option",
  )) {
    assert.equal(option.props.lang, option.props.value);
  }
  for (const locale of ["zh-Hant", "zh-Hans", "lzh-Hant"] as const) {
    await set(selector, locale);
    assert.equal(root.lang, locale);
  }
});
