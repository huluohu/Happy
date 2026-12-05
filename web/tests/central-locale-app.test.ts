import test from "node:test";
import assert from "node:assert/strict";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import * as strings from "../src/locales.ts";
import type { Locale } from "../src/preferences.ts";

test("actual App keeps a typed sign-in draft and persisted locale when selected dictionary fails; retry commits once", async (t) => {
  const calls: string[] = [];
  const loads: Locale[] = [];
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
  assert.equal(JSON.parse(host.storage.at(-1)!).locale, "zh-Hans");
  const retry = click(host.id("language-load-retry"));
  await flush();
  assert.ok(settle);
  assert.equal(host.id("top-locale").value, "zh-Hans");
  settle();
  await retry;
  await flush();
  assert.deepEqual(loads, ["fr", "fr"]);
  assert.equal(host.id("top-locale").value, "fr");
  assert.equal(JSON.parse(host.storage.at(-1)!).locale, "fr");
  assert.equal(host.id("login-username"), name);
  assert.equal(name.value, "owned-local-draft");
  assert.equal(calls.length, beforeCalls);
});
