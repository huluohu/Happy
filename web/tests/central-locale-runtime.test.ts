import test from "node:test";
import assert from "node:assert/strict";
import {
  createCentralLocaleCatalog,
  createCentralLocaleBootstrap,
  createLatestLocaleChoice,
  fetchCentralLocaleAsset,
} from "../src/central-locale-runtime.ts";
import { locales, readPreferences, type Locale } from "../src/preferences.ts";

function deferred<T>() {
  let resolve!: (value: T) => void, reject!: (reason: unknown) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}

test("one requested locale only; exact keys and deduplicated resolution while unloaded membership remains synchronous", async () => {
  const calls: Locale[] = [];
  const strings = deferred<unknown>();
  const catalog = createCentralLocaleCatalog(
    ["preview", "optional"],
    (locale) => {
      calls.push(locale);
      return strings.promise;
    },
  );
  assert.ok("preview" in catalog.messages.en);
  assert.equal(Object.hasOwn(catalog.messages.en, "unknown"), false);
  const a = catalog.prepare("zh-Hans");
  const b = catalog.prepare("zh-Hans");
  assert.equal(a, b);
  await Promise.resolve();
  assert.deepEqual(calls, ["zh-Hans"]);
  strings.resolve({
    locale: "zh-Hans",
    messages: { preview: "预览", optional: "" },
  });
  await a;
  assert.equal(catalog.messages["zh-Hans"].preview, "预览");
  assert.equal(catalog.messages["zh-Hans"].optional, "");
  assert.deepEqual(calls, ["zh-Hans"]);
});

test("a failed or mismatched catalogue does not publish and may be retried", async () => {
  let attempts = 0;
  const c = createCentralLocaleCatalog(["title"], async () => {
    attempts++;
    return attempts === 1
      ? { locale: "fr", messages: { missing: "title" } }
      : attempts === 2
        ? { locale: "en", messages: { title: "Title" } }
        : { locale: "fr", messages: { title: "Titre" } };
  });
  await assert.rejects(c.prepare("fr"));
  assert.ok("title" in c.messages.fr);
  assert.equal(c.messages.fr.title, "");
  await assert.rejects(c.prepare("fr"));
  assert.equal(c.messages.fr.title, "");
  await c.prepare("fr");
  assert.equal(c.messages.fr.title, "Titre");
  assert.equal(attempts, 3);
});

test("only the latest choice is committed; failure, rapid switches and shutdown do not change preference", async () => {
  const wait = new Map(locales.map((locale) => [locale, deferred<void>()]));
  const commits: Locale[] = [];
  let current: Locale = "zh-Hans";
  const change = createLatestLocaleChoice(
    (locale) => wait.get(locale)!.promise,
    () => current,
    (locale) => {
      current = locale;
      commits.push(locale);
    },
  );
  const stale = change.select("fr");
  const currentRequest = change.select("en");
  wait.get("fr")!.resolve();
  assert.equal(await stale, "superseded");
  wait.get("en")!.reject(new Error("owned loader fixture"));
  assert.equal(await currentRequest, "failed");
  assert.deepEqual(commits, []);
  const available = change.select("eo");
  wait.get("eo")!.resolve();
  assert.equal(await available, "committed");
  const pending = change.select("zh-Hant");
  change.dispose();
  wait.get("zh-Hant")!.resolve();
  assert.equal(await pending, "superseded");
  assert.deepEqual(commits, ["eo"]);
});

test("retry reissues only the attempted immutable asset and leaves credentials entirely out", async () => {
  const requests: { url: unknown; init?: RequestInit }[] = [];
  const fetcher: typeof fetch = async (url, init) => {
    requests.push({ url, init });
    if (requests.length === 1)
      return new Response("not available", {
        status: 404,
        headers: { "Content-Type": "text/plain" },
      });
    return new Response(
      JSON.stringify({ locale: "fr", messages: { title: "Titre" } }),
      {
        headers: { "Content-Type": "application/json" },
      },
    );
  };
  const c = createCentralLocaleCatalog(["title"], (locale) =>
    fetchCentralLocaleAsset(
      "/assets/central-locale-" + locale + "-unit.json",
      fetcher,
    ),
  );
  await assert.rejects(c.prepare("fr"));
  await c.prepare("fr");
  assert.equal(c.messages.fr.title, "Titre");
  assert.deepEqual(
    requests.map(({ url }) => url),
    [
      "/assets/central-locale-fr-unit.json",
      "/assets/central-locale-fr-unit.json",
    ],
  );
  assert.ok(
    requests.every(
      ({ init }) =>
        init?.credentials === "omit" &&
        init.cache === "no-store" &&
        init.mode === "same-origin" &&
        init.redirect === "error",
    ),
  );
});

test("default or each saved valid locale loads exactly itself before one mount; retry preserves saved choice", async () => {
  for (const saved of [
    null,
    ...locales.map((locale) => JSON.stringify({ locale })),
  ]) {
    const picked = readPreferences(saved).locale;
    assert.equal(picked, saved === null ? "zh-Hans" : JSON.parse(saved).locale);
    const calls: Locale[] = [];
    let mounts = 0;
    let failures = 0;
    const gate = deferred<void>();
    const boot = createCentralLocaleBootstrap(
      picked,
      (locale) => {
        calls.push(locale);
        return calls.length === 1 ? gate.promise : Promise.resolve();
      },
      () => {
        mounts++;
      },
      () => {
        failures++;
      },
    );
    const initial = boot();
    assert.equal(boot(), initial);
    await Promise.resolve();
    assert.deepEqual(calls, [picked]);
    assert.equal(mounts, 0);
    gate.reject(new Error("owned bootstrap failure fixture"));
    await initial;
    assert.equal(mounts, 0);
    assert.equal(failures, 1);
    await boot();
    await boot();
    assert.deepEqual(calls, [picked, picked]);
    assert.equal(mounts, 1);
  }
});

test("all selected feature dictionaries publish atomically or retain one exact retry", async () => {
  let next: Record<string, unknown> = {
    locale: "fr",
    messages: { action: "action-fr" },
    features: {
      fileMessages: { retry: "retry-fr" },
      wafMessages: { review: false },
      oidcMessages: { signIn: "sign-in-fr" },
      passkeyMessages: { cancel: "cancel-fr" },
    },
  };
  const requests: Locale[] = [];
  const catalog = createCentralLocaleCatalog(
    ["action"],
    async (locale) => {
      requests.push(locale);
      return structuredClone(next);
    },
    {
      fileMessages: ["retry"],
      wafMessages: ["review"],
      oidcMessages: ["signIn"],
      passkeyMessages: ["cancel"],
    },
  );
  const original = catalog.messages.fr;
  await assert.rejects(catalog.prepare("fr"));
  assert.equal(catalog.messages.fr, original);
  assert.equal(catalog.features.fileMessages.fr.retry, "");
  assert.equal(catalog.features.oidcMessages.fr.signIn, "");
  assert.equal(catalog.features.passkeyMessages.fr.cancel, "");
  next = {
    ...next,
    features: {
      ...(next.features as Record<string, unknown>),
      wafMessages: { review: "review-fr", extra: "unexpected" },
    },
  };
  await assert.rejects(catalog.prepare("fr"));
  assert.equal(catalog.messages.fr, original);
  next = {
    ...next,
    features: {
      ...(next.features as Record<string, unknown>),
      wafMessages: { review: "review-fr" },
    },
  };
  const pending = catalog.prepare("fr");
  assert.equal(catalog.prepare("fr"), pending);
  await pending;
  assert.equal(catalog.messages.fr.action, "action-fr");
  assert.equal(catalog.features.fileMessages.fr.retry, "retry-fr");
  assert.equal(catalog.features.wafMessages.fr.review, "review-fr");
  assert.equal(catalog.features.oidcMessages.fr.signIn, "sign-in-fr");
  assert.equal(catalog.features.passkeyMessages.fr.cancel, "cancel-fr");
  assert.equal(catalog.features.fileMessages.en.retry, "");
  await catalog.prepare("fr");
  assert.deepEqual(requests, ["fr", "fr", "fr"]);
});
