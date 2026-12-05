import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { runInNewContext } from "node:vm";
import test from "node:test";
import { compileScript, parse } from "@vue/compiler-sfc";
import { createSSRApp } from "vue";
import { renderToString } from "@vue/server-renderer";
import ts from "typescript";
import * as model from "../src/schedule-model.ts";
import * as navigation from "../src/navigation-model.ts";
import * as gate from "../src/request-gate.ts";
import * as preferences from "../src/preferences.ts";
import { messages } from "../src/locales.ts";
const require = createRequire(import.meta.url);
function component(file: string) {
  const { descriptor } = parse(
    readFileSync(new URL("../src/" + file, import.meta.url), "utf8"),
  );
  const compiled = compileScript(descriptor, {
    id: file,
    inlineTemplate: true,
  });
  const code = ts.transpileModule(compiled.content, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
    },
  }).outputText;
  const exports: Record<string, unknown> = {};
  runInNewContext(code, {
    exports,
    Intl,
    Date,
    require: (name: string) => {
      if (name === "vue") return require("vue");
      if (name === "./api")
        return {
          api: () => {
            throw new Error("SSR must not send requests");
          },
          APIError: Error,
          authenticationTransaction: () => {
            throw new Error("SSR must not send requests");
          },
        };
      if (name === "./schedule-model") return model;
      if (name === "./request-gate") return gate;
      if (name === "./navigation-model") return navigation;
      if (name === "./preferences") return preferences;
      if (name === "./locales") return { messages };
      if (name === "./ApprovalReview.vue")
        return { default: component("ApprovalReview.vue") };
      throw new Error("unexpected dependency " + name);
    },
  });
  return exports.default as Parameters<typeof createSSRApp>[0];
}
const view = component("ScheduleView.vue");
const base = {
  version: 2,
  identityVersion: 1,
  writeBlocked: false,
  services: [{ name: "owned-web" }],
};
async function render(
  locale: preferences.Locale,
  owner: boolean,
  recovery: model.ScheduleRecovery | null = null,
) {
  return renderToString(
    createSSRApp(view, {
      locale,
      state: { ...base, canManageSchedules: owner },
      active: true,
      blocked: false,
      recovery,
    }),
  );
}
test("actual schedule editor and safe defaults render in all six locales; viewers never receive editor controls", async () => {
  for (const locale of preferences.locales) {
    const owner = await render(locale, true);
    assert.ok(owner.includes(messages[locale].schedulePassive));
    assert.ok(owner.includes(messages[locale].scheduleName));
    assert.ok(owner.includes(messages[locale].accessService));
    assert.ok(owner.includes(messages[locale].scheduleRules));
    assert.match(owner, /id="schedule-name"/);
    assert.match(owner, /id="schedule-until"/);
    assert.match(owner, /value="UTC"/);
    assert.match(owner, /value="60"/);
    assert.doesNotMatch(owner, /<input[^>]+type="checkbox"[^>]+checked/);
    assert.ok(owner.includes("owned-web"));
    const viewer = await render(locale, false);
    assert.doesNotMatch(viewer, /id="schedule-(?:name|preview|until|service)"/);
    assert.ok(viewer.includes(messages[locale].scheduleRunLimit));
  }
});
test("restored evidence renders checking and unknown review without execute or cancel authority", async () => {
  const d = { ...model.scheduleDraft(), name: "status", service: "owned-web" };
  const recovery = {
    key: "private-original-key",
    plan: {
      id: "p",
      version: 1,
      configVersion: 2,
      before: null,
      after: model.scheduleSpec(d),
      expires: "2020-01-01T00:00:00Z",
    },
  };
  for (const locale of preferences.locales) {
    const html = await render(locale, true, recovery);
    assert.match(html, /id="schedule-receipt"/);
    assert.match(html, /id="schedule-review"/);
    assert.ok(html.includes(messages[locale].scheduleRecovery));
    assert.doesNotMatch(html, /private-original-key/);
    assert.doesNotMatch(html, new RegExp(">" + messages[locale].execute + "<"));
    assert.doesNotMatch(html, new RegExp(">" + messages[locale].cancel + "<"));
  }
});

test("cron review preserves expression, zone, migration warning and server next time in all six locales", async () => {
  const d = {
    ...model.scheduleDraft(),
    name: "cron-status",
    service: "owned-web",
    mode: "cron" as const,
    zone: "Asia/Shanghai",
    expression: "*/5 9-17 * * 1-5",
  };
  const recovery = {
    key: "cron-recovery",
    plan: {
      id: "cron-plan",
      version: 1,
      configVersion: 2,
      before: null,
      after: model.scheduleSpec(d),
      expires: "2020-01-01T00:00:00Z",
      nextAt: "2026-11-19T01:05:00Z",
    },
  };
  for (const locale of preferences.locales) {
    const html = await render(locale, true, recovery);
    assert.ok(html.includes(messages[locale].scheduleCron));
    assert.ok(html.includes(messages[locale].scheduleCronStorage));
    assert.ok(html.includes("*/5 9-17 * * 1-5"));
    assert.ok(html.includes("Asia/Shanghai"));
    assert.ok(html.includes('datetime="2026-11-19T01:05:00Z"'));
  }
});
