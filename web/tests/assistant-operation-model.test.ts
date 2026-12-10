import test from "node:test";
import assert from "node:assert/strict";
import { locales, readPreferences, safeName } from "../src/preferences.ts";
import {
  parseAssistantCommand,
  assistantCommandText,
  resolveAssistantService,
  resolveAssistantServiceStatus,
  previewAssistantPreference,
  preferencePreviewCurrent,
} from "../src/assistant-operation-model.ts";
const prefs = readPreferences(null);
test("all six explicit templates yield one target intent, never toggle or model instructions", () => {
  for (const locale of locales) {
    for (const intent of [
      { kind: "service.set-enabled", name: "alpha", enabled: true },
      { kind: "service.set-enabled", name: "alpha", enabled: false },
      { kind: "service.status", name: "alpha" },
      { kind: "service.set-tcp-idle", name: "alpha", seconds: 17 },
      { kind: "preferences.set-name", name: "墨麟" },
      { kind: "preferences.set-candidate", candidate: "baize" },
      { kind: "preferences.set-theme", theme: "molin" },
    ] as const) {
      const text = assistantCommandText(locale, intent);
      assert.deepEqual(
        parseAssistantCommand({ source: "user", text }, locale),
        { kind: "intent", intent },
      );
      assert.equal(
        parseAssistantCommand({ source: "assistant", text }, locale).kind,
        "unsupported",
      );
      assert.equal(
        parseAssistantCommand(
          { source: "user", text: '{"command":' + JSON.stringify(text) + "}" },
          locale,
        ).kind,
        "unsupported",
      );
    }
  }
});
test("service command is anchored and does not split multi-action, interpolate, infer target, or confirm an old review", () => {
  for (const text of [
    "Enable service alpha; Disable service beta",
    "Enable service alpha\nDisable service beta",
    "Enable service *",
    "Enable service alpha && curl x",
    "yes",
    "confirm",
    "停用全部",
    "换成墨麟",
  ])
    assert.notEqual(
      parseAssistantCommand({ source: "user", text }, "en").kind,
      "intent",
    );
  assert.equal(
    parseAssistantCommand(
      { source: "user", text: "Enable service alpha", token: "x" },
      "en",
    ).kind,
    "unsupported",
  );
});
test("single current TCP/UDP resolution preserves all source fields and repeats are no-op, not toggles", () => {
  for (const kind of ["tcp", "udp"] as const) {
    const source = {
      name: "alpha",
      kind,
      enabled: false,
      listen: "127.0.0.1:18080",
      target: "127.0.0.1:19090",
      networkPolicy: {
        mode: "private-v1" as const,
        sourceCIDRs: ["127.0.0.1/32"],
        targetCIDR: "127.0.0.1/32",
      },
    };
    const intent = {
      kind: "service.set-enabled" as const,
      name: "alpha",
      enabled: true,
    };
    const result = resolveAssistantService(intent, [source]);
    assert.equal(result.kind, "change");
    if (result.kind !== "change") throw Error();
    assert.deepEqual(result.after, { ...source, enabled: true });
    assert.deepEqual(result.before, source);
    result.after.networkPolicy!.sourceCIDRs.push("10.0.0.0/8");
    assert.equal(source.networkPolicy.sourceCIDRs.length, 1);
    assert.equal(
      resolveAssistantService(intent, [{ ...source, enabled: true }]).kind,
      "unchanged",
    );
    assert.equal(source.enabled, false);
  }
  const intent = {
    kind: "service.set-enabled" as const,
    name: "hidden",
    enabled: false,
  };
  assert.equal(resolveAssistantService(intent, []).kind, "unavailable");
  const http = {
    name: "hidden",
    kind: "http" as const,
    enabled: true,
    listen: ":8080",
    target: "127.0.0.1:80",
  };
  assert.equal(resolveAssistantService(intent, [http]).kind, "unavailable");
  assert.equal(
    resolveAssistantService(intent, [
      { ...http, kind: "tcp" },
      { ...http, kind: "tcp" },
    ]).kind,
    "unavailable",
  );
});
test("preference review shows actual 32-codepoint Cc/Cf-cleaned value, preserves spaces and binds exact baseline/revision", () => {
  const raw = "  墨\u202e麟\n" + "🐉".repeat(40) + "  ";
  const preview = previewAssistantPreference(
    { kind: "preferences.set-name", name: raw },
    prefs,
    4,
  );
  assert.equal(preview.after.name, safeName(raw));
  assert.equal(preview.normalized, true);
  assert.equal(Array.from(preview.after.name).length, 32);
  assert.equal(preview.after.name.startsWith("  "), true);
  assert.equal(preview.before.name, prefs.name);
  assert.equal(preferencePreviewCurrent(preview, prefs, 4), true);
  assert.equal(preferencePreviewCurrent(preview, prefs, 5), false);
  assert.equal(
    preferencePreviewCurrent(preview, { ...prefs, theme: "molin" }, 4),
    false,
  );
  assert.equal(prefs.name, "");
  const empty = previewAssistantPreference(
    { kind: "preferences.set-name", name: "" },
    { ...prefs, name: "custom" },
    4,
  );
  assert.equal(empty.after.name, "");
  assert.equal(empty.changed, true);
  for (const bad of [
    { kind: "preferences.set-theme", theme: "evil" },
    { kind: "preferences.set-candidate", candidate: "dragon" },
    { kind: "preferences.set-name", name: null },
    { kind: "preferences.set-name", name: "ok", token: "hidden" },
  ])
    assert.throws(() => previewAssistantPreference(bad, prefs, 4));
});

test("service status returns only the exact authorized name and enabled flag", () => {
  const intent = { kind: "service.status", name: "team-web" };
  const row = {
    name: "team-web",
    kind: "http" as const,
    enabled: true,
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
  };
  assert.deepEqual(resolveAssistantServiceStatus(intent, [row]), {
    name: "team-web",
    enabled: true,
  });
  assert.equal(resolveAssistantServiceStatus(intent, []), null);
  assert.equal(resolveAssistantServiceStatus(intent, [row, row]), null);
  assert.equal(
    resolveAssistantServiceStatus({ ...intent, name: "TEAM-WEB" }, [row]),
    null,
  );
  assert.equal(
    resolveAssistantServiceStatus({ ...intent, enabled: false }, [row]),
    null,
  );
  for (const text of [
    "Show service status *",
    "Show service status team-web; Enable service team-web",
  ]) {
    assert.equal(
      parseAssistantCommand({ source: "user", text }, "en").kind,
      "unsupported",
    );
  }
});

test("assistant can review one TCP idle value only for an owner and an existing plain stopped loopback rule", () => {
  const source = {
    kind: "tcp" as const,
    name: "alpha",
    enabled: false,
    listen: "127.0.0.1:18181",
    target: "127.0.0.1:19191",
    tcpMaxConnections: 9,
    tcpIdleSeconds: 17,
  };
  const requested = {
    kind: "service.set-tcp-idle",
    name: "alpha",
    seconds: 123,
  };
  const owner = { owner: true };
  const result = resolveAssistantService(requested, [source], owner);
  assert.equal(result.kind, "change");
  if (result.kind !== "change") return;
  assert.deepEqual(result.before, source);
  assert.deepEqual(result.after, { ...source, tcpIdleSeconds: 123 });
  assert.equal(
    resolveAssistantService(requested, [result.after], owner).kind,
    "unchanged",
  );
  for (const rule of [
    { ...source, enabled: true },
    { ...source, kind: "udp" as const },
    { ...source, listen: "0.0.0.0:18181" },
    { ...source, target: "192.0.2.3:19191" },
    { ...source, target: "127.0.0.1:65536" },
    { ...source, httpHost: "t.invalid" },
  ])
    assert.equal(
      resolveAssistantService(requested, [rule], owner).kind,
      "unavailable",
    );
  assert.equal(
    resolveAssistantService(requested, [source], { owner: false }).kind,
    "unavailable",
  );
  assert.equal(
    resolveAssistantService(requested, [source, source], owner).kind,
    "unavailable",
  );
  for (const seconds of [0, 301, 1.5]) {
    assert.equal(
      resolveAssistantService({ ...requested, seconds }, [source], owner).kind,
      "unavailable",
    );
    assert.equal(
      parseAssistantCommand(
        { source: "user", text: "Set TCP idle timeout alpha " + seconds },
        "en",
      ).kind,
      "unavailable",
    );
  }
});

test("service listener evidence requires an already authorized exact name and matching applied snapshot", () => {
  const intent = { kind: "service.status", name: "owned-tcp" };
  const service = {
    name: "owned-tcp",
    enabled: false,
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
  };
  const evidence = {
    version: 8,
    appliedVersion: 8,
    writeBlocked: false,
    runtime: { "owned-tcp": "stopped" },
  };
  assert.deepEqual(resolveAssistantServiceStatus(intent, [service], evidence), {
    name: "owned-tcp",
    enabled: false,
    listener: "stopped",
  });
  assert.equal(resolveAssistantServiceStatus(intent, [], evidence), null);
  assert.equal(
    resolveAssistantServiceStatus(intent, [service], {
      ...evidence,
      appliedVersion: 0,
      runtime: { "owned-tcp": "failed" },
    })?.listener,
    "unconfirmed",
  );
  assert.equal(
    resolveAssistantServiceStatus(intent, [service], {
      ...evidence,
      writeBlocked: true,
    })?.listener,
    "unavailable",
  );
  assert.equal(
    resolveAssistantServiceStatus(intent, [service, service], evidence),
    null,
  );
  assert.equal(
    resolveAssistantServiceStatus(intent, [service], {
      ...evidence,
      runtime: Object.create({ "owned-tcp": "listening" }),
    })?.listener,
    "unavailable",
  );
  assert.equal(
    resolveAssistantServiceStatus(
      intent,
      [{ ...service, kind: "wol" }],
      evidence,
    )?.listener,
    undefined,
  );
});
