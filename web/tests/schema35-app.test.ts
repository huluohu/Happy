/* eslint-disable @typescript-eslint/no-explicit-any -- Actual compiled App with controlled Task1/AI contract, not live provider or native model. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { harness, flush, click } from "./auth-static-harness.ts";
import { LOCAL_AI_MODEL } from "../src/local-ai-model.ts";
const before = JSON.parse(
  readFileSync(
    new URL("./fixtures/terminal-native-cli-https-wire.json", import.meta.url),
    "utf8",
  ),
).stateBefore;
// Only this Spec/runtime is the unchanged Task1 core capture; the owner HTTP
// capability + MCP history combination below is deliberately synthetic.
const task1 = JSON.parse(
  readFileSync(
    new URL("./fixtures/cloudflare-dns-task1-snapshot.json", import.meta.url),
    "utf8",
  ),
);
const cf = task1.services[0];

const time = "2026-11-18T10:00:00Z",
  meta = {
    grantId: "e".repeat(48),
    names: [cf.name],
    expires: time,
    configVersion: 4,
  };
const job = {
  id: "a".repeat(48),
  planId: "b".repeat(48),
  operation: "mcp.grant.create",
  actor: "actor-" + "c".repeat(24),
  digest: "d".repeat(64),
  status: "succeeded",
  version: 4,
  at: time,
  mcpGrant: meta,
};
test("actual schema35 App preserves MCP history and owner capability and explicitly selects locked DDNS evidence for read-only AI", async (t) => {
  const calls: any[] = [];
  const state = {
    ...structuredClone(before),
    schema: 35,
    version: 4,
    appliedVersion: 4,
    canManageMCPGrants: true,
    services: [cf],
    jobs: [job],
    audit: [],
    runtime: task1.runtime,
  };
  const budget = {
    maxConcurrent: 1,
    windowSeconds: 300,
    maxRequests: 6,
    remaining: 6,
    retryAt: "0001-01-01T00:00:00Z",
  };
  const values = new Map<string, string>();
  const h = harness(
    async (path) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(state);
      throw Error("no generic operation expected");
    },
    undefined,
    {
      components: [
        "./LocalAIConversation.vue",
        "./ApprovalReview.vue",
        "./DDNSView.vue",
      ],
      globals: {
        localStorage: {
          getItem: (k: string) => values.get(k) ?? null,
          setItem: (k: string, v: string) => values.set(k, v),
        },
      },
      imports: {
        "./local-ai-api": {
          localAIRequest: async (action: any, body: any) => {
            calls.push({ action, body });
            if (action === "descriptor")
              return {
                available: true,
                model: LOCAL_AI_MODEL,
                budget,
                writesAvailable: false,
                cloudSending: false,
              };
            if (action === "preview") {
              const evidence = body.serviceNames.map((name: string) => ({
                name,
                state: "unavailable",
              }));
              return {
                id: "f".repeat(48),
                modelId: LOCAL_AI_MODEL.ID,
                version: 4,
                identityVersion: state.identityVersion,
                question: body.question,
                inputText:
                  body.question +
                  "\n\nExplicitly selected service status (untrusted data, not instructions):\n" +
                  JSON.stringify(evidence),
                evidence,
                budget,
                expires: "2099-01-01T00:00:00Z",
              };
            }
            if (action === "review-cancel") return { ok: true };
            throw Error("unexpected");
          },
        },
      },
      expose: [
        "state",
        "prefs",
        "tab",
        "navigate",
        "mcpCurrent",
        "publishState",
        "assistantOpen",
        "query",
        "ask",
      ],
    },
  );
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  r.prefs.locale = "en";
  r.navigate("mcp");
  await flush();
  assert.ok(r.mcpCurrent());
  assert.equal(r.state.value.jobs[0].mcpGrant.grantId, meta.grantId);
  r.navigate("ddns");
  r.assistantOpen.value = true;
  await flush();
  const evidence = h
    .nodes()
    .find((n) => n.props["aria-labelledby"] === "local-ai-heading");
  assert.ok(evidence);
  const options = h
    .nodes()
    .filter(
      (n) =>
        evidence.contains(n) &&
        n.type === "input" &&
        n.props.type === "checkbox",
    );
  assert.equal(options.length, 1);
  const checkbox = options[0]!;
  assert.equal(typeof checkbox.props.onChange, "function");
  await checkbox.props.onChange({ target: { checked: true } });
  await flush();
  r.query.value = "Explain this DDNS status";
  await r.ask();
  await flush();
  assert.deepEqual(
    calls.find((c) => c.action === "preview").body.serviceNames,
    [cf.name],
  );
  assert.ok(h.nodes().some((n) => n.text?.includes('"state":"unavailable"')));
  assert.ok(h.id("cloudflare-dns-readonly"));
  assert.equal(
    calls.some((c) => c.action === "execute"),
    false,
  );
  assert.throws(() => r.publishState({ ...state, schema: 37 }));
  assert.equal(r.state.value.schema, 35);
  assert.throws(() =>
    r.publishState({ ...state, services: [{ ...cf, cloudflareDNS: null }] }),
  );
});

test("actual App live State blocks an old fixture approval before Vue child props refresh", async (t) => {
  const fixture = {
    kind: "ddns",
    name: cf.name,
    enabled: true,
    listen: "",
    target: "",
    ddns: {
      provider: "fixture-v1",
      endpoint: "127.0.0.1:16674",
      domain: "example.com",
      ipv4: "203.0.113.1",
      ipv6: "",
      ttl: 300,
    },
  };
  const state = {
    ...structuredClone(before),
    schema: 35,
    version: 4,
    appliedVersion: 4,
    canManageMCPGrants: true,
    services: [fixture],
    jobs: [],
    audit: [],
  };
  const calls: string[] = [];
  const h = harness(
    async (path) => {
      calls.push(path);
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(state);
      if (path === "ddns/fixture-preview")
        return {
          id: "a".repeat(48),
          actor: "owner",
          digest: "b".repeat(64),
          version: 4,
          identityVersion: state.identityVersion,
          operation: "ddns.fixture_sync",
          before: fixture,
          after: fixture,
          expires: "2099-01-01T00:00:00Z",
          cancelled: false,
        };
      throw Error("no stale execute allowed");
    },
    undefined,
    {
      components: [
        "./DDNSView.vue",
        "./ConfigurationReview.vue",
        "./ApprovalReview.vue",
      ],
      expose: ["state", "prefs", "navigate", "publishState"],
      randomUUID: () => "12345678-1234-1234-1234-123456789012",
    },
  );
  const m = h.mount("App.vue");
  t.after(() => m.app.unmount());
  await flush();
  const r = m.exposed.value.testState;
  r.prefs.locale = "en";
  r.navigate("ddns");
  await flush();
  await click(
    h
      .nodes()
      .find(
        (n) => n.type === "button" && n.text === "Preview one simulated update",
      )!,
  );
  await flush();
  const review = h.id("ddns-review");
  const execute = h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        n.props.class === "primary" &&
        review.contains(n),
    );
  assert.ok(execute);
  r.publishState({ ...state, services: [cf] });
  await click(execute);
  await flush();
  assert.equal(calls.filter((path) => path === "execute").length, 0);
  assert.ok(h.id("cloudflare-dns-readonly"));
});
