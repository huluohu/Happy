/* eslint-disable @typescript-eslint/no-explicit-any -- Mounted actual App owns session, route and queue boundaries. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";
import { locales, themes } from "../src/preferences.ts";
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v));
const cfg = {
  providerID: "owned",
  issuer: "https://issuer.invalid",
  clientID: "happy",
  redirectURI: "http://127.0.0.1:16666/api/oidc/callback",
  authorizationEndpoint: "https://issuer.invalid/authorize",
  tokenEndpoint: "https://issuer.invalid/token",
  jwksURI: "https://issuer.invalid/keys",
  algorithms: ["RS256"],
  clientAuth: "none",
  requireResponseIssuer: true,
};
const provider = {
  config: cfg,
  pins: {
    "https://issuer.invalid/.well-known/openid-configuration": ["127.0.0.1"],
    "https://issuer.invalid/token": ["127.0.0.1"],
    "https://issuer.invalid/keys": ["127.0.0.1"],
  },
  enabled: true,
  revision: 1,
};
function setup(t: test.TestContext, anonymous = false) {
  const owner = {
    id: "c".repeat(64),
    username: "existing-owner",
    displayName: "Existing Owner",
    role: "owner",
    scoped: false,
    serviceNames: [],
    disabled: false,
    deleted: false,
    revision: 1,
    authVersion: 1,
  };
  const current: any = {
    schema: 21,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    identityVersion: 4,
    version: 7,
    appliedVersion: 7,
    writeBlocked: false,
    canWrite: true,
    canManageAccounts: true,
    canEditProfile: true,
    services: [],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
  };
  const calls: { path: string; body: any }[] = [],
    navigation: string[] = [];
  let authenticated = !anonymous;
  const h = harness(
    async (path, body) => {
      calls.push({ path, body: clone(body ?? null) });
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") {
        if (!authenticated) throw new APIError("unauthorized");
        return clone(current);
      }
      if (path === "account/list")
        return {
          identityVersion: 4,
          accounts: [owner],
          canWriteCredentials: false,
        };
      if (path === "oidc/configuration")
        return {
          version: 1,
          providers: [clone(provider)],
          mappings: [],
          credentialResolverAvailable: false,
        };
      if (path === "oidc/providers")
        return [
          {
            providerID: "owned",
            issuer: cfg.issuer,
            redirectURI: cfg.redirectURI,
          },
        ];
      if (path === "oidc/begin") {
        const state = "s".repeat(43),
          q = new URLSearchParams({
            response_type: "code",
            client_id: "happy",
            redirect_uri: cfg.redirectURI,
            scope: "openid",
            state,
            nonce: "n".repeat(43),
            code_challenge: "c".repeat(43),
            code_challenge_method: "S256",
          });
        return {
          url: cfg.authorizationEndpoint + "?" + q,
          state,
          expiresAt: new Date(Date.now() + 120000).toISOString(),
        };
      }
      if (path === "oidc/cancel") return { cancelled: true };
      if (path === "logout") {
        authenticated = false;
        return { ok: true };
      }
      throw Error("unexpected " + path);
    },
    undefined,
    {
      components: ["./OIDCManagement.vue", "./OIDCLogin.vue"],
      routes: ["auth"],
      api: { APIError },
      navigate: (url) => navigation.push(url),
      expose: [
        "state",
        "authenticated",
        "tab",
        "navigate",
        "publishState",
        "oidcContext",
        "oidcIntentEpoch",
        "mutations",
        "moduleEvents",
        "oidcEvents",
        "busy",
        "prefs",
      ],
    },
  );
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  return {
    h,
    v,
    current,
    calls,
    navigation,
    root: () => v.exposed.value.testState,
  };
}
test("actual App mounts owner OIDC configuration and existing-account mapping without promoting viewer access", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-auth"));
  await flush();
  assert.equal(x.root().tab.value, "auth");
  assert.ok(x.h.id("oidc-heading"));
  assert.ok(x.calls.some((c) => c.path === "account/list"));
  assert.ok(x.calls.some((c) => c.path === "oidc/configuration"));
  await set(x.h.id("oidc-mode"), "mapping");
  assert.ok(
    x.h
      .id("oidc-account")
      .options?.some((n) => text(n).includes("existing-owner")),
  );
  x.current.canManageAccounts = false;
  x.current.canWrite = false;
  x.current.ownerStamp = "d".repeat(64);
  x.current.identityVersion = 5;
  x.root().publishState(clone(x.current));
  await flush();
  assert.equal(x.root().tab.value, "overview");
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "oidc-current-password"),
    false,
  );
  await click(x.h.id("nav-auth"));
  assert.equal(x.root().tab.value, "overview");
});
test("actual anonymous App keeps local sign-in and only Continue starts provider navigation", async (t) => {
  const x = setup(t, true);
  await flush();
  assert.ok(x.h.id("login-username"));
  assert.ok(x.h.id("login-password"));
  await click(x.h.id("oidc-login-begin"));
  assert.equal(x.navigation.length, 0);
  await click(x.h.id("oidc-login-continue"));
  assert.equal(x.navigation.length, 1);
  assert.ok(x.navigation[0]?.startsWith(cfg.authorizationEndpoint + "?"));
  assert.equal(x.root().busy.value, true);
});
test("all six languages and four themes keep actual OIDC owner forms mounted without resubmission", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-auth"));
  await flush();
  await set(x.h.id("oidc-client-id"), "retained-draft");
  const reads = x.calls.length;
  for (const locale of locales)
    for (const theme of themes) {
      x.root().prefs.locale = locale;
      x.root().prefs.theme = theme;
      await flush();
      assert.equal(x.h.id("oidc-client-id").value, "retained-draft");
      assert.ok(text(x.h.id("oidc-heading")).trim());
      assert.equal(x.calls.length, reads);
    }
});

test("actual App generic state reconciliation cannot clear an OIDC receipt before its typed owner", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-auth"));
  await flush();
  const root = x.root(),
    events = root.moduleEvents("oidc");
  events.receipt("d".repeat(48));
  events["mutation-state"](false, true, false);
  x.current.jobs = [
    {
      id: "f".repeat(48),
      planId: "d".repeat(48),
      actor: "other",
      operation: "identity.oidc.provider",
      digest: "x".repeat(64),
      version: 7,
      at: new Date().toISOString(),
      status: "succeeded",
    },
  ];
  await root.publishState(clone(x.current));
  // refresh() owns the real reconciliation call.
  await root.moduleEvents("oidc").refresh();
  await flush();
  assert.equal(root.mutations.modules.oidc.unknown, true);
  assert.equal(root.mutations.modules.oidc.receipt, "d".repeat(48));
});

test("actual App retains multiple OIDC typed receipts across same-owner new-session readback without restoring plans", async (t) => {
  const x = setup(t);
  await flush();
  await click(x.h.id("nav-auth"));
  await flush();
  const r = x.root(),
    events = r.oidcEvents();
  const a = {
    module: "oidc",
    ownerStamp: x.current.ownerStamp,
    identityVersion: 4,
    planId: "d".repeat(48),
    digest: "e".repeat(64),
    operation: "identity.oidc.provider",
    version: 7,
  };
  const b = { ...a, planId: "a".repeat(48) };
  events.evidence(a);
  events.evidence(b);
  x.current.sessionStamp = "f".repeat(64);
  x.current.identityVersion = 5;
  const j = {
    id: "1".repeat(48),
    planId: a.planId,
    actor: "actor-" + "c".repeat(24),
    digest: a.digest,
    operation: a.operation,
    version: a.version,
    at: "2026-11-17T00:00:00Z",
    status: "succeeded",
  };
  x.current.jobs = [j];
  await r.publishState(clone(x.current));
  await flush();
  assert.equal(r.mutations.modules.oidc.evidence.length, 1);
  assert.equal(r.mutations.unknown, true);
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "oidc-review"),
    false,
  );
  x.current.jobs = [j, { ...j, id: "2".repeat(48), planId: b.planId }];
  await r.publishState(clone(x.current));
  await flush();
  assert.equal(r.mutations.modules.oidc.evidence.length, 0);
  assert.equal(r.mutations.unknown, false);
});
