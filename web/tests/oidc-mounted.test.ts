import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import { APIError, type State } from "../src/api.ts";
import { messages } from "../src/locales.ts";
import type { OIDCSessionContext } from "../src/oidc-model.ts";
const copy = <T>(v: T): T => JSON.parse(JSON.stringify(v));
const context: OIDCSessionContext = {
  sessionStamp: "a".repeat(64),
  ownerStamp: "b".repeat(64),
  identityVersion: 4,
};
const config = {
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
  config,
  pins: {
    "https://issuer.invalid/.well-known/openid-configuration": ["127.0.0.1"],
    "https://issuer.invalid/token": ["127.0.0.1"],
    "https://issuer.invalid/keys": ["127.0.0.1"],
  },
  enabled: true,
  revision: 2,
};
const snapshot = {
  version: 2,
  providers: [provider],
  mappings: [],
  credentialResolverAvailable: false,
};
const state = {
  ...context,
  version: 7,
  writeBlocked: false,
  canManageAccounts: true,
  jobs: [],
  services: [],
} as unknown as State;
const account = {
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
function label(n: N): string {
  return (n.text ?? "") + n.children.map(label).join("");
}
function confirmation(host: ReturnType<typeof harness>, word: string) {
  const node = host
    .nodes()
    .find((n) => n.type === "button" && label(n).trim() === word);
  assert.ok(node, word);
  return node;
}
async function setup() {
  const calls: { path: string; body: unknown }[] = [],
    events: string[] = [];
  let live = copy(context);
  let result: unknown;
  let queueGate: (() => Promise<void>) | undefined;
  let respond: ((path: string, body: unknown) => Promise<unknown>) | undefined;
  const host = harness(
    async (path, body) => {
      calls.push({ path, body: copy(body ?? null) });
      if (respond) return respond(path, body);
      if (path === "oidc/configuration") return copy(snapshot);
      if (path === "oidc/provider-preview") {
        const b = body as Record<string, unknown>;
        result = {
          id: "d".repeat(48),
          actor: account.id,
          operation: "identity.oidc.provider",
          version: 7,
          identityVersion: 4,
          oidcVersion: 2,
          providerBefore: copy(provider),
          providerAfter: {
            config: b.config,
            pins: b.pins,
            enabled: b.enabled,
            revision: 3,
          },
          digest: "e".repeat(64),
          expires: new Date(Date.now() + 120000).toISOString(),
        };
        return copy(result);
      }
      if (path === "oidc/execute") {
        const p = result as Record<string, unknown>;
        return {
          id: "f".repeat(48),
          planId: p.id,
          actor: p.actor,
          at: "2026-11-17T00:00:00Z",
          operation: p.operation,
          digest: p.digest,
          version: 7,
          status: "succeeded",
        };
      }
      return { cancelled: true };
    },
    async (action, current) => {
      events.push("queued");
      await queueGate?.();
      if (current && !current()) throw new APIError("unauthorized");
      return action();
    },
    { api: { APIError }, randomUUID: () => "execution-key" },
  );
  const view = host.mount("OIDCManagement.vue", {
    locale: "en",
    state: copy(state),
    active: true,
    blocked: false,
    accounts: {
      identityVersion: 4,
      accounts: [account],
      canWriteCredentials: false,
    },
    currentContext: () => live,
    onUnauthorized: () => events.push("unauthorized"),
  });
  await flush();
  return {
    host,
    view,
    calls,
    events,
    setLive: (value: OIDCSessionContext) => {
      live = value;
    },
    queue: (f: typeof queueGate) => {
      queueGate = f;
    },
    respond: (f: typeof respond) => {
      respond = f;
    },
  };
}
test("mounted OIDC manager uses exact approval and clears current password without rendering it", async () => {
  const { host, view, calls, events } = await setup();
  try {
    await set(host.id("oidc-client-id"), "revised-client");
    await set(host.id("oidc-current-password"), "synthetic-current-secret");
    await click(host.id("oidc-preview"));
    assert.equal(host.id("oidc-current-password").value, "");
    assert.ok(
      !host.nodes().some((n) => label(n).includes("synthetic-current-secret")),
    );
    assert.ok(host.id("oidc-review"));
    await click(confirmation(host, messages.en.execute));
    const execute = calls.find((c) => c.path === "oidc/execute");
    assert.deepEqual(execute?.body, {
      planId: "d".repeat(48),
      key: "execution-key",
      confirm: true,
    });
    assert.ok(events.includes("queued"));
  } finally {
    view.app.unmount();
  }
});
test("mounted OIDC manager rejects late reads before child props catch up and guards viewer capability", async () => {
  const { host, view, calls, events, setLive, respond } = await setup();
  let reject: ((error: unknown) => void) | undefined;
  respond(
    async () =>
      new Promise((_, no) => {
        reject = no;
      }),
  );
  const pending = click(host.id("oidc-refresh"));
  await flush();
  setLive({ ...context, sessionStamp: "z".repeat(64) });
  reject?.(new APIError("unauthorized"));
  await pending;
  assert.ok(!events.includes("unauthorized"));
  view.props.state = { ...state, canManageAccounts: false };
  await flush();
  assert.equal(
    host.nodes().some((n) => n.props.id === "oidc-current-password"),
    false,
  );
  assert.equal(calls.filter((c) => c.path === "oidc/execute").length, 0);
  view.app.unmount();
});
test("mounted OIDC login navigates only after explicit Continue and confirms exact state cancellation", async () => {
  const provider = {
    providerID: "owned",
    issuer: config.issuer,
    redirectURI: config.redirectURI,
  };
  const state = "s".repeat(43);
  const query = new URLSearchParams({
    response_type: "code",
    client_id: "happy",
    redirect_uri: config.redirectURI,
    scope: "openid",
    state,
    nonce: "n".repeat(43),
    code_challenge: "c".repeat(43),
    code_challenge_method: "S256",
  });
  const auth = {
    url: config.authorizationEndpoint + "?" + query,
    state,
    expiresAt: new Date(Date.now() + 120000).toISOString(),
  };
  const calls: { path: string; body: unknown }[] = [],
    navigated: string[] = [];
  const host = harness(async (path, body) => {
    calls.push({ path, body });
    if (path === "auth/mode") return { kind: "local-account" };
    return path === "oidc/providers"
      ? [provider]
      : path === "oidc/begin"
        ? auth
        : { cancelled: true };
  });
  const view = host.mount("OIDCLogin.vue", {
    locale: "en",
    active: true,
    blocked: false,
    intentEpoch: 1,
    onAuthorized: (url: string) => navigated.push(url),
  });
  try {
    await flush();
    await click(host.id("oidc-login-begin"));
    assert.deepEqual(
      calls.slice(-2).map((c) => c.path),
      ["auth/mode", "oidc/begin"],
    );
    assert.equal(navigated.length, 0);
    await click(host.id("oidc-login-cancel"));
    assert.deepEqual(copy(calls.at(-1)), {
      path: "oidc/cancel",
      body: { state },
    });
    assert.equal(navigated.length, 0);
    await click(host.id("oidc-login-begin"));
    await click(host.id("oidc-login-continue"));
    assert.deepEqual(navigated, [auth.url]);
  } finally {
    view.app.unmount();
  }
});

test("mounted unknown OIDC write preserves original evidence and never auto-executes again", async () => {
  const { host, view, calls, respond } = await setup();
  try {
    await set(host.id("oidc-client-id"), "revised-client");
    await set(host.id("oidc-current-password"), "synthetic-current-secret");
    await click(host.id("oidc-preview"));
    respond(async (path) => {
      if (path === "oidc/execute") throw new APIError("connection_unknown");
      return copy(snapshot);
    });
    await click(confirmation(host, messages.en.execute));
    assert.ok(host.id("oidc-review"));
    assert.equal(calls.filter((c) => c.path === "oidc/execute").length, 1);
    const job = {
      id: "f".repeat(48),
      planId: "d".repeat(48),
      actor: "actor-" + "c".repeat(24),
      at: "2026-11-17T00:00:00Z",
      operation: "identity.oidc.provider",
      digest: "e".repeat(64),
      version: 7,
      status: "succeeded",
    };
    view.props.state = { ...state, jobs: [{ ...job, digest: "x".repeat(64) }] };
    await flush();
    assert.ok(host.id("oidc-review"));
    view.props.state = {
      ...state,
      jobs: [job, { ...job, digest: "x".repeat(64) }],
    };
    await flush();
    assert.ok(host.id("oidc-review"));
    view.props.state = { ...state, jobs: [job] };
    await flush();
    assert.equal(
      host.nodes().some((n) => n.props.id === "oidc-review"),
      false,
    );
    assert.equal(calls.filter((c) => c.path === "oidc/execute").length, 1);
  } finally {
    view.app.unmount();
  }
});

test("mounted login cancels a late Begin after intent replacement without late navigation", async () => {
  const p = {
      providerID: "owned",
      issuer: config.issuer,
      redirectURI: config.redirectURI,
    },
    state = "s".repeat(43),
    q = new URLSearchParams({
      response_type: "code",
      client_id: "happy",
      redirect_uri: config.redirectURI,
      scope: "openid",
      state,
      nonce: "n".repeat(43),
      code_challenge: "c".repeat(43),
      code_challenge_method: "S256",
    }),
    auth = {
      url: config.authorizationEndpoint + "?" + q,
      state,
      expiresAt: new Date(Date.now() + 120000).toISOString(),
    };
  let resolve: ((value: unknown) => void) | undefined;
  const cancelled: string[] = [],
    navigation: string[] = [];
  const host = harness(async (path, body) => {
    if (path === "auth/mode") return { kind: "local-account" };
    if (path === "oidc/providers") return [p];
    if (path === "oidc/begin")
      return new Promise((done) => {
        resolve = done;
      });
    if (path === "oidc/cancel") {
      cancelled.push(body.state);
      return { cancelled: true };
    }
    throw Error(path);
  });
  const view = host.mount("OIDCLogin.vue", {
    locale: "en",
    active: true,
    blocked: false,
    intentEpoch: 1,
    onAuthorized: (url: string) => navigation.push(url),
  });
  try {
    await flush();
    const pending = click(host.id("oidc-login-begin"));
    await flush();
    view.props.intentEpoch = 2;
    await flush();
    resolve?.(auth);
    await pending;
    assert.deepEqual(cancelled, [state]);
    assert.equal(navigation.length, 0);
    assert.equal(
      host.nodes().some((n) => n.props.id === "oidc-login-continue"),
      false,
    );
  } finally {
    view.app.unmount();
  }
});

test("mounted OIDC preview survives ordinary inactive navigation without leaking an orphan approval", async () => {
  const { host, view, calls } = await setup();
  try {
    await set(host.id("oidc-client-id"), "revised-client");
    await set(host.id("oidc-current-password"), "synthetic-current-secret");
    await click(host.id("oidc-preview"));
    assert.ok(host.id("oidc-review"));
    view.props.active = false;
    await flush();
    view.props.active = true;
    await flush();
    assert.ok(host.id("oidc-review"));
    assert.equal(
      calls.filter((c) => c.path === "oidc/provider-preview").length,
      1,
    );
    await click(confirmation(host, messages.en.cancel));
    assert.equal(
      calls.filter((c) => c.path === "oidc/cancel-change").length,
      1,
    );
  } finally {
    view.app.unmount();
  }
});
test("mounted late OIDC preview is retained read-only while the same session temporarily navigates away", async () => {
  const { host, view, calls, respond } = await setup();
  let finish: ((v: unknown) => void) | undefined;
  try {
    await set(host.id("oidc-client-id"), "revised-client");
    await set(host.id("oidc-current-password"), "synthetic-current-secret");
    let payload: unknown;
    respond(async (path, body) => {
      if (path === "oidc/provider-preview") {
        payload = copy(body);
        return new Promise((resolve) => {
          finish = resolve;
        });
      }
      return copy(snapshot);
    });
    const pending = click(host.id("oidc-preview"));
    await flush();
    assert.ok(finish);
    view.props.active = false;
    await flush();
    const b = payload as Record<string, unknown>;
    finish({
      id: "d".repeat(48),
      actor: account.id,
      operation: "identity.oidc.provider",
      version: 7,
      identityVersion: 4,
      oidcVersion: 2,
      providerBefore: copy(provider),
      providerAfter: {
        config: b.config,
        pins: b.pins,
        enabled: b.enabled,
        revision: 3,
      },
      digest: "e".repeat(64),
      expires: new Date(Date.now() + 120000).toISOString(),
    });
    await pending;
    view.props.active = true;
    await flush();
    assert.ok(host.id("oidc-review"));
    assert.equal(calls.filter((c) => c.path === "oidc/execute").length, 0);
  } finally {
    view.app.unmount();
  }
});

test("definite unauthorized denial releases attempted metadata before session-ended navigation captures recovery", async () => {
  const { host, view, respond } = await setup();
  const order: string[] = [];
  view.props.onRejected = () => order.push("rejected");
  view.props.onUnauthorized = () => order.push("unauthorized");
  try {
    await set(host.id("oidc-client-id"), "revised-client");
    await set(host.id("oidc-current-password"), "synthetic-secret");
    await click(host.id("oidc-preview"));
    respond(async (path) => {
      if (path === "oidc/execute") throw new APIError("unauthorized");
      return copy(snapshot);
    });
    await click(confirmation(host, messages.en.execute));
    assert.deepEqual(order, ["rejected", "unauthorized"]);
  } finally {
    view.app.unmount();
  }
});

test("queued OIDC execute cancelled before actual dispatch retains no submitted evidence and never replays", async () => {
  const { host, view, queue, calls } = await setup();
  let release: (() => void) | undefined;
  const emitted: unknown[] = [];
  view.props.onEvidence = (e: unknown) => emitted.push(e);
  try {
    await set(host.id("oidc-client-id"), "revised-client");
    await set(host.id("oidc-current-password"), "synthetic-secret");
    await click(host.id("oidc-preview"));
    queue(
      () =>
        new Promise<void>((resolve) => {
          release = resolve;
        }),
    );
    const pending = click(confirmation(host, messages.en.execute));
    await flush();
    assert.ok(release);
    view.props.active = false;
    await flush();
    release();
    await pending;
    assert.equal(emitted.length, 0);
    assert.equal(calls.filter((c) => c.path === "oidc/execute").length, 0);
    view.props.active = true;
    await flush();
    assert.ok(host.id("oidc-review"));
    assert.equal(
      host
        .nodes()
        .filter(
          (n) => n.type === "button" && label(n).trim() === messages.en.execute,
        )[0]?.props.disabled,
      false,
    );
  } finally {
    view.app.unmount();
  }
});

test("OIDC management reports the saved selection, not draft status or guessed login readiness", async () => {
  const x = await setup();
  const id = "oidc-saved-provider-status";
  const has = (key: string) => x.host.nodes().some((n) => n.props.id === key);
  try {
    const before = x.calls.length;
    const saved = () => label(x.host.id(id));
    assert.match(
      saved(),
      /OpenID Connect.*owned.*2.*Configured enabled.*Public client/s,
    );
    await set(x.host.id("oidc-enabled"), false);
    await set(x.host.id("oidc-client-auth"), "client_secret_basic");
    assert.match(saved(), /Configured enabled.*Public client/s);
    assert.doesNotMatch(
      saved(),
      /issuer\.invalid|Confidential client|blocked/i,
    );
    assert.equal(x.calls.length, before);

    const confidential = {
      ...provider,
      config: { ...provider.config, clientAuth: "client_secret_basic" },
    };
    let resolver = false;
    x.respond(async (path) => {
      assert.equal(path, "oidc/configuration");
      return {
        ...snapshot,
        providers: [confidential],
        credentialResolverAvailable: resolver,
      };
    });
    await click(x.host.id("oidc-refresh"));
    assert.match(saved(), /Confidential client/s);
    assert.ok(has("oidc-saved-resolver-block"));
    resolver = true;
    await click(x.host.id("oidc-refresh"));
    assert.ok(!has("oidc-saved-resolver-block"));
    assert.match(saved(), /Local password sign-in is separate/s);
    assert.match(saved(), /not verified/s);
    assert.doesNotMatch(saved(), /ready|issuer\.invalid/i);
    x.view.props.state = { ...state, canManageAccounts: false };
    await flush();
    assert.ok(!has(id));
    assert.ok(x.calls.every((c) => c.path === "oidc/configuration"));
  } finally {
    x.view.app.unmount();
  }
});

test("OIDC does not send a begin request when local-account mode was withdrawn", async () => {
  const calls: string[] = [];
  const host = harness(async (path) => {
    calls.push(path);
    if (path === "oidc/providers")
      return [
        {
          providerID: "owned",
          issuer: config.issuer,
          redirectURI: config.redirectURI,
        },
      ];
    if (path === "auth/mode") return { kind: "recovery" };
    throw Error("unexpected dispatch");
  });
  const view = host.mount("OIDCLogin.vue", {
    locale: "en",
    active: true,
    blocked: false,
    intentEpoch: 1,
  });
  try {
    await flush();
    await click(host.id("oidc-login-begin"));
    assert.deepEqual(calls, ["oidc/providers", "auth/mode"]);
    assert.equal(
      host.nodes().some((n) => n.props.id === "oidc-login-continue"),
      false,
    );
  } finally {
    view.app.unmount();
  }
});
