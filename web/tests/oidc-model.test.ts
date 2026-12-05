import test from "node:test";
import assert from "node:assert/strict";
import {
  providerPayload,
  mappingPayload,
  parseOIDCConfiguration,
  parseOIDCPlan,
  parseOIDCAuthorization,
} from "../src/oidc-model.ts";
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
const draft = {
  config,
  pins: {
    "https://issuer.invalid/.well-known/openid-configuration": ["127.0.0.1"],
    "https://issuer.invalid/token": ["127.0.0.1"],
    "https://issuer.invalid/keys": ["127.0.0.1"],
  },
  enabled: true,
};
const state = {
  version: 2,
  credentialResolverAvailable: false,
  providers: [{ ...draft, revision: 2 }],
  mappings: [],
};
test("OIDC provider ingress binds explicit endpoints/pins and never accepts a secret DTO", () => {
  const p = providerPayload(draft, " current-password ");
  assert.equal(p.currentPassword, " current-password ");
  assert.equal("secret" in p, false);
  assert.equal(p.config.clientAuth, "none");
  assert.throws(() =>
    providerPayload(
      {
        ...draft,
        pins: {
          ...draft.pins,
          "https://attacker.invalid/token": ["127.0.0.1"],
        },
      },
      "secret",
    ),
  );
  assert.throws(() =>
    providerPayload(
      { ...draft, config: { ...config, algorithms: ["none"] } },
      "secret",
    ),
  );
  assert.throws(() =>
    providerPayload(
      {
        ...draft,
        config: { ...config, tokenEndpoint: "http://169.254.169.254/token" },
      },
      "secret",
    ),
  );
  const parsed = parseOIDCConfiguration(state);
  parsed.providers[0]!.pins[config.tokenEndpoint]![0] = "127.0.0.2";
  assert.equal(state.providers[0]!.pins[config.tokenEndpoint]![0], "127.0.0.1");
});
test("OIDC mapping is exact existing-account identity, not email matching", () => {
  const account = { id: "a".repeat(64), disabled: false, deleted: false };
  assert.equal(
    mappingPayload(
      {
        providerId: "owned",
        subject: "ExactSubject",
        accountId: account.id,
        revoke: false,
      },
      "password",
      state.providers,
      [account],
    ).subject,
    "ExactSubject",
  );
  assert.throws(() =>
    mappingPayload(
      {
        providerId: "owned",
        subject: "owner@example.invalid",
        accountId: "missing",
        revoke: false,
      },
      "password",
      state.providers,
      [account],
    ),
  );
});
test("OIDC review rejects mismatched after metadata, versions and unverified credentials", () => {
  const snapshot = parseOIDCConfiguration(state);
  const after = { ...draft, enabled: false, revision: 3 };
  const plan = {
    id: "b".repeat(48),
    actor: "a".repeat(64),
    operation: "identity.oidc.provider",
    version: 7,
    identityVersion: 4,
    oidcVersion: 2,
    providerBefore: state.providers[0],
    providerAfter: after,
    expires: new Date(Date.now() + 120000).toISOString(),
    digest: "d".repeat(64),
  };
  assert.equal(
    parseOIDCPlan(
      plan,
      { ...draft, enabled: false },
      "provider",
      snapshot,
      7,
      4,
    ).id,
    plan.id,
  );
  assert.throws(() =>
    parseOIDCPlan(
      {
        ...plan,
        providerAfter: {
          ...after,
          config: { ...config, clientID: "different" },
        },
      },
      { ...draft, enabled: false },
      "provider",
      snapshot,
      7,
      4,
    ),
  );
  assert.throws(() =>
    parseOIDCPlan(
      { ...plan, oidcVersion: 3 },
      { ...draft, enabled: false },
      "provider",
      snapshot,
      7,
      4,
    ),
  );
});
test("OIDC authorization requires exact state, PKCE and approved redirect, never javascript navigation", () => {
  const provider = {
    providerID: "owned",
    issuer: config.issuer,
    redirectURI: config.redirectURI,
  };
  const state = "s".repeat(43);
  const q = new URLSearchParams({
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
    url: config.authorizationEndpoint + "?" + q,
    state,
    expiresAt: new Date(Date.now() + 120000).toISOString(),
  };
  assert.equal(parseOIDCAuthorization(auth, provider).state, state);
  assert.throws(() =>
    parseOIDCAuthorization({ ...auth, url: "javascript:alert(1)" }, provider),
  );
  assert.throws(() =>
    parseOIDCAuthorization({ ...auth, state: "x".repeat(43) }, provider),
  );
});

test("OIDC/WebDAV schema floors preserve existing file and strict WoL receipt capabilities", async () => {
  const { fileBrowserCapability } = await import("../src/login-model.ts");
  const { wolCancellationOwner, wolReadContext, wolCancellationJobs } =
    await import("../src/wol-model.ts");
  const { readFileSync } = await import("node:fs");
  const f = JSON.parse(
    readFileSync(
      new URL("./fixtures/wol-cancel-state.json", import.meta.url),
      "utf8",
    ),
  );
  const owner = wolCancellationOwner(f.state)!,
    context = wolReadContext(f.plan, f.state.identityVersion)!,
    capability = { available: true, initialized: false, blocked: false };
  for (const schema of [21, 22, 23, 24, 25, 26, 27, 28, 31, 32, 33]) {
    assert.deepEqual(fileBrowserCapability(capability, schema), capability);
    assert.deepEqual(
      wolCancellationJobs(
        context,
        owner,
        { ...f.state, schema, fileBrowser: capability },
        [],
      ),
      f.state.jobs,
    );
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        {
          ...f.state,
          schema,
          fileBrowser: capability,
          ownerStamp: "c".repeat(64),
        },
        [],
      ),
      null,
    );
  }
  assert.equal(fileBrowserCapability(capability, 29), null);
  assert.equal(
    wolCancellationJobs(
      context,
      owner,
      { ...f.state, schema: 29, fileBrowser: capability },
      [],
    ),
    null,
  );
});

test("strict WoL absence proof accepts closed OIDC receipts and rejects unknown new typed jobs", async () => {
  const { wolCancellationOwner, wolReadContext, wolCancellationJobs } =
    await import("../src/wol-model.ts");
  const { readFileSync } = await import("node:fs");
  const f = JSON.parse(
    readFileSync(
      new URL("./fixtures/wol-cancel-state.json", import.meta.url),
      "utf8",
    ),
  );
  const owner = wolCancellationOwner(f.state)!,
    context = wolReadContext(f.plan, f.state.identityVersion)!,
    capability = { available: true, initialized: false, blocked: false };
  const job = {
    id: "a".repeat(48),
    planId: "b".repeat(48),
    actor: "actor-" + "a".repeat(24),
    operation: "identity.oidc.mapping",
    digest: "c".repeat(64),
    status: "succeeded",
    version: 1,
    at: "2026-11-17T12:00:00Z",
  };
  const state = {
    ...f.state,
    schema: 24,
    fileBrowser: capability,
    jobs: [...f.state.jobs, job],
  };
  assert.deepEqual(wolCancellationJobs(context, owner, state, []), state.jobs);
  for (const patch of [
    { secret: "unexpected" },
    { operation: "dlna.configure", dlna: {} },
    { operation: "rclone.execute", rclone: {} },
    { operation: "webdav.configure", webdav: {} },
    { status: "unknown", code: "invented" },
  ])
    assert.equal(
      wolCancellationJobs(
        context,
        owner,
        { ...state, jobs: [...f.state.jobs, { ...job, ...patch }] },
        [],
      ),
      null,
    );
});

test("OIDC closed receipt decoder accepts initial config version zero and rejects unbound authority or unknown keys", async () => {
  const { oidcReceiptJob } = await import("../src/oidc-model.ts");
  const j = {
    id: "a".repeat(48),
    planId: "b".repeat(48),
    actor: "c".repeat(64),
    digest: "d".repeat(64),
    operation: "identity.oidc.provider",
    version: 0,
    at: "2026-11-17T00:00:00Z",
    status: "succeeded",
  };
  assert.ok(oidcReceiptJob(j));
  for (const bad of [
    { ...j, unexpected: "drop" },
    { ...j, code: "outcome_unknown" },
    { ...j, status: "failed", code: "rejected" },
    { ...j, actor: "" },
    { ...j, operation: "dlna.start" },
  ])
    assert.equal(oidcReceiptJob(bad), null);
});
