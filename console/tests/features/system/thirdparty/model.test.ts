import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../../src/app/api";
import {
  callbackURL,
  cancelOIDC,
  discoveryURL,
  executeOIDC,
  fetchConfiguration,
  isAddress,
  parseAddresses,
  previewMapping,
  previewProvider,
  providerProblems,
  thirdPartyProblem,
  type ProviderDraft,
} from "../../../../src/features/system/thirdparty/model";

afterEach(() => vi.unstubAllGlobals());

function reply(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

interface Call {
  path: string;
  body: Record<string, unknown> | undefined;
}

function serve(table: Record<string, unknown>): Call[] {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input), "http://127.0.0.1:16666").pathname;
      const text = init?.body ? String(init.body) : "";
      calls.push({ path, body: text ? JSON.parse(text) : undefined });
      const answer = table[path];
      if (answer === undefined) return reply({ code: "not_found" }, 404);
      return reply(answer);
    }),
  );
  return calls;
}

const endpoints = {
  issuer: "https://id.example.com/",
  authorizationEndpoint: "https://id.example.com/authorize",
  tokenEndpoint: "https://id.example.com/token",
  jwksURI: "https://id.example.com/keys",
};

const draft: ProviderDraft = {
  config: {
    providerID: "work-id",
    ...endpoints,
    clientID: "happy",
    redirectURI: "https://happy.example.com/api/oidc/callback",
    algorithms: ["RS256"],
    clientAuth: "none",
    requireResponseIssuer: true,
  },
  pins: {
    [discoveryURL(endpoints.issuer)]: ["203.0.113.10"],
    [endpoints.tokenEndpoint]: ["203.0.113.10"],
    [endpoints.jwksURI]: ["203.0.113.11", "2001:db8::11"],
  },
  enabled: true,
};

const provider = {
  config: {
    ...draft.config,
    redirectURI: "https://happy.example.com/api/oidc/callback",
  },
  pins: draft.pins,
  enabled: true,
  revision: 1,
};

describe("addresses as a person writes them", () => {
  it("split on spaces, commas and new lines, once each", () => {
    expect(parseAddresses("203.0.113.10, 2001:db8::1\n203.0.113.10  ")).toEqual(
      ["203.0.113.10", "2001:db8::1"],
    );
    expect(parseAddresses(" ")).toEqual([]);
  });

  it("take a full IPv4 or IPv6 address and nothing else", () => {
    expect(isAddress("203.0.113.10")).toBe(true);
    expect(isAddress("2001:db8::10")).toBe(true);
    expect(isAddress("::1")).toBe(true);
    // The addresses Happy would never be allowed to dial.
    expect(isAddress("0.0.0.0")).toBe(false);
    expect(isAddress("224.0.0.1")).toBe(false);
    expect(isAddress("239.1.1.1")).toBe(false);
    // Badly spelled.
    expect(isAddress("203.0.113")).toBe(false);
    expect(isAddress("203.0.113.256")).toBe(false);
    expect(isAddress("id.example.com")).toBe(false);
    expect(isAddress("2001:db8:::")).toBe(false);
  });
});

describe("a provider before it is sent", () => {
  it("passes when it is whole", () => {
    expect(providerProblems(draft)).toEqual({});
  });

  // The same provider with members changed, and its pins following the endpoints.
  function changed(overrides: Partial<ProviderDraft["config"]>): ProviderDraft {
    const config = { ...draft.config, ...overrides };
    return {
      ...draft,
      config,
      pins: {
        [discoveryURL(config.issuer)]: ["203.0.113.10"],
        [config.tokenEndpoint]: ["203.0.113.10"],
        [config.jwksURI]: ["203.0.113.11"],
      },
    };
  }

  it("names the member the server would refuse", () => {
    expect(
      providerProblems(changed({ issuer: "http://id.example.com" })),
    ).toEqual({
      issuer: true,
    });
    expect(providerProblems(changed({ clientID: "" }))).toEqual({
      clientID: true,
    });
    expect(
      providerProblems(
        changed({ tokenEndpoint: "https://id.example.com/t?x=1" }),
      ),
    ).toEqual({ tokenEndpoint: true });
    expect(
      providerProblems(changed({ jwksURI: "https://id.example.com/k#x" })),
    ).toEqual({
      jwksURI: true,
    });
    expect(
      providerProblems(changed({ providerID: "-no", algorithms: [] })),
    ).toEqual({ providerID: true, algorithms: true });
  });

  it("refuses a missing pin, a bad pin and too many pins", () => {
    const noPins: ProviderDraft = { ...draft, pins: {} };
    expect(providerProblems(noPins)).toEqual({ pins: true });
    expect(
      providerProblems({
        ...draft,
        pins: { ...draft.pins, [endpoints.jwksURI]: ["id.example.com"] },
      }),
    ).toEqual({ pins: true });
    expect(
      providerProblems({
        ...draft,
        pins: {
          ...draft.pins,
          [endpoints.jwksURI]: Array.from({ length: 9 }, () => "203.0.113.1"),
        },
      }),
    ).toEqual({ pins: true });
  });
});

describe("the configuration", () => {
  it("is read with its providers, their pins and the links", async () => {
    serve({
      "/api/oidc/configuration": {
        version: 3,
        credentialResolverAvailable: false,
        providers: [provider],
        mappings: [
          {
            id: "m1",
            providerId: "work-id",
            issuer: endpoints.issuer,
            subject: "alice",
            accountId: "a".repeat(64),
            enabled: true,
            revision: 2,
          },
        ],
      },
    });
    const got = await fetchConfiguration();
    expect(got.version).toBe(3);
    expect(got.credentialResolverAvailable).toBe(false);
    expect(got.providers[0]?.pins[endpoints.tokenEndpoint]).toEqual([
      "203.0.113.10",
    ]);
    expect(got.mappings[0]).toMatchObject({ subject: "alice", enabled: true });
  });

  it("refuse an answer without its lists", async () => {
    serve({ "/api/oidc/configuration": { version: 1 } });
    await expect(fetchConfiguration()).rejects.toThrow("oidc_state_invalid");
  });
});

describe("asking what a change would do", () => {
  it("sends a provider whole, with this page's own callback", async () => {
    const calls = serve({
      "/api/oidc/provider-preview": {
        id: "p1",
        operation: "identity.oidc.provider",
        providerAfter: provider,
        expires: "2026-12-26T00:00:00Z",
      },
    });
    const got = await previewProvider(draft, "violet lantern river stone");
    expect(got.providerAfter?.config.providerID).toBe("work-id");
    const body = calls[0]!.body as { config: Record<string, unknown> };
    expect(Object.keys(body.config).sort()).toEqual(
      [
        "algorithms",
        "authorizationEndpoint",
        "clientAuth",
        "clientID",
        "issuer",
        "jwksURI",
        "providerID",
        "redirectURI",
        "requireResponseIssuer",
        "tokenEndpoint",
      ].sort(),
    );
    expect(body.config.redirectURI).toBe(callbackURL());
    expect(body.config.clientAuth).toBe("none");
    expect(calls[0]!.body).toMatchObject({
      enabled: true,
      currentPassword: "violet lantern river stone",
    });
  });

  it("refuse a plan of another kind", async () => {
    serve({
      "/api/oidc/provider-preview": {
        id: "p1",
        operation: "identity.device.approve",
      },
    });
    await expect(previewProvider(draft, "secret")).rejects.toThrow(
      "oidc_state_invalid",
    );
  });

  it("asks about a link, and about taking one back", async () => {
    const calls = serve({
      "/api/oidc/mapping-preview": {
        id: "p2",
        operation: "identity.oidc.mapping",
        mappingAfter: {
          id: "m1",
          providerId: "work-id",
          subject: "alice",
          accountId: "a".repeat(64),
          enabled: false,
        },
      },
    });
    const got = await previewMapping(
      { providerId: "work-id", subject: "alice", accountId: "", revoke: true },
      "secret",
    );
    expect(got.mappingAfter?.enabled).toBe(false);
    expect(calls[0]!.body).toEqual({
      providerId: "work-id",
      subject: "alice",
      accountId: "",
      revoke: true,
      currentPassword: "secret",
    });
  });

  it("confirms once with a key of its own, and lets a change go", async () => {
    const calls = serve({
      "/api/oidc/execute": {
        id: "j1",
        planId: "p1",
        operation: "identity.oidc.provider",
        status: "succeeded",
      },
      "/api/oidc/cancel-change": { cancelled: true },
    });
    const job = await executeOIDC("p1");
    expect(job.status).toBe("succeeded");
    const body = calls[0]!.body as { key: string; confirm: boolean };
    expect(body.key).toMatch(/^k-[0-9a-f]{32}$/);
    expect(body.confirm).toBe(true);
    await cancelOIDC("p1");
    expect(calls[1]!.body).toEqual({ planId: "p1" });
  });
});

describe("what a refused step says", () => {
  const says = (status: number, code: string) =>
    thirdPartyProblem(new ApiError(status, code));

  it("names the step that was refused", () => {
    expect(says(400, "reauth_failed")).toBe("system.thirdParty.error.reauth");
    expect(says(400, "oidc_redirect_invalid")).toBe(
      "system.thirdParty.error.redirect",
    );
    expect(says(400, "oidc_credential_unavailable")).toBe(
      "system.thirdParty.error.credential",
    );
    expect(says(400, "oidc_issuer_immutable")).toBe(
      "system.thirdParty.error.issuer",
    );
    expect(says(400, "oidc_unchanged")).toBe(
      "system.thirdParty.error.unchanged",
    );
    expect(says(400, "account_missing")).toBe(
      "system.thirdParty.error.account",
    );
    expect(says(400, "capacity")).toBe("system.thirdParty.error.limit");
    expect(says(409, "oidc_conflict")).toBe("services.error.plan_expired");
    expect(says(400, "something_else")).toBe("common.error.generic");
    expect(thirdPartyProblem(new TypeError("x"))).toBe("common.error.generic");
  });
});
