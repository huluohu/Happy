import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../src/app/api";
import {
  fetchSignInProviders,
  thirdPartySignInProblem,
  thirdPartySignInURL,
} from "../../../src/features/auth/oidc";

afterEach(() => vi.unstubAllGlobals());

function serve(body: unknown, status = 200): string[] {
  const paths: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(String(input), "http://127.0.0.1:16666").pathname;
      paths.push(`${init?.method ?? "GET"} ${path}`);
      return new Response(JSON.stringify(body), {
        status,
        headers: { "Content-Type": "application/json" },
      });
    }),
  );
  return paths;
}

describe("the providers on the sign-in page", () => {
  it("are named by the server", async () => {
    serve([
      {
        providerID: "work-id",
        issuer: "https://id.example.com/",
        redirectURI: "https://happy.example.com/api/oidc/callback",
      },
    ]);
    expect(await fetchSignInProviders()).toEqual([
      { providerID: "work-id", issuer: "https://id.example.com/" },
    ]);
  });

  it("leave out a row that names no provider", async () => {
    serve([{ issuer: "https://id.example.com/" }, "work-id"]);
    expect(await fetchSignInProviders()).toEqual([]);
  });

  it("refuse an answer that is not a list", async () => {
    serve({ providers: [] });
    await expect(fetchSignInProviders()).rejects.toThrow("oidc_state_invalid");
  });
});

describe("starting a sign-in", () => {
  it("asks the server for the provider's page and gives its address", async () => {
    const calls = serve({
      url: "https://id.example.com/authorize?state=s1",
      state: "s1",
      expiresAt: "2026-12-26T00:05:00Z",
    });
    const url = await thirdPartySignInURL("work-id");
    expect(url).toBe("https://id.example.com/authorize?state=s1");
    expect(calls).toEqual(["POST /api/oidc/begin"]);
  });

  it("refuse an answer without an address", async () => {
    serve({ state: "s1" });
    await expect(thirdPartySignInURL("work-id")).rejects.toThrow(
      "oidc_authentication_failed",
    );
  });
});

describe("what a refused sign-in says", () => {
  it("says the provider did not let the person in", () => {
    expect(
      thirdPartySignInProblem(new ApiError(401, "oidc_authentication_failed")),
    ).toEqual({ key: "auth.login.thirdParty.failed" });
    expect(thirdPartySignInProblem(new ApiError(429, "rate_limited"))).toEqual({
      key: "common.error.rate_limited",
    });
    expect(thirdPartySignInProblem(new TypeError("x"))).toEqual({
      key: "common.error.generic",
    });
  });
});
