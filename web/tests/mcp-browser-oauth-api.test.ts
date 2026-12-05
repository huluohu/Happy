import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import {
  readExternalMCP,
  previewMCPBrowserOAuth,
  startMCPBrowserOAuth,
} from "../src/mcp-external-api.ts";

test("MCP browser OAuth exposes only the reviewed issuer and the registered callback", async () => {
  const context = { owner: "a".repeat(64), session: "b".repeat(64) };
  const signal = new AbortController().signal;
  const origin = "https://happy.test:16666";
  const issuer = "https://provider.test:24443";
  const endpoint = issuer + "/mcp";
  const scope = "tools:read";
  const id = "c".repeat(48);
  let advertised = issuer;
  const original = globalThis.fetch;
  setExpectedSession(context.session);
  globalThis.fetch = async (route, init) => {
    assert.equal(
      new Headers(init?.headers).get("X-Happy-Owner"),
      context.owner,
    );
    const response = (data: unknown) => {
      const bytes = new TextEncoder().encode(JSON.stringify(data));
      return new Response(bytes, {
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(bytes.length),
        },
      });
    };
    if (route === "/api/mcp/external")
      return response({ state: "oauth_pending", issuer, endpoint, scope });
    if (route === "/api/mcp/external/oauth/preview") {
      assert.deepEqual(JSON.parse(String(init?.body)), {});
      return response({
        id,
        endpoint,
        issuer,
        scope,
        expires: "2030-01-01T00:00:00Z",
      });
    }
    assert.equal(route, "/api/mcp/external/oauth/start");
    assert.deepEqual(JSON.parse(String(init?.body)), { id, confirm: true });
    const q = new URLSearchParams({
      response_type: "code",
      client_id: "public-client",
      resource: endpoint,
      scope,
      redirect_uri: origin + "/api/mcp/external/oauth/callback",
      state: "a".repeat(43),
      code_challenge: "b".repeat(43),
      code_challenge_method: "S256",
    });
    return response({ state: "waiting", link: advertised + "/consent?" + q });
  };
  try {
    const pending = await readExternalMCP(context, signal);
    assert.equal(pending.state, "oauth_pending");
    const review = await previewMCPBrowserOAuth(pending, context, signal);
    const link = await startMCPBrowserOAuth(review, origin, context, signal);
    assert.equal(new URL(link).origin, issuer);
    advertised = "https://different.test:24443";
    await assert.rejects(
      startMCPBrowserOAuth(review, origin, context, signal),
      /unconfirmed/,
    );
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});
