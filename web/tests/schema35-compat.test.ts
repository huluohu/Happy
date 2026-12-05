import test from "node:test";
import assert from "node:assert/strict";
import { assertMCPStateBoundary } from "../src/mcp-model.ts";
import { fileBrowserCapability } from "../src/login-model.ts";
import { fixturePayload } from "../src/ddns-model.ts";
const time = "2026-11-18T10:00:00Z";
const job = {
  id: "a".repeat(48),
  planId: "b".repeat(48),
  operation: "mcp.grant.create",
  actor: "actor-" + "c".repeat(24),
  digest: "d".repeat(64),
  status: "succeeded",
  version: 4,
  at: time,
  mcpGrant: {
    grantId: "e".repeat(48),
    names: ["alpha"],
    expires: time,
    configVersion: 4,
  },
};
export const cloudflare = {
  kind: "ddns",
  name: "cf-a",
  enabled: true,
  listen: "",
  target: "",
  cloudflareDNS: {
    provider: "cloudflare-v1",
    credentialRef: "dns-primary",
    zoneId: "a".repeat(32),
    recordId: "b".repeat(32),
    recordName: "home.example.com",
    recordType: "A",
    content: "203.0.113.9",
  },
};
test("schema35 retains strict owner MCP history, never grants permission by schema alone", () => {
  assert.doesNotThrow(() =>
    assertMCPStateBoundary({
      schema: 34,
      canManageMCPGrants: true,
      jobs: [job],
      audit: [],
    }),
  );
  assert.doesNotThrow(() =>
    assertMCPStateBoundary({
      schema: 35,
      canManageMCPGrants: true,
      jobs: [job],
      audit: [],
    }),
  );
  for (const s of [
    { schema: 37, canManageMCPGrants: true, jobs: [] },
    { schema: 35, jobs: [] },
    { schema: 35, canManageMCPGrants: false, jobs: [job] },
  ])
    assert.throws(() => assertMCPStateBoundary(s));
});
test("schema35 retains authenticated file browser capability while unknown37 rejects", () => {
  const capability = { available: true, initialized: true, blocked: false };
  assert.deepEqual(fileBrowserCapability(capability, 35), capability);
  assert.equal(fileBrowserCapability(capability, 37), null);
});
test("legacy fixture construction cannot silently replace a same-name Cloudflare config", () => {
  assert.throws(() =>
    fixturePayload(
      {
        name: "cf-a",
        endpoint: "127.0.0.1:16674",
        domain: "example.com",
        ipv4: "203.0.113.1",
        ipv6: "",
        ttl: 300,
      },
      [cloudflare],
    ),
  );
  assert.equal(
    fixturePayload({
      name: "fixture",
      endpoint: "127.0.0.1:16674",
      domain: "example.com",
      ipv4: "203.0.113.1",
      ipv6: "",
      ttl: 300,
    }).ddns?.provider,
    "fixture-v1",
  );
});
