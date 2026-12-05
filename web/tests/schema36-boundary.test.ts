import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { wire, hashes } from "./schema36-wire.ts";
import { assertMCPStateBoundary } from "../src/mcp-model.ts";
import { assertCloudflareDNSStateBoundary } from "../src/cloudflare-dns-model.ts";
import { fileBrowserCapability } from "../src/login-model.ts";
import {
  wolCancellationJobs,
  wolCancellationOwner,
  wolReadContext,
} from "../src/wol-model.ts";
for (const role of Object.keys(hashes) as (keyof typeof hashes)[])
  test(`real State36 ${role} preserves public schema and capabilities`, () => {
    const s = wire(role);
    assert.equal(s.schema, 36);
    for (const k of [
      "autoDNS",
      "AutoDNS",
      "privateAuto",
      "privateAutoDNS",
      "PrivateAutoDNS",
    ])
      assert.equal(Object.hasOwn(s, k), false);
    assert.doesNotThrow(() => assertMCPStateBoundary(s));
    assert.doesNotThrow(() => assertCloudflareDNSStateBoundary(s));
    assert.deepEqual(
      fileBrowserCapability(s.fileBrowser, s.schema),
      s.fileBrowser,
    );
    assert.equal(s.canManageMCPGrants, role === "owner");
    assert.equal(
      s.jobs.filter((j) => j.operation === "mcp.grant.create").length,
      role === "owner" ? 1 : 0,
    );
    assert.equal(
      s.jobs.filter((j) => j.operation === "ddns.cloudflare_update").length,
      1,
    );
    if (role !== "owner") assert.equal(wolCancellationOwner(s), null);
  });
test("real State36 full owner remains valid WOL cancellation evidence, not a send", () => {
  const old = JSON.parse(
    readFileSync(
      new URL("./fixtures/wol-cancel-state.json", import.meta.url),
      "utf8",
    ),
  );
  const s = wire("owner"),
    owner = wolCancellationOwner(s),
    context = wolReadContext(old.plan, old.state.identityVersion);
  assert.ok(owner);
  assert.ok(context);
  context.version = s.version;
  assert.ok(wolCancellationJobs(context, owner, s, []));
  for (const schema of [13, 14, 15, 29, 30, 37, 999])
    assert.equal(
      wolCancellationJobs(context, owner, { ...s, schema }, []),
      null,
    );
  assert.equal(
    wolCancellationJobs(
      context,
      owner,
      { ...s, sessionStamp: "0".repeat(64) },
      [],
    ),
    null,
  );
});
test("36 rejects forged permission, malformed capability, typed CF and future versions", () => {
  const s = wire("owner");
  for (const raw of [
    { ...s, canManageMCPGrants: false },
    { ...s, canManageMCPGrants: undefined },
    { ...s, canManageMCPGrants: "true" },
    { ...s, schema: 37 },
    { ...s, schema: 999 },
  ])
    assert.throws(() => assertMCPStateBoundary(raw));
  for (const fb of [
    null,
    { ...s.fileBrowser, extra: true },
    { ...s.fileBrowser, available: "yes" },
  ])
    assert.equal(fileBrowserCapability(fb, 36), null);
  const duplicate = {
    ...s,
    services: [s.services[0], { ...s.services[0], name: "alias" }],
  };
  assert.throws(() => assertCloudflareDNSStateBoundary(duplicate));
  const bad = structuredClone(s);
  const j = bad.jobs.find((j) => j.operation === "ddns.cloudflare_update")!;
  delete (j as unknown as Record<string, unknown>).cloudflareDNS;
  assert.throws(() => assertMCPStateBoundary(bad));
  const viewer = wire("viewer");
  viewer.jobs.push(s.jobs.find((j) => j.operation === "mcp.grant.create")!);
  assert.throws(() => assertMCPStateBoundary(viewer));
});
