import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { createHash } from "node:crypto";
import {
  serviceReceipt,
  serviceReceiptMatches,
} from "../src/service-receipt.ts";
import {
  cloudflareProposal,
  cloudflarePlanMatches,
} from "../src/cloudflare-config-model.ts";
const spec = JSON.parse(
  readFileSync(
    new URL("./fixtures/cloudflare-dns-task1-snapshot.json", import.meta.url),
    "utf8",
  ),
).services[0];
const plan = (before: unknown, after: unknown) => ({
  id: "a".repeat(48),
  actor: "owner",
  version: 3,
  identityVersion: 2,
  before,
  after,
  expires: "2099-01-01T00:00:00Z",
  digest: "b".repeat(64),
  cancelled: false,
});
test("typed config proposal is detached, preserves explicit enabled and refuses collision or stale previous config", () => {
  const p = cloudflareProposal(spec, null, []);
  assert.equal(p.before, null);
  assert.deepEqual(p.after, spec);
  p.after.cloudflareDNS.content = "192.0.2.3";
  assert.equal(spec.cloudflareDNS.content, "192.0.2.2");
  assert.throws(() => cloudflareProposal(spec, null, [spec]));
  assert.throws(() => cloudflareProposal(spec, spec, []));
  assert.throws(() =>
    cloudflareProposal({ ...spec, name: "other" }, spec, [spec]),
  );
  const edited = { ...spec, enabled: false };
  assert.equal(cloudflareProposal(edited, spec, [spec]).after.enabled, false);
});
test("config Plan must bind exact original and proposed typed spec, authority versions and ordinary config operation", () => {
  const p = cloudflareProposal({ ...spec, enabled: false }, spec, [spec]);
  const good = plan(spec, p.after);
  assert.equal(cloudflarePlanMatches(good, p, 3, 2), true);
  for (const patch of [
    { before: null },
    { after: spec },
    { identityVersion: 3 },
    { version: 4 },
    { cancelled: true },
    { operation: "ddns.cloudflare.update" },
    { restoreVersion: null },
    { extra: true },
  ])
    assert.equal(cloudflarePlanMatches({ ...good, ...patch }, p, 3, 2), false);
  const create = cloudflareProposal(spec, null, []);
  assert.equal(cloudflarePlanMatches(plan(null, spec), create, 3, 2), true);
});

test("unchanged real generic Task1 core Plan and Execute receipt retain passive configuration shape", () => {
  const bytes = readFileSync(
    new URL("./fixtures/cloudflare-config-generic-dto.json", import.meta.url),
  );
  assert.equal(
    createHash("sha256").update(bytes).digest("hex"),
    "c60dc82c707f942348515eb40c3f769df1cf4440c9c1a13231cf8dd9ec8bd5db",
  );
  const raw = JSON.parse(bytes.toString());
  const proposal = cloudflareProposal(raw.plan.after, null, []);
  assert.equal(
    cloudflarePlanMatches(
      raw.plan,
      proposal,
      raw.plan.version,
      raw.plan.identityVersion,
    ),
    true,
  );
  assert.equal(serviceReceiptMatches(serviceReceipt(raw.plan), raw.job), true);
  assert.equal(Object.hasOwn(raw.plan, "operation"), false);
  assert.equal(
    raw.state.runtime[raw.plan.after.name],
    "ddns_cloudflare_locked",
  );
});

test("typed creation cannot overwrite a same-name legacy fixture or duplicate another Cloudflare target", () => {
  const legacy = {
    kind: "ddns",
    name: spec.name,
    enabled: true,
    listen: "",
    target: "",
    ddns: {
      provider: "fixture-v1",
      endpoint: "127.0.0.1:16674",
      domain: "example.com",
      ipv4: "192.0.2.1",
      ipv6: "",
      ttl: 300,
    },
  };
  assert.throws(() => cloudflareProposal(spec, null, [legacy]));
  assert.throws(() => cloudflareProposal(spec, legacy, [legacy]));
  assert.throws(() =>
    cloudflareProposal({ ...spec, name: "another" }, null, [spec]),
  );
});
