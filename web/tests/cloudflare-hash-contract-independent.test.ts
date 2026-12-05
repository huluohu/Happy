import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { createHash } from "node:crypto";
import { cloudflareConfigDigest } from "../src/cloudflare-operation-digest.ts";
import { CloudflareController } from "../src/cloudflare-operation-controller.ts";
const f = JSON.parse(
  readFileSync(
    new URL(
      "./fixtures/cloudflare-public-execution-core.json",
      import.meta.url,
    ),
    "utf8",
  ),
);
const spec = f.state.services.find(
  (s: { name: string }) => s.name === f.review.service,
);
test("independent accepted digest alphabet excludes Go escape differences and requires explicit boolean", async () => {
  for (const s of ["<", ">", "&", "\u2028", "\u2029", "中文"])
    for (const field of ["name", "recordName"]) {
      const value = structuredClone(spec);
      if (field === "name") value.name = s;
      else value.cloudflareDNS.recordName = s + ".example";
      await assert.rejects(cloudflareConfigDigest(value));
    }
  const missing = structuredClone(spec);
  delete missing.enabled;
  await assert.rejects(cloudflareConfigDigest(missing));
  const falseSpec = { ...spec, enabled: false };
  const c = spec.cloudflareDNS;
  const wire = JSON.stringify({
    cloudflareDNS: {
      provider: c.provider,
      credentialRef: c.credentialRef,
      zoneId: c.zoneId,
      recordId: c.recordId,
      recordName: c.recordName,
      recordType: c.recordType,
      content: c.content,
    },
    kind: "ddns",
    name: spec.name,
    listen: "",
    target: "",
    enabled: false,
  });
  assert.equal(
    await cloudflareConfigDigest(falseSpec),
    createHash("sha256").update(wire).digest("hex"),
  );
  assert.notEqual(
    await cloudflareConfigDigest(falseSpec),
    await cloudflareConfigDigest(spec),
  );
});
test("independent context switch during second intent hash never publishes old review", async (t) => {
  let context = {
    session: "a".repeat(64),
    owner: "b".repeat(64),
    identityVersion: f.review.identityVersion,
    configVersion: f.review.version,
  };
  const digest = crypto.subtle.digest.bind(crypto.subtle);
  let calls = 0,
    release!: () => void,
    ready!: () => void;
  const started = new Promise<void>((r) => (ready = r)),
    waiting = new Promise<void>((r) => (release = r));
  t.mock.method(
    crypto.subtle,
    "digest",
    async (...args: Parameters<SubtleCrypto["digest"]>) => {
      if (++calls === 2) {
        ready();
        await waiting;
      }
      return digest(...args);
    },
  );
  let executes = 0;
  const ctl = new CloudflareController(
    () => context,
    () => true,
    async (action) => {
      if (action === "preview") return f.review;
      executes++;
      throw Error("unexpected");
    },
    () => {},
    () => Date.parse(f.review.observedAt),
  );
  const p = ctl.prepare(spec, true);
  await started;
  context = { ...context, session: "c".repeat(64), owner: "d".repeat(64) };
  release();
  await p;
  await ctl.execute();
  assert.equal(ctl.review, null);
  assert.equal(ctl.flow, null);
  assert.equal(executes, 0);
  assert.equal(ctl.pending, false);
});
