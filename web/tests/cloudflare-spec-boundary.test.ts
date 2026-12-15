import test from "node:test";
import { readFileSync } from "./captured-wire.ts";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import {
  decodeCloudflareDNSSpec,
  assertCloudflareDNSStateBoundary,
} from "../src/cloudflare-dns-model.ts";
const spec = {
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
test("Task1 Go Spec wire is detached and closed, with no provider operation or secret accepted", () => {
  assert.deepEqual(decodeCloudflareDNSSpec(spec), spec);
  for (const patch of [
    { cloudflareDNS: null },
    { ddns: { provider: "fixture-v1" } },
    { kind: "tcp" },
    { name: "invalid.dot" },
    { listen: "127.0.0.1:1" },
    { token: "secret" },
    { enabled: null },
  ])
    assert.throws(() => decodeCloudflareDNSSpec({ ...spec, ...patch }));
  for (const patch of [
    { token: "secret" },
    { provider: "fixture-v1" },
    { credentialRef: "Token abc" },
    { zoneId: "A".repeat(32) },
    { recordType: "MX" },
    { recordName: "Upper.example.com" },
    { content: "0.0.0.0" },
    { content: "224.0.0.1" },
    { content: "203.000.113.9" },
  ])
    assert.throws(() =>
      decodeCloudflareDNSSpec({
        ...spec,
        cloudflareDNS: { ...spec.cloudflareDNS, ...patch },
      }),
    );
  const x = decodeCloudflareDNSSpec(spec);
  x.cloudflareDNS.recordName = "changed.example.com";
  assert.equal(spec.cloudflareDNS.recordName, "home.example.com");
});
test("canonical native IPv6 rejects mapped, zone, unspecified and multicast while allowing loopback/private", () => {
  for (const content of ["::1", "fd00::1", "2001:db8::a"])
    assert.doesNotThrow(() =>
      decodeCloudflareDNSSpec({
        ...spec,
        cloudflareDNS: { ...spec.cloudflareDNS, recordType: "AAAA", content },
      }),
    );
  for (const content of [
    "::",
    "ff02::1",
    "::ffff:c000:201",
    "fe80::1%eth0",
    "2001:0db8::a",
    "2001:DB8::a",
  ])
    assert.throws(() =>
      decodeCloudflareDNSSpec({
        ...spec,
        cloudflareDNS: { ...spec.cloudflareDNS, recordType: "AAAA", content },
      }),
    );
});
test("schemas 35 and 36 retain closed current and snapshot DNS configs without admitting other schemas", () => {
  for (const schema of [35, 36]) {
    assert.doesNotThrow(() =>
      assertCloudflareDNSStateBoundary({
        schema,
        services: [spec],
        snapshots: [{ version: 1, services: [spec] }],
      }),
    );
    for (const s of [
      { schema, services: [spec, { ...spec, name: "second" }] },
      {
        schema,
        services: [],
        snapshots: [
          { version: 1, services: [{ ...spec, cloudflareDNS: null }] },
        ],
      },
    ])
      assert.throws(() => assertCloudflareDNSStateBoundary(s));
  }
  for (const schema of [34, 37])
    assert.throws(() =>
      assertCloudflareDNSStateBoundary({ schema, services: [spec] }),
    );
  assert.doesNotThrow(() =>
    assertCloudflareDNSStateBoundary({ schema: 34, services: [] }),
  );
});

test("unchanged real Task1 core Snapshot spec/runtime decodes without inventing HTTP capability fields", () => {
  const bytes = readFileSync(
    new URL("./fixtures/cloudflare-dns-task1-snapshot.json", import.meta.url),
  );
  assert.equal(
    createHash("sha256").update(bytes).digest("hex"),
    "42bc6b2758bbd7e055de2fda1006dd4d1edde81ee6c07e4d09374b4e56494048",
  );
  const raw = JSON.parse(bytes.toString());
  assert.equal(raw.schema, 35);
  assert.doesNotThrow(() => assertCloudflareDNSStateBoundary(raw));
  assert.deepEqual(decodeCloudflareDNSSpec(raw.services[0]), raw.services[0]);
  assert.equal(raw.runtime[raw.services[0].name], "ddns_cloudflare_locked");
  assert.equal(Object.hasOwn(raw, "canManageMCPGrants"), false);
});
test("canonical IDNA record with numeric final label is not mistaken for a URL IPv4 host", () => {
  assert.doesNotThrow(() =>
    decodeCloudflareDNSSpec({
      ...spec,
      cloudflareDNS: { ...spec.cloudflareDNS, recordName: "xn--bcher-kva.123" },
    }),
  );
});

test("ACE decoding rejects incomplete integers, overflow and non-scalar payloads before URL mapping", () => {
  for (const recordName of [
    "xn--0.example",
    "xn--999999999999999999999999999999.example",
    "xn--a-rc4g.example",
    "xn--abc.example",
  ])
    assert.throws(() =>
      decodeCloudflareDNSSpec({
        ...spec,
        cloudflareDNS: { ...spec.cloudflareDNS, recordName },
      }),
    );
  for (const recordName of [
    "xn--bcher-kva.example",
    "xn--fsqu00a.example",
    "a--b.example",
    "abc--def.example",
  ])
    assert.doesNotThrow(() =>
      decodeCloudflareDNSSpec({
        ...spec,
        cloudflareDNS: { ...spec.cloudflareDNS, recordName },
      }),
    );
});
