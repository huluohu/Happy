import test from "node:test";
import assert from "node:assert/strict";
import {
  networkDraft,
  networkPolicy,
  networkValid,
  networkValidation,
  loopbackEndpointsValid,
  backendTargetInCIDR,
} from "../src/service-network-model.ts";
test("standard HTTP targets retain listener, protocol and CIDR boundaries", () => {
  const d = networkDraft();
  d.enabled = true;
  d.sources = "10.77.0.4/32";
  d.target = "10.77.0.3/32";
  for (const port of [80, 443]) {
    assert.equal(
      networkValid(d, "http", "10.77.0.2:18080", `10.77.0.3:${port}`),
      true,
    );
    assert.equal(
      networkValid(d, "tcp", "10.77.0.2:18080", `10.77.0.3:${port}`),
      false,
    );
    assert.equal(
      networkValid(d, "http", `10.77.0.2:${port}`, "10.77.0.3:19090"),
      false,
    );
    assert.equal(
      loopbackEndpointsValid("http", "127.0.0.1:18080", `127.0.0.1:${port}`),
      true,
    );
    assert.equal(
      loopbackEndpointsValid("udp", "127.0.0.1:18080", `127.0.0.1:${port}`),
      false,
    );
  }
  assert.equal(
    networkValid(d, "http", "10.77.0.2:18080", "10.77.0.4:80"),
    false,
  );
  for (const port of ["080", "0443", "22", "81", "0", "65536"])
    assert.equal(
      loopbackEndpointsValid("http", "127.0.0.1:18080", `127.0.0.1:${port}`),
      false,
    );
});
test("network errors identify their actual editable field", () => {
  const d = networkDraft();
  d.enabled = true;
  d.sources = "10.77.0.4/32";
  d.target = "10.77.0.0/24";
  assert.equal(
    networkValidation(d, "tcp", "0.0.0.0:18080", "10.77.0.3:19090"),
    "listen",
  );
  assert.equal(
    networkValidation(d, "tcp", "10.77.0.2:18080", "host:19090"),
    "target",
  );
  assert.equal(
    networkValidation(d, "tcp", "10.77.0.2:18080", "10.78.0.3:19090"),
    "network-target",
  );
  d.authority = "127.0.0.1:16666";
  assert.equal(
    networkValidation(d, "http", "10.77.0.2:18080", "10.77.0.3:19090"),
    "network-authority",
  );
  d.sources = "bad";
  assert.equal(
    networkValidation(d, "http", "10.77.0.2:18080", "10.77.0.3:19090"),
    "network-sources",
  );
});
test("private policy is explicit, detached and protocol bound", () => {
  const draft = networkDraft();
  draft.enabled = true;
  draft.sources = "10.77.0.4/32, 10.77.0.5/32";
  draft.target = "10.77.0.0/24";
  draft.authority = "127.0.0.1:18080";
  assert.equal(networkPolicy(draft, "static")?.targetCIDR, "");
  assert.equal(networkPolicy(draft, "tcp")?.httpAuthority, undefined);
  const policy = networkPolicy(draft, "http")!;
  assert.equal(policy.httpAuthority, draft.authority);
  const restored = networkDraft(policy);
  restored.sources = "10.78.0.0/24";
  assert.deepEqual(policy.sourceCIDRs, ["10.77.0.4/32", "10.77.0.5/32"]);
  assert.equal(
    networkValid(draft, "http", "10.77.0.2:18080", "10.77.0.3:19090"),
    true,
  );
  for (const address of [
    "0.0.0.0:18080",
    "8.8.8.8:18080",
    "host:18080",
    "10.77.0.2:018080",
  ])
    assert.equal(
      networkValid(draft, "http", address, "10.77.0.3:19090"),
      false,
    );
  draft.enabled = false;
  assert.equal(networkPolicy(draft, "http"), undefined);
});
test("CIDRs are canonical, unique, private and contain the approved target", () => {
  const d = networkDraft();
  d.enabled = true;
  d.target = "10.77.0.0/24";
  for (const sources of [
    "",
    "0.0.0.0/0",
    "10.77.0.1/24",
    "10.77.0.0/24,10.77.0.0/24",
  ]) {
    d.sources = sources;
    assert.equal(
      networkValid(d, "tcp", "10.77.0.2:18080", "10.77.0.3:19090"),
      false,
    );
  }
  d.sources = "10.77.0.4/32";
  assert.equal(
    networkValid(d, "tcp", "10.77.0.2:18080", "10.78.0.3:19090"),
    false,
  );
});

test("numeric backend target CIDR membership uses existing admitted canonical prefixes", () => {
  for (const [target, cidr, want] of [
    ["10.77.0.0:80", "10.77.0.0/24", true],
    ["10.77.0.255:443", "10.77.0.0/24", true],
    ["10.76.255.255:19091", "10.77.0.0/24", false],
    ["10.77.1.0:19091", "10.77.0.0/24", false],
    ["10.77.0.5:19091", "10.77.0.5/32", true],
    ["10.77.0.6:19091", "10.77.0.5/32", false],
    ["127.0.0.1:443", "127.0.0.1/32", true],
    ["127.0.0.2:443", "127.0.0.1/32", false],
    ["10.77.0.5:19091", "10.77.0.1/24", false],
    ["10.77.0.5:19091", "10.77.0.0/024", false],
    ["8.8.8.8:443", "8.8.8.8/32", false],
    ["10.77.0.5:81", "10.77.0.0/24", false],
    ["10.77.0.5:080", "10.77.0.0/24", false],
    ["host.test:443", "10.77.0.0/24", false],
  ] as const)
    assert.equal(backendTargetInCIDR(target, cidr), want, `${target} ${cidr}`);
});

test("numeric IPv6 backend containment keeps family host-prefix and safety boundaries", () => {
  for (const [target, cidr, want] of [
    ["[fd42:77::]:80", "fd42:77::/64", true],
    ["[fd42:77::ffff:ffff:ffff:ffff]:443", "fd42:77::/64", true],
    ["[fd42:77:0:1::]:19091", "fd42:77::/64", false],
    ["[fd42:77::5]:19091", "fd42:77::5/128", true],
    ["[fd42:77::6]:19091", "fd42:77::5/128", false],
    ["[::1]:443", "::1/128", true],
    ["[fd42:77::5]:19091", "fd42:77::1/64", false],
    ["[fd42:77::5]:19091", "fd42:77::/129", false],
    ["[fd42:77::5]:19091", "10.77.0.0/24", false],
    ["10.77.0.5:19091", "fd42:77::/64", false],
    ["[fe80::1%lo0]:19091", "fe80::/10", false],
    ["[fc00::1]:19091", "fc00::/8", false],
    ["[2001:db8::1]:19091", "2001:db8::/32", false],
    ["[::ffff:10.77.0.5]:19091", "10.77.0.0/24", false],
  ] as const)
    assert.equal(backendTargetInCIDR(target, cidr), want, `${target} ${cidr}`);
});

test("shared containment preserves main validation order and protocol limits", () => {
  const d = networkDraft();
  d.enabled = true;
  d.sources = "10.77.0.4/32";
  d.target = "10.77.0.0/24";
  assert.equal(
    networkValidation(d, "http", "bad", "10.78.0.3:19090"),
    "listen",
  );
  assert.equal(
    networkValidation(d, "http", "10.77.0.2:18080", "8.8.8.8:443"),
    "target",
  );
  d.sources = "bad";
  assert.equal(
    networkValidation(d, "http", "10.77.0.2:18080", "10.78.0.3:19090"),
    "network-sources",
  );
  d.sources = "10.77.0.4/32";
  assert.equal(
    networkValidation(d, "tcp", "10.77.0.2:18080", "10.77.0.3:443"),
    "target",
  );
  assert.equal(networkValidation(d, "static", "10.77.0.2:18080", ""), null);
  d.target = "fd42:77::/64";
  assert.equal(
    networkValidation(d, "http", "10.77.0.2:18080", "[fd42:77::3]:443"),
    null,
  );
  assert.equal(
    networkValidation(d, "http", "10.77.0.2:18080", "[fd42:78::3]:443"),
    "network-target",
  );
});

test("shared containment preserves dual main target errors without broadening literal policy", () => {
  const d = networkDraft();
  d.enabled = true;
  d.sources = "10.77.0.4/32";
  d.target = "10.77.0.0/24";
  d.target6 = "fd42:77::/64";
  const dns = {
    family: "dual" as const,
    resolver: "127.0.0.1:53",
    addresses: [],
  };
  assert.equal(
    networkValidation(d, "http", "10.77.0.2:18080", "10.77.0.3:443", "", dns),
    null,
  );
  assert.equal(
    networkValidation(
      d,
      "http",
      "10.77.0.2:18080",
      "[fd42:77::3]:443",
      "",
      dns,
    ),
    null,
  );
  assert.equal(
    networkValidation(
      d,
      "http",
      "10.77.0.2:18080",
      "[fd42:78::3]:443",
      "",
      dns,
    ),
    "network-target6",
  );
  d.target6 = "fd42:77::1/64";
  assert.equal(
    networkValidation(d, "http", "10.77.0.2:18080", "10.77.0.3:443", "", dns),
    "network-target6",
  );
  d.target = "10.77.0.1/24";
  assert.equal(
    networkValidation(
      d,
      "http",
      "10.77.0.2:18080",
      "[fd42:77::3]:443",
      "",
      dns,
    ),
    "network-target",
  );
});
