import test from "node:test";
import assert from "node:assert/strict";
import {
  networkDraft,
  networkPolicy,
  networkValid,
  networkValidation,
  loopbackEndpointsValid,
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
  assert.equal(networkPolicy(draft, "static"), undefined);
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
