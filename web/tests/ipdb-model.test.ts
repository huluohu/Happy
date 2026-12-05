import { comparisonIPDBInputs } from "../src/ipdb-model.ts";
import test from "node:test";
import assert from "node:assert/strict";
import { IPDBReadEpoch } from "../src/ipdb-model.ts";
test("IP lookup success and authorization errors from old input or unmounted session are ignored", () => {
  const epoch = new IPDBReadEpoch();
  const old = epoch.begin();
  const current = epoch.begin();
  assert.equal(epoch.accepts(old), false);
  assert.equal(epoch.accepts(current), true);
  epoch.invalidate();
  assert.equal(epoch.accepts(current), false);
});

test("comparison parses two to four distinct IPv4 or native IPv6 literals only", () => {
  assert.deepEqual(comparisonIPDBInputs("192.0.2.8\n2001:0DB8:0:0:0:0:0:1"), [
    "192.0.2.8",
    "2001:db8::1",
  ]);
  for (const inputs of [
    "192.0.2.8",
    "192.0.2.8\n192.0.2.9\n192.0.2.10\n192.0.2.11\n192.0.2.12",
    "192.0.2.8\n192.0.2.9/24",
    "192.0.2.8\nexample.test",
    "192.0.2.8\n192.0.2.008",
    "192.0.2.8\n2001:db8::1%eth0",
    "2001:0db8::1\n2001:db8::1",
  ])
    assert.equal(comparisonIPDBInputs(inputs), null);
});
