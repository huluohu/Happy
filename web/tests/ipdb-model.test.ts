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
