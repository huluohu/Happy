import test from "node:test";
import assert from "node:assert/strict";
import {
  cloudflareOperationText,
  cloudflareOperationLabels,
} from "../src/cloudflare-operation-locales.ts";
test("all six locales cover complete operation and recovery vocabulary", () => {
  for (const dictionary of [
    cloudflareOperationText,
    cloudflareOperationLabels,
  ]) {
    assert.equal(Object.keys(dictionary).length, 6);
    for (const value of Object.values(dictionary)) {
      assert.deepEqual(
        Object.keys(value).sort(),
        Object.keys(dictionary.en).sort(),
      );
      for (const text of Object.values(value))
        assert.ok(typeof text === "string" && text.trim().length > 0);
    }
  }
});
