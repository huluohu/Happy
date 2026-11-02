import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const parserRequire = createRequire(
  require.resolve("@typescript-eslint/typescript-estree"),
);
const { Minimatch } = parserRequire("minimatch");

test("lint parser glob preprocessing respects a small expansion budget", () => {
  // Only32 possible branches on the old implementation: reproduce the missing
  // budget without executing the advisory's expensive denial-of-service input.
  const pattern = Array.from({ length: 5 }, (_, i) => `**/../segment${i}`).join(
    "/",
  );
  const compiled = new Minimatch(pattern, {
    optimizationLevel: 2,
    braceExpandMax: 8,
  });
  assert.ok(
    compiled.set.length <= 8,
    `expanded ${compiled.set.length} patterns past budget8`,
  );
  const ordinary = new Minimatch("src/**/*.ts", { dot: true });
  assert.equal(ordinary.match("src/forms/policy.ts"), true);
  assert.equal(ordinary.match("dist/policy.ts"), false);
  assert.equal(ordinary.match("src/.hidden/policy.ts"), true);
});
