import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const parserRequire = createRequire(
  require.resolve("@typescript-eslint/typescript-estree"),
);
const { Minimatch } = parserRequire("minimatch");

test("lint parser glob preprocessing respects a small expansion budget", () => {
  // Keep this fixture small and require an explicit bounded rejection.
  const pattern = Array.from({ length: 5 }, (_, i) => `**/../segment${i}`).join(
    "/",
  );
  assert.throws(
    () =>
      new Minimatch(pattern, {
        optimizationLevel: 2,
        braceExpandMax: 8,
      }),
    {
      name: "RangeError",
      message: /^optimizationLevel 2: too many patterns /,
    },
  );
  const ordinary = new Minimatch("src/**/*.ts", { dot: true });
  assert.equal(ordinary.match("src/forms/policy.ts"), true);
  assert.equal(ordinary.match("dist/policy.ts"), false);
  assert.equal(ordinary.match("src/.hidden/policy.ts"), true);
});
