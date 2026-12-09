import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { selectProductTests } from "./select-product-tests.ts";

test("Docker selects every web test except the one hosted-workflow audit", () => {
  const files = readdirSync(new URL("./", import.meta.url));
  assert.deepEqual(
    selectProductTests(files),
    files
      .filter(
        (file) => file.endsWith(".test.ts") && file !== "workflows.test.ts",
      )
      .sort(),
  );
  assert.deepEqual(
    selectProductTests([
      "workflows.test.ts",
      "new-product.test.ts",
      "helper.ts",
    ]),
    ["new-product.test.ts"],
  );
});

test("the selector refuses a missing hosted audit or empty product suite", () => {
  assert.throws(
    () => selectProductTests(["new-product.test.ts"]),
    /missing hosted workflow audit/i,
  );
  assert.throws(
    () => selectProductTests(["workflows.test.ts", "helper.ts"]),
    /no product tests/i,
  );
});

test("package scripts retain the default full audit and expose a separate product gate", () => {
  const scripts = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  ).scripts;
  assert.equal(
    scripts.test,
    "node --experimental-strip-types --test tests/*.test.ts",
  );
  assert.equal(
    scripts["test:product"],
    "node --experimental-strip-types tests/select-product-tests.ts",
  );
});
