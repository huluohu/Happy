import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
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

test("the real product launcher limits workers without dropping test files", () => {
  const directory = mkdtempSync(join(tmpdir(), "happy-product-launch-"));
  try {
    const launcher = join(directory, "select-product-tests.mts");
    copyFileSync(
      new URL("./select-product-tests.ts", import.meta.url),
      launcher,
    );
    writeFileSync(
      join(directory, "workflows.test.ts"),
      'throw new Error("hosted audit must remain separate");',
    );
    for (const name of ["first", "second"]) {
      writeFileSync(
        join(directory, name + ".test.ts"),
        `import assert from "node:assert/strict";
assert.ok(process.execArgv.includes("--test-concurrency=1"), "must bound product workers");
console.log("ran ${name}");`,
      );
    }
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    const result = spawnSync(
      process.execPath,
      ["--experimental-strip-types", launcher],
      { encoding: "utf8", env },
    );
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    for (const name of ["first", "second"])
      assert.match(result.stdout, new RegExp("ran " + name));
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
