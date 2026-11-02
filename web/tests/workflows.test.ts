import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
const root = new URL("../../.github/workflows/", import.meta.url);
test("every workflow keeps minimum permissions, fixed action commits and no PR-to-release credential path", () => {
  const files = readdirSync(root).filter((v) => v.endsWith(".yml"));
  assert.equal(files.length, 3);
  for (const f of files) {
    const source = readFileSync(new URL(f, root), "utf8");
    assert.match(source, /contents: read/);
    assert.match(source, /persist-credentials: false/);
    assert.match(source, /package-manager-cache: false/);
    assert.doesNotMatch(
      source,
      /pull_request_target|workflow_run|secrets\.|contents: write|id-token: write/,
    );
    for (const match of source.matchAll(/uses:\s*(\S+)/g))
      assert.match(match[1], /^actions\/[a-z-]+@[a-f0-9]{40}$/);
  }
});
