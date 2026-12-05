"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

// Caller-selected compiler or PATH, project-selected version. No machine path or
// global settings; preserve inherited platform proxy, CA and temporary settings.
function fixtureGoEnvironment(root, inherited = process.env) {
  const version = fs
    .readFileSync(path.join(root, ".go-version"), "utf8")
    .trim();
  assert.match(version, /^1\.\d+\.\d+$/, "Invalid project Go version");
  const go = inherited.HAPPY_GO_BIN || "go";
  const env = {
    ...inherited,
    GOTOOLCHAIN: "go" + version,
    GOPROXY: "off",
    GOMODCACHE: inherited.GOMODCACHE || path.join(root, ".cache/go-mod"),
    GOCACHE: inherited.GOCACHE || path.join(root, ".cache/go-build"),
  };
  if (inherited.HAPPY_GO_BIN) {
    assert.ok(path.isAbsolute(go), "HAPPY_GO_BIN must be absolute");
    assert.ok(
      ["go", "go.exe"].includes(path.basename(go)),
      "Expected go executable",
    );
    const directory = path.dirname(go);
    assert.ok(
      !directory.includes(path.delimiter),
      "HAPPY_GO_BIN directory must not contain the PATH delimiter",
    );
    env.PATH = inherited.PATH
      ? directory + path.delimiter + inherited.PATH
      : directory;
  }
  return { go, env };
}
module.exports = { fixtureGoEnvironment };
