"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const os = require("node:os");
const { fixtureGoEnvironment } = require("./fixture-go-environment.cjs");
function project(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "happy-fixture-go-"));
  fs.writeFileSync(path.join(root, ".go-version"), "1.27.4\n");
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

test("fixture Go selection respects caller PATH and project caches without machine defaults", (t) => {
  const root = project(t);
  const inherited = {
    PATH: "/approved/bin:/usr/bin",
    HTTPS_PROXY: "http://owned-proxy.invalid:8080",
    SSL_CERT_FILE: "/approved/ca.pem",
    TMPDIR: "/approved/tmp",
    GOTMPDIR: "/approved/go-tmp",
    GOTOOLCHAIN: "auto",
  };
  const { go, env } = fixtureGoEnvironment(root, inherited);
  assert.equal(go, "go");
  assert.equal(env.PATH, "/approved/bin:/usr/bin");
  assert.equal(env.HTTPS_PROXY, inherited.HTTPS_PROXY);
  assert.equal(env.SSL_CERT_FILE, inherited.SSL_CERT_FILE);
  assert.equal(env.TMPDIR, inherited.TMPDIR);
  assert.equal(env.GOTMPDIR, inherited.GOTMPDIR);
  assert.equal(env.GOMODCACHE, path.join(root, ".cache/go-mod"));
  assert.equal(env.GOCACHE, path.join(root, ".cache/go-build"));
  assert.equal(env.GOPROXY, "off");
  assert.equal(env.GOTOOLCHAIN, "go1.27.4");
  assert.equal(inherited.GOTOOLCHAIN, "auto");
});

test("explicit compiler and cache settings are retained for wrapper and metadata commands", (t) => {
  const root = project(t);
  const inherited = {
    HAPPY_GO_BIN: "/approved/go/bin/go",
    PATH: "/usr/bin",
    GOMODCACHE: "/approved/modules",
    GOCACHE: "/approved/build-cache",
  };
  const { go, env } = fixtureGoEnvironment(root, inherited);
  assert.equal(go, "/approved/go/bin/go");
  assert.equal(env.PATH, "/approved/go/bin" + path.delimiter + "/usr/bin");
  assert.equal(env.GOMODCACHE, "/approved/modules");
  assert.equal(env.GOCACHE, "/approved/build-cache");
  assert.throws(
    () => fixtureGoEnvironment(root, { HAPPY_GO_BIN: "relative/go" }),
    /absolute/,
  );
  assert.throws(
    () => fixtureGoEnvironment(root, { HAPPY_GO_BIN: "/approved/not-go" }),
    /go executable/,
  );
});

test("source pin changes select the new compiler and malformed pins fail closed", (t) => {
  const root = project(t);
  fs.writeFileSync(path.join(root, ".go-version"), "1.27.5\n");
  assert.equal(fixtureGoEnvironment(root, {}).env.GOTOOLCHAIN, "go1.27.5");
  fs.writeFileSync(path.join(root, ".go-version"), "auto\n");
  assert.throws(
    () => fixtureGoEnvironment(root, {}),
    /Invalid project Go version/,
  );
});

test("explicit compiler directory containing the PATH delimiter is rejected", (t) => {
  const root = project(t);
  const go = path.join(
    "/approved",
    "sdk" + path.delimiter + "alternate",
    "bin",
    "go",
  );
  assert.throws(
    () => fixtureGoEnvironment(root, { HAPPY_GO_BIN: go, PATH: "/usr/bin" }),
    /PATH delimiter/,
  );
});

test("explicit compiler with missing or empty caller PATH has no empty component", (t) => {
  const root = project(t);
  for (const inherited of [
    { HAPPY_GO_BIN: "/approved/go/bin/go" },
    { HAPPY_GO_BIN: "/approved/go/bin/go", PATH: "" },
  ]) {
    const { go, env } = fixtureGoEnvironment(root, inherited);
    assert.equal(go, "/approved/go/bin/go");
    assert.equal(env.PATH, "/approved/go/bin");
    assert.deepEqual(env.PATH.split(path.delimiter), ["/approved/go/bin"]);
  }
});
