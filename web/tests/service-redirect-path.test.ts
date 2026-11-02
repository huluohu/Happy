import test from "node:test";
import assert from "node:assert/strict";
import * as model from "../src/service-redirect-model.ts";
const draft = {
  httpAction: "redirect" as const,
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  httpRedirectStatus: 302,
  httpRedirectQuery: "drop" as const,
};
test("terminal path variables validate without allowing variable authority or normalizing attacks", () => {
  for (const suffix of ["/archive/{PATH}", "/archive{path}", "{path}"]) {
    assert.equal(
      model.redirectPolicyError({
        ...draft,
        httpRedirectURL: "http://" + draft.target + suffix,
      }),
      null,
      suffix,
    );
  }
  for (const suffix of [
    "/{path}",
    "/a{PATH}",
    "/{PATH}/tail",
    "/{PATH}/{PATH}",
    "/a/../{PATH}",
    "/a%2fb/{PATH}",
    "/fixed?q={PATH}",
  ]) {
    assert.notEqual(
      model.redirectPolicyError({
        ...draft,
        httpRedirectURL: "http://" + draft.target + suffix,
      }),
      null,
      suffix,
    );
  }
});
test("path selector derives from URL and cannot repair invalid drafts into valid policy", () => {
  assert.equal(typeof model.redirectPathMode, "function");
  assert.equal(typeof model.withRedirectPathMode, "function");
  const fixed = "http://127.0.0.1:19090/archive?q=?";
  const upper = model.withRedirectPathMode(fixed, "PATH");
  assert.equal(upper, "http://127.0.0.1:19090/archive/{PATH}?q=?");
  assert.equal(model.redirectPathMode(upper), "PATH");
  const lower = model.withRedirectPathMode(upper, "path");
  assert.equal(lower, "http://127.0.0.1:19090/archive{path}?q=?");
  assert.equal(model.redirectPathMode(lower), "path");
  assert.equal(model.withRedirectPathMode(lower, "fixed"), fixed);
  const bad = "http://127.0.0.1:19090/a/../admin";
  assert.equal(model.withRedirectPathMode(bad, "PATH"), bad);
});

test("root and trailing-slash selector transitions preserve the literal prefix", () => {
  const origin = "http://127.0.0.1:19090";
  assert.equal(
    model.withRedirectPathMode(origin + "/{PATH}", "fixed"),
    origin + "/",
  );
  assert.equal(
    model.withRedirectPathMode(origin + "{path}", "PATH"),
    origin + "/{PATH}",
  );
  assert.equal(
    model.withRedirectPathMode(origin + "/archive/{PATH}?q=?", "fixed"),
    origin + "/archive/?q=?",
  );
  assert.equal(
    model.withRedirectPathMode(origin + "/archive/", "fixed"),
    origin + "/archive/",
  );
  assert.equal(
    model.withRedirectPathMode(origin + "/archive/", "PATH"),
    origin + "/archive/{PATH}",
  );
});
