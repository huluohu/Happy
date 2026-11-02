import test from "node:test";
import assert from "node:assert/strict";
import { redirectPolicyError } from "../src/service-redirect-model.ts";

test("fixed redirect client validation preserves explicit standard ports and encoded Unicode without normalizing attacks", () => {
  const draft = {
    httpAction: "redirect" as const,
    listen: "127.0.0.1:18080",
    target: "127.0.0.1:19090",
    httpRedirectURL: "http://127.0.0.1:19090/fixed/%E4%B8%AD?q=a%2Bb",
    httpRedirectStatus: 302,
    httpRedirectQuery: "drop" as const,
  };
  assert.equal(redirectPolicyError(draft, "localhost"), null);
  assert.equal(redirectPolicyError(draft, "127.0.0.1"), "http-redirect-url");
  for (const port of [80, 443])
    assert.equal(
      redirectPolicyError(
        {
          ...draft,
          target: "127.0.0.1:" + port,
          httpRedirectURL: "https://127.0.0.1:" + port + "/",
        },
        "localhost",
      ),
      null,
    );
  for (const url of [
    "//evil.test/",
    "http://user:secret@127.0.0.1:19090/",
    "http://127.0.0.1:19090",
    "http://127.0.0.1:19090/%2fsecret",
    "http://127.0.0.1:19090/a%2Fb",
    "http://127.0.0.1:19090/a/../b",
    "http://127.0.0.1:19090/%2e%2e/b",
    "http://127.0.0.1:19090/{host}",
    "http://127.0.0.1:19090/path#fragment",
    "http://127.0.0.1:19090/?q=%0d%0aX:yes",
    "http://localhost:19090/",
    "http://127.0.0.1:19091/",
  ]) {
    assert.notEqual(
      redirectPolicyError({ ...draft, httpRedirectURL: url }, "localhost"),
      null,
      url,
    );
  }
  assert.equal(
    redirectPolicyError(
      { ...draft, httpRedirectURL: "http://127.0.0.1:19090/fixed?q=?" },
      "localhost",
    ),
    null,
  );
  assert.equal(
    redirectPolicyError({ ...draft, httpRedirectStatus: 300 }),
    "http-redirect-status",
  );
  assert.equal(
    redirectPolicyError({ ...draft, httpRedirectQuery: "preserve" }),
    "http-redirect-query",
  );
  assert.equal(
    redirectPolicyError({
      ...draft,
      httpRedirectQuery: "preserve",
      httpRedirectURL: "http://127.0.0.1:19090/",
    }),
    null,
  );
  assert.equal(redirectPolicyError({ ...draft, httpAction: "proxy" }), null);
});
