import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
const source = readFileSync(
  new URL("../../internal/server/oidc_callback_page.go", import.meta.url),
  "utf8",
);
const script = source.split("const oidcCallbackScript = `")[1]?.split("`\n")[0];
assert.ok(script);
async function run(query: string, succeeds = true) {
  const events: unknown[][] = [];
  const status = { textContent: "" };
  await runInNewContext(script!, {
    URL,
    Set,
    Error,
    JSON,
    location: {
      href: "http://127.0.0.1:8090/api/oidc/callback?" + query,
      pathname: "/api/oidc/callback",
      replace: (path: string) => events.push(["redirect", path]),
    },
    history: {
      replaceState: (...args: unknown[]) => events.push(["clear", ...args]),
    },
    document: { getElementById: () => status },
    fetch: async (
      path: string,
      options: { body: string; credentials: string; redirect: string },
    ) => {
      events.push([
        "fetch",
        path,
        JSON.parse(options.body),
        options.credentials,
        options.redirect,
      ]);
      return { ok: succeeds };
    },
  });
  return { events, status };
}
test("OIDC callback clears URL before same-origin completion and never follows remote redirect", async () => {
  const { events } = await run(
    "state=synthetic&code=private-code&iss=https%3A%2F%2Fissuer.invalid",
  );
  assert.equal(events[0][0], "clear");
  assert.deepEqual(events[1], [
    "fetch",
    "/api/oidc/complete",
    {
      state: "synthetic",
      code: "private-code",
      issuer: "https://issuer.invalid",
      error: "",
    },
    "same-origin",
    "error",
  ]);
  assert.deepEqual(events[2], ["redirect", "/"]);
});
test("OIDC callback rejects repeated, missing, ambiguous and oversized fields without exchange", async () => {
  for (const query of [
    "state=a&state=b&code=c",
    "code=c",
    "state=a",
    "state=a&code=b&error=denied",
    "state=a&code=b&next=https://evil.invalid",
    "state=a&code=" + "x".repeat(8193),
  ]) {
    const { events, status } = await run(query);
    assert.equal(events.length, 1);
    assert.equal(events[0][0], "clear");
    assert.match(status.textContent, /failed/);
  }
});
test("OIDC callback failed exchange never navigates or renders provider-controlled HTML", async () => {
  const { events, status } = await run("state=a&error=%3Cscript%3E", false);
  assert.equal(events.length, 2);
  assert.doesNotMatch(status.textContent, /script/);
  assert.match(status.textContent, /failed/);
});
