import test from "node:test";
import assert from "node:assert/strict";
import { readComparedCertificate, setExpectedSession } from "../src/api.ts";

test("explicit comparison uses only fixed same-origin saved certificate read and current session", async () => {
  const session = "a".repeat(64),
    original = globalThis.fetch;
  const signal = new AbortController().signal;
  let calls = 0;
  setExpectedSession(session);
  try {
    globalThis.fetch = async (input, init) => {
      calls++;
      assert.equal(input, "/api/certificates/read");
      assert.equal(init?.method, "POST");
      assert.equal(init?.mode, "same-origin");
      assert.equal(init?.redirect, "error");
      assert.equal(init?.cache, "no-store");
      assert.equal(new Headers(init?.headers).get("X-Happy-Session"), session);
      assert.deepEqual(JSON.parse(String(init?.body)), {
        name: "local-synthetic",
        hostname: "",
      });
      return Response.json({ name: "local-synthetic" });
    };
    assert.deepEqual(
      await readComparedCertificate("local-synthetic", session, signal),
      { name: "local-synthetic" },
    );
    await assert.rejects(
      readComparedCertificate("local-synthetic", "b".repeat(64), signal),
    );
    assert.equal(calls, 1);
    globalThis.fetch = async () =>
      Response.json({ code: "certificate_unavailable" }, { status: 404 });
    await assert.rejects(
      readComparedCertificate("local-synthetic", session, signal),
      { message: "certificate_unavailable" },
    );
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});
