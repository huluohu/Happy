import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { setExpectedSession } from "../src/api.ts";
import { verifiedIconPNG } from "../src/icon-png-download.ts";

const session = "a".repeat(64);
const png = Uint8Array.from(
  Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jSO0AAAAASUVORK5CYII=",
    "base64",
  ),
);
const item = {
  id: "i-" + "a".repeat(32),
  name: "sample",
  tags: [],
  hash: createHash("sha256").update(png).digest("hex"),
  mediaType: "image/png" as const,
  revision: 1,
  deleted: false,
  builtin: false,
};

test("read one exact own PNG with pinned session and validate every byte before returning", async (t) => {
  setExpectedSession(session);
  const previous = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = previous;
    setExpectedSession("");
  });
  let count = 0;
  globalThis.fetch = async (url, init) => {
    count++;
    assert.equal(
      String(url),
      "/api/icons/image?id=" + item.id + "&hash=" + item.hash,
    );
    assert.equal(init?.redirect, "error");
    assert.equal(init?.credentials, "same-origin");
    assert.equal(new Headers(init?.headers).get("X-Happy-Session"), session);
    return new Response(png, { headers: { "Content-Type": "image/png" } });
  };
  const blob = await verifiedIconPNG(
    item,
    session,
    new AbortController().signal,
  );
  assert.equal(blob.type, "image/png");
  assert.deepEqual(new Uint8Array(await blob.arrayBuffer()), png);
  assert.equal(count, 1);
  await assert.rejects(
    verifiedIconPNG(
      { ...item, mediaType: "image/svg+xml" },
      session,
      new AbortController().signal,
    ),
  );
  await assert.rejects(
    verifiedIconPNG(
      { ...item, builtin: true },
      session,
      new AbortController().signal,
    ),
  );
  await assert.rejects(
    verifiedIconPNG(item, "b".repeat(64), new AbortController().signal),
  );
  assert.equal(count, 1);
  for (const [data, media] of [
    [png, "text/plain"],
    [png.slice(0, -1), "image/png"],
    [new Uint8Array(131073), "image/png"],
  ] as const) {
    globalThis.fetch = async () =>
      new Response(data, { headers: { "Content-Type": media } });
    await assert.rejects(
      verifiedIconPNG(item, session, new AbortController().signal),
    );
  }
});
