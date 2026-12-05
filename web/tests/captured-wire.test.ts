import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync as readPhysical } from "node:fs";
import { decodeCapturedWire, readFileSync } from "./captured-wire.ts";
const expected =
  "42bc6b2758bbd7e055de2fda1006dd4d1edde81ee6c07e4d09374b4e56494048";
const url = new URL(
  "./fixtures/cloudflare-dns-task1-snapshot.json",
  import.meta.url,
);
test("formatted capture envelope restores independently pinned original wire bytes", () => {
  const raw = readFileSync(url);
  assert.equal(createHash("sha256").update(raw).digest("hex"), expected);
  assert.equal(JSON.parse(raw.toString()).schema, 35);
  assert.equal(readFileSync(url, "utf8"), raw.toString());
  const envelope = JSON.parse(readPhysical(url, "utf8"));
  assert.equal(envelope.encoding, "base64");
  assert.deepEqual(decodeCapturedWire(readPhysical(url), expected), raw);
});
test("envelope cannot authorize its own replacement hash or extra metadata", () => {
  const bytes = Buffer.from('{"changed":true}'),
    sha = createHash("sha256").update(bytes).digest("hex"),
    envelope = {
      encoding: "base64",
      sha256: sha,
      bodyBase64: bytes.toString("base64"),
    };
  assert.throws(() =>
    decodeCapturedWire(Buffer.from(JSON.stringify(envelope)), expected),
  );
  assert.throws(() =>
    decodeCapturedWire(
      Buffer.from(JSON.stringify({ ...envelope, token: "x" })),
      sha,
    ),
  );
  assert.throws(() =>
    decodeCapturedWire(
      Buffer.from(
        JSON.stringify({ ...envelope, bodyBase64: envelope.bodyBase64 + "!" }),
      ),
      sha,
    ),
  );
});
