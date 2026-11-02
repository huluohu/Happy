import test from "node:test";
import assert from "node:assert/strict";
import { certificateFileInput } from "../src/certificate-input.ts";
const file = (data: Uint8Array) => ({
  size: data.length,
  arrayBuffer: async () => data.slice().buffer,
});
test("DER file input preserves binary bytes with explicit base64 while PEM preserves exact UTF8 including BOM", async () => {
  const binary = new Uint8Array([0x30, 0x81, 0xfe, 0x00, 0xff, 0x80, 0x0a]);
  assert.deepEqual(await certificateFileInput(file(binary), "der"), {
    der: Buffer.from(binary).toString("base64"),
  });
  const text = "\ufeff \r\n-----BEGIN CERTIFICATE-----\nexact\n";
  assert.deepEqual(
    await certificateFileInput(file(new TextEncoder().encode(text)), "pem"),
    { pem: text },
  );
});
test("file limits are format-specific and invalid formats/UTF8/changed bytes fail without a request", async () => {
  for (const [format, length] of [
    ["der", 0],
    ["der", 16385],
    ["pem", 0],
    ["pem", 65537],
  ] as const) {
    let reads = 0;
    await assert.rejects(
      certificateFileInput(
        {
          size: length,
          arrayBuffer: async () => {
            reads++;
            return new ArrayBuffer(0);
          },
        },
        format,
      ),
    );
    assert.equal(reads, 0);
  }
  assert.ok(
    "der" in (await certificateFileInput(file(new Uint8Array(16384)), "der")),
  );
  assert.ok(
    "pem" in (await certificateFileInput(file(new Uint8Array(65536)), "pem")),
  );
  await assert.rejects(
    certificateFileInput(file(new Uint8Array([255])), "pem"),
  );
  await assert.rejects(
    certificateFileInput(file(new Uint8Array([0])), "unknown" as "der"),
  );
  await assert.rejects(
    certificateFileInput(
      { size: 1, arrayBuffer: async () => new ArrayBuffer(2) },
      "der",
    ),
  );
});

test("all six format and size errors describe both supported certificate encodings", async () => {
  const { messages } = await import("../src/locales.ts");
  for (const catalog of Object.values(messages)) {
    for (const key of ["certificate_invalid", "certificate_limit"] as const) {
      assert.ok(
        catalog[key].includes("PEM") && catalog[key].includes("DER"),
        key,
      );
    }
    assert.ok(
      catalog.certificate_limit.includes("16") &&
        catalog.certificate_limit.includes("64"),
    );
  }
});
