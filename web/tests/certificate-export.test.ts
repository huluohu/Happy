import test from "node:test";
import assert from "node:assert/strict";
import { exportCertificate } from "../src/api.ts";
import { BlobArtifact } from "../src/download-artifact.ts";
import { certificateDownloadCurrent } from "../src/certificate-model.ts";
import type { State } from "../src/api.ts";

test("public export validates exact received digest and bound response identity", async () => {
  const content = "PUBLIC SYNTHETIC PEM\n";
  const hash = Array.from(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(content)),
    ),
  )
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const filename = `happy-public-cert-v3-${hash.slice(0, 12)}.pem`;
  const headers = {
    "Content-Type": "application/x-pem-file",
    "Content-Disposition": `attachment; filename="${filename}"`,
    "X-Happy-SHA256": hash,
    "X-Happy-Config-Version": "3",
  };
  const original = globalThis.fetch;
  try {
    globalThis.fetch = async (input, init) => {
      assert.equal(input, "/api/certificates/export");
      assert.equal(init?.redirect, "error");
      return new Response(content, { headers });
    };
    const artifact = await exportCertificate("cert", 3, hash);
    assert.equal(artifact.content, content);
    assert.equal(artifact.filename, filename);
    for (const changed of [
      { "X-Happy-SHA256": "0".repeat(64) },
      { "X-Happy-Config-Version": "4" },
      { "Content-Disposition": 'attachment; filename="../private.key"' },
      { "Content-Type": "text/html" },
    ]) {
      globalThis.fetch = async () =>
        new Response(content, { headers: { ...headers, ...changed } });
      await assert.rejects(exportCertificate("cert", 3, hash));
    }
    globalThis.fetch = async () => new Response("CORRUPTED", { headers });
    await assert.rejects(exportCertificate("cert", 3, hash));
    globalThis.fetch = async () => new Response("x".repeat(65537), { headers });
    await assert.rejects(exportCertificate("cert", 3, hash));
  } finally {
    globalThis.fetch = original;
  }
});
test("temporary Blob owner revokes replacements and cleanup without retaining content", () => {
  const revoked: string[] = [];
  let next = 0;
  const artifact = new BlobArtifact({
    createObjectURL: () => `blob:test-${++next}`,
    revokeObjectURL: (url) => revoked.push(url),
  });
  artifact.replace(new Blob(["public"]));
  assert.equal(artifact.url, "blob:test-1");
  artifact.replace(new Blob(["new"]));
  assert.deepEqual(revoked, ["blob:test-1"]);
  artifact.clear();
  artifact.clear();
  assert.deepEqual(revoked, ["blob:test-1", "blob:test-2"]);
  assert.equal(artifact.url, "");
});
test("download snapshot expires and rejects changed object version/hash/navigation", () => {
  const state = {
    version: 3,
    services: [
      { kind: "certificate", name: "cert", certificateSHA256: "hash" },
    ],
  } as State;
  const token = { name: "cert", version: 3, sha256: "hash", expiresAt: 1000 };
  assert.equal(certificateDownloadCurrent(token, state, 999, true), true);
  assert.equal(certificateDownloadCurrent(token, state, 1000, true), false);
  assert.equal(certificateDownloadCurrent(token, state, 999, false), false);
  assert.equal(
    certificateDownloadCurrent(token, { ...state, version: 4 }, 999, true),
    false,
  );
  assert.equal(
    certificateDownloadCurrent({ ...token, sha256: "other" }, state, 999, true),
    false,
  );
  assert.equal(
    certificateDownloadCurrent(token, { ...state, services: [] }, 999, true),
    false,
  );
});
