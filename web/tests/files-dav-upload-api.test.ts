import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { setExpectedSession } from "../src/api.ts";
import { loadDAVUpload, uploadDAVFile } from "../src/files-dav-write-api.ts";

test("upload sends the exact confirmed bytes and SHA-256 only to the owner endpoint", async () => {
  const previous = globalThis.fetch;
  const authority = { session: "a".repeat(64), owner: "b".repeat(64) };
  const sourceId = "dav-" + "c".repeat(32);
  const contents = Uint8Array.of(0xff, 0, 0xc4, 10);
  const file = new File([contents], "案例 A.bin");
  const sha256 = createHash("sha256").update(contents).digest("hex");
  const lifetime = new AbortController().signal;
  let requests = 0;
  function reply(value: unknown, status: number) {
    const body = JSON.stringify(value);
    return new Response(body, {
      status,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(Buffer.byteLength(body)),
      },
    });
  }
  setExpectedSession(authority.session);
  globalThis.fetch = async (route, init) => {
    requests++;
    assert.equal(route, "/api/files/dav-source/write/create");
    assert.equal(init?.credentials, "same-origin");
    assert.equal(init?.redirect, "error");
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("X-Happy-Session"), authority.session);
    assert.equal(headers.get("X-Happy-Owner"), authority.owner);
    if (init?.method === "GET")
      return reply({ sourceId, maxBytes: 8 << 20 }, 200);
    assert.equal(init?.method, "POST");
    assert.equal(headers.get("Content-Type"), "application/octet-stream");
    const metadata = headers.get("X-Happy-DAV-Create");
    assert.ok(metadata);
    assert.deepEqual(
      JSON.parse(Buffer.from(metadata, "base64url").toString("utf8")),
      { sourceId, folder: ["案例"], name: file.name, sha256, confirm: true },
    );
    assert.ok(init.body instanceof Blob);
    assert.deepEqual(new Uint8Array(await init.body.arrayBuffer()), contents);
    if (requests === 2) return reply({ created: true, sha256 }, 201);
    if (requests === 3) return reply({ code: "dav_source_file_exists" }, 409);
    return reply({ created: true, sha256: "0".repeat(64) }, 201);
  };
  try {
    assert.deepEqual(await loadDAVUpload(authority, lifetime), {
      sourceId,
      maxBytes: 8 << 20,
    });
    await uploadDAVFile(authority, lifetime, sourceId, ["案例"], file, 8 << 20);
    await assert.rejects(
      uploadDAVFile(authority, lifetime, sourceId, ["案例"], file, 8 << 20),
      /dav_upload_exists/,
    );
    await assert.rejects(
      uploadDAVFile(authority, lifetime, sourceId, ["案例"], file, 8 << 20),
      /dav_upload_unconfirmed/,
    );
    await assert.rejects(
      uploadDAVFile(authority, lifetime, sourceId, [], file, 1),
      /dav_upload_size/,
    );
    setExpectedSession("d".repeat(64));
    await assert.rejects(
      uploadDAVFile(authority, lifetime, sourceId, [], file, 8 << 20),
      /files_forbidden/,
    );
    assert.equal(requests, 4);
  } finally {
    globalThis.fetch = previous;
    setExpectedSession("");
  }
});
