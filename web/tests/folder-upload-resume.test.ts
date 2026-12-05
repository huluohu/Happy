import test from "node:test";
import assert from "node:assert/strict";
import { ownedFoldersUpload, setExpectedSession } from "../src/api.ts";
import { fileSHA256 } from "../src/file-browser-model.ts";

const stamp = "1".repeat(64);
const id = "2".repeat(32);
const original = new Uint8Array([1, 2, 0, 255]);
const file = new File([original], "fixture.bin");
const folder = {
  parent: "root",
  name: file.name,
  parentRevision: 1,
  version: 1,
  generation: 1,
};
const digest = await fileSHA256(original);
const item = {
  id: "f-" + "a".repeat(32),
  name: file.name,
  bytes: file.size,
  revision: 1,
  sha256: digest,
  trashed: false,
};

for (const scenario of [
  "missing-chunk",
  "missing-status",
  "lost-final",
  "foreign-offset",
  "cancel",
] as const) {
  test("resumable upload " + scenario, async (t) => {
    setExpectedSession(stamp);
    const nativeFetch = globalThis.fetch;
    t.after(() => {
      globalThis.fetch = nativeFetch;
      setExpectedSession("");
    });
    const signal = new AbortController();
    let offset = 0;
    let attempts = 0;
    let checks = 0;
    const seen: string[] = [];
    globalThis.fetch = async (path, init) => {
      assert.equal(path, "/api/files/folders/upload-resume");
      assert.equal(init?.method, "POST");
      const headers = new Headers(init?.headers);
      assert.equal(headers.get("X-Happy-Session"), stamp);
      const request = JSON.parse(
        Buffer.from(
          headers.get("X-Happy-Folder-Resume")!,
          "base64url",
        ).toString(),
      );
      if (request.action !== "start") assert.equal(request.id, id);
      seen.push(request.action);
      const reply = (status: number, extra = {}) =>
        new Response(
          JSON.stringify({ id, size: file.size, offset, ...extra }),
          { status, headers: { "Content-Type": "application/json" } },
        );
      switch (request.action) {
        case "start":
          return reply(201);
        case "chunk":
          attempts++;
          assert.equal(request.offset, 0);
          assert.deepEqual(
            new Uint8Array(await (init!.body as Blob).arrayBuffer()),
            original,
          );
          if (scenario === "cancel") {
            signal.abort();
            throw new TypeError("lost upload");
          }
          if (
            (scenario === "missing-chunk" ||
              scenario === "missing-status" ||
              scenario === "foreign-offset") &&
            attempts === 1
          )
            throw new TypeError("lost upload");
          offset = file.size;
          return reply(200);
        case "status":
          checks++;
          if (scenario === "missing-status" && checks === 1)
            throw new TypeError("still offline");
          if (scenario === "foreign-offset") return reply(200, { offset: 1 });
          return reply(200);
        case "finish":
          if (scenario === "lost-final")
            throw new TypeError("commit receipt went missing");
          return reply(201, { item });
        case "cancel":
          return reply(200);
        default:
          throw Error("unexpected action");
      }
    };
    const result = ownedFoldersUpload(folder, file, stamp, signal.signal);
    if (scenario === "missing-chunk") {
      assert.deepEqual(await result, item);
      assert.deepEqual(seen, ["start", "chunk", "status", "chunk", "finish"]);
    } else if (scenario === "missing-status") {
      assert.deepEqual(await result, item);
      assert.deepEqual(seen, [
        "start",
        "chunk",
        "status",
        "status",
        "chunk",
        "finish",
      ]);
    } else {
      await assert.rejects(result, /connection_unknown/);
      if (scenario === "cancel") assert.deepEqual(seen, ["start", "chunk"]);
      if (scenario === "foreign-offset")
        assert.deepEqual(seen, ["start", "chunk", "status", "cancel"]);
      if (scenario === "lost-final")
        assert.deepEqual(seen, ["start", "chunk", "finish"]);
    }
  });
}
