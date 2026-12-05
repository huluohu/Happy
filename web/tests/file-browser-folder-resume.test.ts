import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { createFileTransport } from "../src/file-browser-api.ts";

const file = Uint8Array.of(0, 127, 255, 43, 65, 0);
const item = {
  id: "f-" + "1".repeat(32),
  name: "文件.bin",
  revision: 2,
  bytes: file.length,
  sha256: createHash("sha256").update(file).digest("hex"),
  trashed: false,
};
const validator = '"' + "a".repeat(64) + '"';
const safeHeaders = {
  "Content-Type": "application/octet-stream",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Content-Disposition": "attachment",
  "Content-Security-Policy": "default-src 'none'; sandbox",
};
for (const behavior of [
  "resume",
  "busy",
  "busy exhausted",
  "stale file",
  "wrong range",
  "full",
  "wrong validator",
  "bad digest",
  "cancel",
] as const) {
  test("folder download " + behavior, async (t) => {
    let calls = 0;
    const stop = new AbortController();
    t.mock.method(
      globalThis,
      "fetch",
      async (path: string, options: RequestInit) => {
        calls++;
        const headers = new Headers(options.headers);
        if (calls === 1) {
          assert.equal(path, "/api/files/folders/download");
          let read = 0;
          const unreachable = new ReadableStream<Uint8Array>(
            {
              pull(c) {
                if (read++ === 0) c.enqueue(file.subarray(0, 2));
                else {
                  if (behavior === "cancel") stop.abort();
                  c.error(new TypeError("connection interrupted"));
                }
              },
            },
            { highWaterMark: 0 },
          );
          return new Response(unreachable, {
            headers: {
              ...safeHeaders,
              "Content-Length": String(file.length),
              "X-Happy-Folder-Validator": validator,
            },
          });
        }
        assert.ok(
          calls === 2 ||
            (behavior === "busy" && calls === 3) ||
            (behavior === "busy exhausted" && calls <= 4),
        );
        assert.equal(path, "/api/files/folders/download-range");
        assert.equal(options.method, "GET");
        assert.equal(headers.get("Range"), "bytes=2-");
        assert.equal(headers.get("If-Range"), validator);
        assert.equal(headers.get("X-Happy-Session"), "c".repeat(64));
        assert.deepEqual(
          JSON.parse(
            Buffer.from(
              headers.get("X-Happy-Folder-Download")!,
              "base64url",
            ).toString(),
          ),
          {
            parent: "root",
            fileId: item.id,
            revision: item.revision,
            sha256: item.sha256,
          },
        );
        if (
          (behavior === "busy" && calls === 2) ||
          behavior === "busy exhausted"
        )
          return new Response('{"code":"files_busy"}', {
            status: 429,
            headers: { "Content-Type": "application/json" },
          });
        if (behavior === "stale file")
          return new Response('{"code":"files_conflict"}', {
            status: 409,
            headers: { "Content-Type": "application/json" },
          });
        if (behavior === "full")
          return new Response(file, {
            status: 200,
            headers: { ...safeHeaders, "Content-Length": "6", ETag: validator },
          });
        const remainder =
          behavior === "bad digest"
            ? Uint8Array.of(1, 2, 3, 4)
            : file.subarray(2);
        return new Response(remainder, {
          status: 206,
          headers: {
            ...safeHeaders,
            "Content-Length": "4",
            "Accept-Ranges": "bytes",
            "Content-Range":
              behavior === "wrong range" ? "bytes 1-4/6" : "bytes 2-5/6",
            ETag:
              behavior === "wrong validator"
                ? '"' + "b".repeat(64) + '"'
                : validator,
          },
        });
      },
    );
    const transport = createFileTransport(
      async () => {
        throw Error("unexpected JSON");
      },
      () => ({ "X-Happy-Session": "c".repeat(64) }),
      "root",
    );
    if (behavior === "resume" || behavior === "busy") {
      const blob = await transport.download(item, stop.signal);
      assert.deepEqual(new Uint8Array(await blob.arrayBuffer()), file);
      assert.equal(calls, behavior === "busy" ? 3 : 2);
    } else {
      await assert.rejects(transport.download(item, stop.signal));
      assert.equal(
        calls,
        behavior === "cancel" ? 1 : behavior === "busy exhausted" ? 4 : 2,
      );
    }
  });
}
