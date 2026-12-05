import assert from "node:assert/strict";
import test from "node:test";
import { createHash } from "node:crypto";
import { setExpectedSession } from "../src/api.ts";
import {
  deleteDAVFile,
  loadDAVDelete,
  DAVDeleteUnconfirmed,
} from "../src/files-dav-write-api.ts";

test("delete verifies the original version and retains an uncertain backup receipt without retrying", async () => {
  const original = globalThis.fetch;
  const authority = { session: "a".repeat(64), owner: "b".repeat(64) };
  const sourceId = "dav-" + "f".repeat(32);
  const proof = "c".repeat(64);
  const input = {
    sourceId,
    folder: ["目录"],
    name: "测试文件.bin",
    ifMatch: '"v1"',
  };
  const bytes = Uint8Array.of(27, 0, 255, 42);
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const signal = new AbortController().signal;
  const steps: string[] = [];
  let phase: "uncertain" | "valid" | "stale" | "full" = "uncertain";
  const response = (v: unknown, status = 200) => {
    const body = JSON.stringify(v);
    return new Response(body, {
      status,
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(Buffer.byteLength(body)),
      },
    });
  };
  setExpectedSession(authority.session);
  globalThis.fetch = async (route, init) => {
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("X-Happy-Session"), authority.session);
    assert.equal(init?.credentials, "same-origin");
    assert.equal(init?.redirect, "error");
    if (route === "/api/files/dav-source/download") {
      steps.push("read");
      assert.deepEqual(JSON.parse(String(init?.body)), {
        name: input.name,
        folder: input.folder,
        ifMatch: input.ifMatch,
      });
      return new Response(bytes, {
        headers: {
          "Content-Type": "application/octet-stream",
          "Content-Length": "4",
          ETag: phase === "stale" ? '"v2"' : input.ifMatch,
        },
      });
    }
    assert.equal(route, "/api/files/dav-source/write/delete");
    assert.equal(headers.get("X-Happy-Owner"), authority.owner);
    if (init?.method === "GET") {
      steps.push("status");
      return response({ sourceId });
    }
    steps.push("delete");
    assert.equal(init?.method, "POST");
    assert.deepEqual(JSON.parse(String(init?.body)), {
      ...input,
      sha256,
      confirm: true,
    });
    if (phase === "uncertain")
      return response(
        { code: "dav_source_write_unconfirmed", backupId: proof },
        503,
      );
    if (phase === "full")
      return response({ code: "dav_source_recovery_full" }, 507);
    return response({ deleted: true, sha256, backupId: proof });
  };
  try {
    assert.equal(await loadDAVDelete(authority, signal), sourceId);
    await assert.rejects(
      deleteDAVFile(authority, signal, input),
      (e) => e instanceof DAVDeleteUnconfirmed && e.backupId === proof,
    );
    assert.deepEqual(steps, ["status", "read", "delete"]);
    phase = "valid";
    assert.equal(await deleteDAVFile(authority, signal, input), proof);
    phase = "full";
    await assert.rejects(
      deleteDAVFile(authority, signal, input),
      /dav_source_recovery_full/,
    );
    phase = "stale";
    await assert.rejects(
      deleteDAVFile(authority, signal, input),
      /dav_source_revision_changed/,
    );
    assert.deepEqual(steps.slice(3), [
      "read",
      "delete",
      "read",
      "delete",
      "read",
    ]);
  } finally {
    setExpectedSession("");
    globalThis.fetch = original;
  }
});
