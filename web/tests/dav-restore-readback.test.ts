import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import {
  downloadFilesDAV,
  readDAVRestoreTarget,
} from "../src/files-dav-api.ts";
import * as recovery from "../src/files-dav-recovery-api.ts";
import { click, flush, harness, set } from "./auth-static-harness.ts";

const session = "b".repeat(64),
  owner = "c".repeat(64);
const bytes = new Uint8Array([0, 17, 255]);
const preview = {
  backupId: "a".repeat(64),
  sourceId: "dav-" + "d".repeat(32),
  folder: ["Owned"],
  name: "source.bin",
  etag: '"original"',
  sha256: createHash("sha256").update(bytes).digest("hex"),
  bytes: bytes.length,
  canRestore: true,
};
const base = "/api/files/dav-source",
  review = base + "/write/recovery";
const longest = "文".repeat(85);
for (const [target, result, scenario] of [
  ["a".repeat(121), "match", "121 characters"],
  [longest, "match", "255 UTF-8 bytes"],
  [longest, "different", "different bytes"],
  [longest, "unavailable", "changed source"],
] as const) {
  test("WebDAV restore readback only: " + scenario, async (t) => {
    const calls: string[] = [];
    let restoreSent = false;
    let targetRead = false;
    setExpectedSession(session);
    t.after(() => setExpectedSession(""));
    t.mock.method(
      globalThis,
      "fetch",
      async (url: string, init: RequestInit) => {
        calls.push(url);
        const headers = new Headers(init.headers);
        assert.equal(headers.get("X-Happy-Session"), session);
        assert.equal(init.method, "POST");
        const body = JSON.parse(String(init.body));
        if (url === base + "/download") {
          assert.equal(headers.get("X-Happy-DAV-Source"), preview.sourceId);
          assert.deepEqual(body, { folder: preview.folder, name: target });
          targetRead = true;
          return new Response(
            result === "different" ? new Uint8Array([0, 17, 1]) : bytes,
            {
              headers: {
                "Content-Length": String(bytes.length),
                "Content-Type": "application/octet-stream",
                "X-Happy-DAV-Source":
                  result === "unavailable"
                    ? "dav-" + "e".repeat(32)
                    : preview.sourceId,
              },
            },
          );
        }
        assert.equal(headers.get("X-Happy-Owner"), owner);
        if (url === review + "/restore") {
          assert.deepEqual(body, {
            backupId: preview.backupId,
            sourceId: preview.sourceId,
            sha256: preview.sha256,
            confirm: true,
            copyName: target,
          });
          restoreSent = true;
          throw new TypeError("receipt unavailable");
        }
        assert.equal(url, review);
        assert.deepEqual(body, { backupId: preview.backupId, download: false });
        const json = JSON.stringify(preview);
        return new Response(json, {
          headers: {
            "Content-Length": String(json.length),
            "Content-Type": "application/json",
          },
        });
      },
    );
    const host = harness(
      async () => {
        throw Error("unexpected API");
      },
      undefined,
      { imports: { "./files-dav-recovery-api": recovery } },
    );
    const view = host.mount("DAVRecoveryPanel.vue", {
      active: true,
      session,
      owner,
      locale: "en",
      receipt: preview.backupId,
      currentSource: preview.sourceId,
    });
    t.after(() => view.app.unmount());
    const node = (id: string) => {
      const n = host.nodes().find((x) => x.props["data-testid"] === id);
      assert.ok(n, id);
      return n;
    };
    await flush();
    await click(node("dav-recovery-preview"));
    for (const invalid of [longest + "a", "../sibling", "%2f"]) {
      await set(node("dav-restore-copy-name"), invalid);
      assert.equal(node("dav-restore-ack").props.disabled, true);
    }
    await set(node("dav-restore-copy-name"), target);
    await set(node("dav-restore-ack"), true);
    await click(node("dav-restore-confirm"));
    assert.equal(restoreSent, true);
    assert.ok(node("dav-restore-unknown"));
    assert.equal(node("dav-restore-verify").props.disabled, true);
    assert.deepEqual(calls, [review, review + "/restore"]);
    await set(node("dav-restore-verify-ack"), true);
    await click(node("dav-restore-verify"));
    assert.equal(targetRead, true);
    assert.ok(node("dav-restore-verify-" + result));
    assert.ok(node("dav-restore-unknown"));
    assert.equal(node("dav-restore-confirm").props.disabled, true);
    await assert.rejects(
      downloadFilesDAV(
        target,
        session,
        new AbortController().signal,
        preview.folder,
        preview.sourceId,
      ),
      /files_invalid/,
    );
    assert.deepEqual(calls, [
      review,
      review + "/restore",
      review,
      base + "/download",
    ]);
  });
}

test("verification does not relax path or character rules", async (t) => {
  setExpectedSession(session);
  t.after(() => setExpectedSession(""));
  let attempts = 0;
  t.mock.method(globalThis, "fetch", async () => {
    attempts++;
    throw Error("unexpected read");
  });
  for (const name of [
    longest + "a",
    "%2F",
    "x\\y",
    "x/y",
    "..",
    "CON.txt",
    "x\u202Ey",
    "x?y",
    "<file>",
    "a\u0301",
  ]) {
    await assert.rejects(
      readDAVRestoreTarget(
        name,
        session,
        new AbortController().signal,
        preview.folder,
        preview.sourceId,
        bytes.length,
      ),
      /files_invalid/,
    );
  }
  assert.equal(attempts, 0);
});
