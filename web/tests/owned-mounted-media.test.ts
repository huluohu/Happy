import test from "node:test";
import assert from "node:assert/strict";
import {
  isMountedMedia,
  ownedFolderItem,
  ownedFolderView,
  ownedMountedMediaItem,
} from "../src/owned-folders-model.ts";
import { decodeDLNAFolder } from "../src/dlna-model.ts";

const folder = "d-" + "a".repeat(32);
const file = {
  id: "f-" + "d".repeat(32),
  name: "approved.WAV",
  bytes: 16_777_220,
  revision: 1,
  sha256: "f".repeat(64),
  trashed: false,
};
const view = {
  version: 3,
  generation: 4,
  current: { id: folder, parent: "root", name: "reviewed", revision: 2 },
  children: [],
  items: [file],
};
test("only an explicitly profiled enrolled child can present a larger media file", () => {
  assert.throws(() => ownedFolderItem(file));
  assert.throws(() => ownedFolderView(view, folder));
  assert.throws(() =>
    ownedFolderView({ ...view, mountedMedia: "made-up" }, folder),
  );
  assert.throws(() =>
    ownedFolderView(
      {
        ...view,
        mountedMedia: "mounted-media-v1",
        current: {
          id: "root",
          parent: "",
          name: "root",
          revision: 2,
        },
      },
      "root",
    ),
  );
  assert.deepEqual(ownedMountedMediaItem(file), file);
  assert.deepEqual(
    ownedFolderView({ ...view, mountedMedia: "mounted-media-v1" }, folder)
      .items,
    [file],
  );
  for (const candidate of [
    { ...file, name: ".wav" },
    { ...file, name: "not.mp3" },
    { ...file, bytes: 33_554_433 },
  ]) {
    assert.equal(isMountedMedia(candidate.name, candidate.bytes), false);
    assert.throws(() => ownedMountedMediaItem(candidate));
  }
});
test("the real DLNA folder decoder only sees the larger candidate from a profiled catalog", () => {
  assert.throws(() =>
    decodeDLNAFolder({ ...view, overLimit: false, excluded: 0 }, folder),
  );
  assert.deepEqual(
    decodeDLNAFolder(
      {
        ...view,
        overLimit: false,
        excluded: 0,
        mountedMedia: "mounted-media-v1",
      },
      folder,
    ).items,
    [file],
  );
});

test("mounted intake submits bounded review, the same raw File once, and separate cancel", async (t) => {
  const {
    cancelMountedMedia,
    previewMountedMedia,
    setExpectedSession,
    writeMountedMedia,
  } = await import("../src/api.ts");
  const stamp = "1".repeat(64),
    id = "2".repeat(32);
  setExpectedSession(stamp);
  const nativeFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = nativeFetch;
    setExpectedSession("");
  });
  const selected = new File([new Uint8Array(file.bytes)], file.name);
  const upload = {
    parent: folder,
    parentRevision: view.current.revision,
    name: file.name,
    version: view.version,
    generation: view.generation,
  };
  const signal = new AbortController().signal;
  let digest = "";
  const seen: string[] = [];
  globalThis.fetch = async (path, init) => {
    assert.equal(init?.method, "POST");
    assert.equal(init?.cache, "no-store");
    assert.equal(init?.redirect, "error");
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("X-Happy-Session"), stamp);
    const reply = (status: number, value: unknown) => {
      const body = JSON.stringify(value);
      return new Response(body, {
        status,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(body)),
        },
      });
    };
    const action = String(path).split("/").at(-1);
    assert.equal(path, "/api/files/folders/media-intake/" + action);
    seen.push(action!);
    if (action === "preview") {
      assert.equal(headers.get("Content-Type"), "application/json");
      const proposal = JSON.parse(init!.body as string);
      assert.deepEqual(proposal.upload, upload);
      assert.equal(proposal.bytes, selected.size);
      digest = proposal.sha256;
      assert.match(digest, /^[a-f0-9]{64}$/);
      return reply(200, {
        id,
        expires: new Date(Date.now() + 50_000).toISOString(),
        proposal,
        destination: view.current,
      });
    }
    assert.equal(headers.get("X-Happy-Media-Review"), id);
    if (action === "write") {
      assert.equal(init?.body, selected);
      assert.equal(headers.get("Content-Type"), "application/octet-stream");
      assert.equal(headers.get("Content-Length"), null);
      return reply(201, { ...file, sha256: digest });
    }
    assert.equal(action, "cancel");
    assert.equal(init?.body, undefined);
    return reply(200, { cancelled: true });
  };
  const review = await previewMountedMedia(upload, selected, stamp, signal);
  assert.deepEqual(seen, ["preview"]);
  await cancelMountedMedia(review.id, stamp, signal);
  const next = await previewMountedMedia(upload, selected, stamp, signal);
  assert.deepEqual(await writeMountedMedia(next, selected, stamp, signal), {
    ...file,
    sha256: digest,
  });
  assert.deepEqual(seen, ["preview", "cancel", "preview", "write"]);
});
