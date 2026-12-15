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
  const read = selected.arrayBuffer.bind(selected);
  let readAt = 0,
    sentAt = 0,
    sentWall = 0;
  selected.arrayBuffer = async () => {
    const bytes = await read();
    readAt = performance.now();
    return bytes;
  };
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
      sentAt = performance.now();
      sentWall = Date.now();
      assert.equal(headers.get("Content-Type"), "application/json");
      const proposal = JSON.parse(init!.body as string);
      assert.deepEqual(Object.keys(proposal).sort(), [
        "bytes",
        "sha256",
        "upload",
      ]);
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
  assert.ok(readAt > 0 && review.requestedAt.mono >= readAt);
  assert.ok(
    review.requestedAt.mono <= sentAt && review.requestedAt.wall <= sentWall,
  );
  await cancelMountedMedia(review.id, stamp, signal);
  const next = await previewMountedMedia(upload, selected, stamp, signal);
  assert.deepEqual(await writeMountedMedia(next, selected, stamp, signal), {
    ...file,
    sha256: digest,
  });
  assert.deepEqual(seen, ["preview", "cancel", "preview", "write"]);
});

test("only the exact mounted folder item can produce a verified larger download", async (t) => {
  const { ownedFoldersDownload, setExpectedSession } = await import(
    "../src/api.ts"
  );
  const { fileSHA256 } = await import("../src/file-browser-model.ts");
  const stamp = "1".repeat(64);
  setExpectedSession(stamp);
  const nativeFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = nativeFetch;
    setExpectedSession("");
  });
  const raw = new Uint8Array(file.bytes);
  raw.set([8, 9, 21, 2], raw.length - 4);
  const mountedItem = { ...file, sha256: await fileSHA256(raw) };
  const viewScope = ownedFolderView(
    { ...view, items: [mountedItem], mountedMedia: "mounted-media-v1" },
    folder,
  );
  const signal = new AbortController().signal;
  let requests = 0,
    altered = false;
  globalThis.fetch = async (path, init) => {
    requests++;
    assert.equal(path, "/api/files/folders/download");
    assert.equal(init?.credentials, "same-origin");
    assert.equal(init?.redirect, "error");
    assert.equal(new Headers(init?.headers).get("X-Happy-Session"), stamp);
    assert.deepEqual(JSON.parse(init?.body as string), {
      parent: folder,
      fileId: mountedItem.id,
      revision: mountedItem.revision,
      sha256: mountedItem.sha256,
    });
    const bytes = altered ? new Uint8Array(raw.length) : raw;
    return new Response(bytes, {
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(bytes.length),
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Content-Disposition": "attachment; filename=not-from-the-user.bin",
        "Content-Security-Policy": "default-src 'none'; sandbox",
      },
    });
  };
  for (const invalid of [
    () => ownedFoldersDownload(folder, mountedItem, stamp, signal),
    () => ownedFoldersDownload("root", mountedItem, stamp, signal, viewScope),
    () =>
      ownedFoldersDownload(
        folder,
        { ...mountedItem, revision: 2 },
        stamp,
        signal,
        viewScope,
      ),
    () =>
      ownedFoldersDownload(
        folder,
        { ...mountedItem, sha256: "d".repeat(64) },
        stamp,
        signal,
        viewScope,
      ),
  ]) {
    await assert.rejects(async () => invalid());
  }
  assert.equal(requests, 0);
  const delivered = await ownedFoldersDownload(
    folder,
    mountedItem,
    stamp,
    signal,
    viewScope,
  );
  assert.equal(delivered.type, "application/octet-stream");
  assert.equal(delivered.size, mountedItem.bytes);
  assert.equal(
    await fileSHA256(new Uint8Array(await delivered.arrayBuffer())),
    mountedItem.sha256,
  );
  altered = true;
  await assert.rejects(async () =>
    ownedFoldersDownload(folder, mountedItem, stamp, signal, viewScope),
  );
  assert.equal(requests, 2);
});

test("mounted larger rename binds the reviewed parent and item revision, and preserves format and bytes", async (t) => {
  const { ownedFoldersRenameFile, setExpectedSession } = await import(
    "../src/api.ts"
  );
  const stamp = "1".repeat(64);
  setExpectedSession(stamp);
  const nativeFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = nativeFetch;
    setExpectedSession("");
  });
  const scope = ownedFolderView(
    { ...view, mountedMedia: "mounted-media-v1" },
    folder,
  );
  const request = {
    parent: folder,
    parentRevision: view.current.revision,
    fileId: file.id,
    fileRevision: file.revision,
    version: view.version,
    generation: view.generation,
    name: "renamed.wav",
  };
  const signal = new AbortController().signal;
  let dispatches = 0,
    corrupt = false;
  globalThis.fetch = async (path, init) => {
    dispatches++;
    assert.equal(path, "/api/files/folders/rename-file");
    assert.deepEqual(JSON.parse(init?.body as string), request);
    assert.equal(new Headers(init?.headers).get("X-Happy-Session"), stamp);
    const reply = {
      ...file,
      name: request.name,
      revision: file.revision + 1,
      sha256: corrupt ? "1".repeat(64) : file.sha256,
    };
    return new Response(JSON.stringify(reply), {
      headers: { "Content-Type": "application/json" },
    });
  };
  for (const invalid of [
    () => ownedFoldersRenameFile(request, file, stamp, signal),
    () =>
      ownedFoldersRenameFile(
        { ...request, parent: "root" },
        file,
        stamp,
        signal,
        scope,
      ),
    () =>
      ownedFoldersRenameFile(
        { ...request, name: "relabeled.mp4" },
        file,
        stamp,
        signal,
        scope,
      ),
    () =>
      ownedFoldersRenameFile(
        { ...request, name: "unsupported.txt" },
        file,
        stamp,
        signal,
        scope,
      ),
    () =>
      ownedFoldersRenameFile(
        { ...request, generation: scope.generation + 1 },
        file,
        stamp,
        signal,
        scope,
      ),
    () =>
      ownedFoldersRenameFile(
        request,
        { ...file, sha256: "2".repeat(64) },
        stamp,
        signal,
        scope,
      ),
  ])
    await assert.rejects(async () => invalid());
  assert.equal(dispatches, 0);
  assert.deepEqual(
    await ownedFoldersRenameFile(request, file, stamp, signal, scope),
    { ...file, name: request.name, revision: 2 },
  );
  corrupt = true;
  await assert.rejects(async () =>
    ownedFoldersRenameFile(request, file, stamp, signal, scope),
  );
  assert.equal(
    dispatches,
    2,
    "an uncertain or incorrect receipt is not retried",
  );
});

test("larger file rename needs a fresh DLNA selection despite unchanged bytes", async () => {
  const { dlnaSavedSourceFreshness } = await import("../src/dlna-model.ts");
  const old = {
    folderId: folder,
    fileId: file.id,
    revision: file.revision,
    sha256: file.sha256,
    mime: "audio/wav",
    title: file.name,
  };
  const renamed = {
    ...file,
    name: "new title.wav",
    revision: file.revision + 1,
  };
  assert.equal(dlnaSavedSourceFreshness(old, [file]), "matches");
  assert.equal(dlnaSavedSourceFreshness(old, [renamed]), "changed");
  assert.equal(
    dlnaSavedSourceFreshness(
      { ...old, revision: renamed.revision, title: renamed.name },
      [renamed],
    ),
    "matches",
  );
});

test("larger mount move binds both reviewed directories and never accepts a changed file", async (t) => {
  const { ownedFoldersMoveFile, setExpectedSession } = await import(
    "../src/api.ts"
  );
  const stamp = "1".repeat(64);
  setExpectedSession(stamp);
  const previous = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = previous;
    setExpectedSession("");
  });
  const origin = ownedFolderView(
    { ...view, mountedMedia: "mounted-media-v1" },
    folder,
  );
  const target = "d-" + "b".repeat(32);
  const to = ownedFolderView(
    {
      ...view,
      current: { id: target, parent: "root", name: "destination", revision: 3 },
      items: [],
      mountedMedia: "mounted-media-v1",
    },
    target,
  );
  const payload = {
    from: folder,
    to: target,
    fromRevision: view.current.revision,
    toRevision: to.current.revision,
    version: view.version,
    generation: view.generation,
    fileId: file.id,
    fileRevision: file.revision,
  };
  const signal = new AbortController().signal;
  let sends = 0,
    corrupt = false;
  globalThis.fetch = async (path, init) => {
    sends++;
    assert.equal(path, "/api/files/folders/move-file");
    assert.deepEqual(JSON.parse(init?.body as string), payload);
    const result = {
      ...file,
      revision: file.revision + 1,
      sha256: corrupt ? "2".repeat(64) : file.sha256,
    };
    return new Response(JSON.stringify(result), {
      headers: { "Content-Type": "application/json" },
    });
  };
  for (const rejected of [
    () => ownedFoldersMoveFile(payload, file, stamp, signal),
    () =>
      ownedFoldersMoveFile(payload, file, stamp, signal, {
        from: origin,
        to: { ...to, mountedMedia: undefined },
      }),
    () =>
      ownedFoldersMoveFile(payload, file, stamp, signal, {
        from: origin,
        to: { ...to, generation: to.generation + 1 },
      }),
    () =>
      ownedFoldersMoveFile({ ...payload, to: "root" }, file, stamp, signal, {
        from: origin,
        to,
      }),
    () =>
      ownedFoldersMoveFile(
        payload,
        { ...file, sha256: "1".repeat(64) },
        stamp,
        signal,
        { from: origin, to },
      ),
  ])
    await assert.rejects(rejected);
  assert.equal(sends, 0);
  assert.deepEqual(
    await ownedFoldersMoveFile(payload, file, stamp, signal, {
      from: origin,
      to,
    }),
    { ...file, revision: file.revision + 1 },
  );
  corrupt = true;
  await assert.rejects(() =>
    ownedFoldersMoveFile(payload, file, stamp, signal, { from: origin, to }),
  );
  assert.equal(sends, 2);
});

for (const toTrash of [true, false]) {
  test(
    "larger mounted media visibility is scoped to the reviewed bucket: " +
      toTrash,
    async (t) => {
      const { ownedFoldersSetTrashed, setExpectedSession } = await import(
        "../src/api.ts"
      );
      const session = "1".repeat(64);
      const nativeFetch = globalThis.fetch;
      t.after(() => {
        globalThis.fetch = nativeFetch;
        setExpectedSession("");
      });
      setExpectedSession(session);
      const original = { ...file, revision: 2, trashed: !toTrash };
      const expected = { ...original, revision: 3, trashed: toTrash };
      const catalog = ownedFolderView(
        {
          ...view,
          mountedMedia: "mounted-media-v1",
          current: { ...view.current, revision: 3 },
          version: 4,
          generation: 6,
          items: toTrash ? [original] : [],
          ...(!toTrash ? { trash: [original] } : {}),
        },
        folder,
      );
      const request = {
        parent: folder,
        parentRevision: 3,
        fileId: original.id,
        fileRevision: 2,
        version: 4,
        generation: 6,
      };
      const signal = new AbortController().signal;
      let writes = 0,
        wrong = false;
      globalThis.fetch = async (path, init) => {
        writes++;
        assert.equal(
          path,
          "/api/files/folders/" + (toTrash ? "trash-file" : "restore-file"),
        );
        assert.equal(
          new Headers(init?.headers).get("X-Happy-Session"),
          session,
        );
        assert.deepEqual(JSON.parse(init?.body as string), request);
        return new Response(
          JSON.stringify(
            wrong ? { ...expected, sha256: "0".repeat(64) } : expected,
          ),
          { headers: { "Content-Type": "application/json" } },
        );
      };
      for (const candidate of [
        undefined,
        { ...catalog, mountedMedia: undefined },
        { ...catalog, items: [], trash: [] },
        { ...catalog, generation: 7 },
        { ...catalog, version: 5 },
        { ...catalog, current: { ...catalog.current, revision: 4 } },
      ])
        await assert.rejects(
          ownedFoldersSetTrashed(
            request,
            original,
            toTrash,
            session,
            signal,
            candidate,
          ),
        );
      for (const invalid of [
        { ...original, bytes: 33_554_433 },
        { ...original, name: "moved.txt" },
        { ...original, sha256: "0".repeat(64) },
        { ...original, trashed: toTrash },
      ])
        await assert.rejects(
          ownedFoldersSetTrashed(
            request,
            invalid,
            toTrash,
            session,
            signal,
            catalog,
          ),
        );
      const send = () =>
        ownedFoldersSetTrashed(
          request,
          original,
          toTrash,
          session,
          signal,
          catalog,
        );
      setExpectedSession("2".repeat(64));
      await assert.rejects(send());
      assert.equal(writes, 0);
      setExpectedSession(session);
      assert.deepEqual(await send(), expected);
      wrong = true;
      await assert.rejects(send());
      assert.equal(writes, 2, "no retry on wrong acknowledgement");
    },
  );
}
