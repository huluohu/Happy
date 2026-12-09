import assert from "node:assert/strict";
import {
  ownedFoldersCreate,
  ownedFoldersList,
  ownedFoldersMove,
  ownedFoldersMoveFile,
  ownedFoldersRename,
  ownedFoldersRenameFile,
  ownedFoldersSetTrashed,
  ownedFoldersUpload,
  ownedFoldersDownload,
  setExpectedSession,
} from "../src/api.ts";

let input = "";
for await (const chunk of process.stdin) input += chunk;
const config = JSON.parse(input) as {
  origin: string;
  cookie: string;
  stamp: string;
  parent: string;
  destination: string;
};
const origin = new URL(config.origin);
assert.match(origin.origin, /^https:\/\/localhost:[0-9]+$/);
const actualFetch = globalThis.fetch;
let injectDownloadDisconnect = false;
let resumedRequests = 0;
let loseOneUploadReply = true;
let uploadOffsetReads = 0;
let uploadSubmission = 0;
let uploadStarted = false;
let renameSubmissions = 0;
globalThis.fetch = async (path, init) => {
  assert.equal(typeof path, "string");
  const endpoint = new URL(path as string, origin);
  assert.equal(endpoint.origin, origin.origin);
  const headers = new Headers(init?.headers);
  headers.set("Origin", origin.origin);
  headers.set("Cookie", config.cookie);
  const res = await actualFetch(endpoint, { ...init, headers });
  if (endpoint.pathname === "/api/files/folders/rename-file") {
    renameSubmissions++;
    assert.equal(renameSubmissions, 1, "a lost rename receipt must not replay");
    assert.equal(res.status, 200);
    await res.body?.cancel();
    throw new TypeError("simulated loss of an accepted HTTPS rename receipt");
  }
  if (endpoint.pathname === "/api/files/folders/upload-resume") {
    const meta = JSON.parse(
      Buffer.from(
        headers.get("X-Happy-Folder-Resume")!,
        "base64url",
      ).toString(),
    );
    if (meta.action === "start") uploadStarted = res.status === 201;
    if (meta.action === "chunk" && loseOneUploadReply) {
      assert.equal(res.status, 200);
      loseOneUploadReply = false;
      await res.body?.cancel();
      throw new TypeError("simulated loss of an accepted HTTPS chunk receipt");
    }
    if (meta.action === "status") {
      assert.equal(res.status, 200);
      uploadOffsetReads++;
    }
    if (meta.action === "finish") uploadSubmission++;
  }
  if (endpoint.pathname.endsWith("/download-range") && res.status === 206) {
    resumedRequests++;
    assert.equal(headers.get("Range"), "bytes=2-");
    assert.match(headers.get("If-Range") ?? "", /^"[0-9a-f]{64}"$/);
  }
  if (
    !injectDownloadDisconnect ||
    endpoint.pathname !== "/api/files/folders/download"
  )
    return res;
  injectDownloadDisconnect = false;
  assert.equal(res.status, 200);
  assert.match(
    res.headers.get("X-Happy-Folder-Validator") ?? "",
    /^"[0-9a-f]{64}"$/,
  );
  const source = res.body!.getReader();
  let prefix = false;
  const interrupted = new ReadableStream<Uint8Array>(
    {
      async pull(controller) {
        if (!prefix) {
          prefix = true;
          const { value } = await source.read();
          assert.ok(value && value.length >= 2);
          controller.enqueue(value.subarray(0, 2));
        } else {
          await source.cancel();
          controller.error(new TypeError("synthetic body interruption"));
        }
      },
    },
    { highWaterMark: 0 },
  );
  return new Response(interrupted, {
    status: res.status,
    headers: res.headers,
  });
};
setExpectedSession(config.stamp);
const signal = new AbortController().signal;
const before = await ownedFoldersList(config.parent, config.stamp, signal);
assert.equal(before.children.length, 1);
assert.equal(before.children[0]?.name, "Invoices");
const inputFolder = {
  parent: config.parent,
  parentRevision: before.current.revision,
  version: before.version,
  generation: before.generation,
  name: "Verified via frontend",
};
const written = await ownedFoldersCreate(inputFolder, config.stamp, signal);
assert.equal(written.name, inputFolder.name);
await assert.rejects(
  ownedFoldersCreate(inputFolder, config.stamp, signal),
  /files_conflict/,
);
const after = await ownedFoldersList(config.parent, config.stamp, signal);
assert.ok(after.children.some((r) => r.id === written.id));
assert.equal(after.children.length, 2);
const dest = await ownedFoldersList(config.destination, config.stamp, signal);
const move = {
  from: config.parent,
  to: config.destination,
  folder: written.id,
  fromRevision: after.current.revision,
  toRevision: dest.current.revision,
  folderRevision: written.revision,
  version: dest.version,
  generation: dest.generation,
};
const moved = await ownedFoldersMove(move, written.name, config.stamp, signal);
assert.equal(moved.parent, config.destination);
await assert.rejects(
  ownedFoldersMove(move, written.name, config.stamp, signal),
  /files_conflict/,
);
const fromReadback = await ownedFoldersList(
  config.parent,
  config.stamp,
  signal,
);
const toReadback = await ownedFoldersList(
  config.destination,
  config.stamp,
  signal,
);
assert.ok(!fromReadback.children.some((r) => r.id === moved.id));
assert.deepEqual(
  toReadback.children.find((r) => r.id === moved.id),
  moved,
);
const renameFolder = {
  parent: toReadback.current.id,
  parentRevision: toReadback.current.revision,
  folder: moved.id,
  folderRevision: moved.revision,
  name: "已更名資料夾",
  version: toReadback.version,
  generation: toReadback.generation,
};
const renamedDir = await ownedFoldersRename(renameFolder, config.stamp, signal);
await assert.rejects(
  ownedFoldersRename(renameFolder, config.stamp, signal),
  /files_conflict/,
);
const renamedDirectoryView = await ownedFoldersList(
  config.destination,
  config.stamp,
  signal,
);
assert.deepEqual(
  renamedDirectoryView.children.find((folder) => folder.id === moved.id),
  renamedDir,
);
assert.equal(renamedDir.name, renameFolder.name);
process.stdout.write(
  "actual frontend renamed the HTTPS folder and verified the exact result\n",
);
const uploadFrom = await ownedFoldersList(config.parent, config.stamp, signal);
const largeWitness = process.env.HAPPY_FOLDER_LARGE_WITNESS === "1";
const fixtureBytes = new Uint8Array(largeWitness ? 5 * 1024 * 1024 : 5);
fixtureBytes.set([0, 255, 23, 0, 6]);
if (largeWitness) fixtureBytes.set([65, 0, 255], fixtureBytes.length - 3);
const file = new File([fixtureBytes], "From actual frontend.bin");
const payload = await ownedFoldersUpload(
  {
    parent: config.parent,
    parentRevision: uploadFrom.current.revision,
    version: uploadFrom.version,
    generation: uploadFrom.generation,
    name: file.name,
  },
  file,
  config.stamp,
  signal,
);
assert.equal(uploadStarted, true);
assert.equal(uploadOffsetReads, 1);
assert.equal(uploadSubmission, 1);
console.log(
  "actual frontend recovered accepted HTTPS upload offset and finalized once",
);
const listed = await ownedFoldersList(config.parent, config.stamp, signal);
assert.deepEqual(
  listed.items.find((r) => r.id === payload.id),
  payload,
);
const downloaded = await ownedFoldersDownload(
  config.parent,
  payload,
  config.stamp,
  signal,
);
assert.deepEqual(new Uint8Array(await downloaded.arrayBuffer()), fixtureBytes);
const fileDestination = await ownedFoldersList(
  config.destination,
  config.stamp,
  signal,
);
const fileMove = {
  from: config.parent,
  to: config.destination,
  fileId: payload.id,
  fromRevision: listed.current.revision,
  toRevision: fileDestination.current.revision,
  fileRevision: payload.revision,
  version: fileDestination.version,
  generation: fileDestination.generation,
};
const movedFile = await ownedFoldersMoveFile(
  fileMove,
  payload,
  config.stamp,
  signal,
);
assert.equal(movedFile.revision, payload.revision + 1);
assert.equal(movedFile.sha256, payload.sha256);
const movedSource = await ownedFoldersList(config.parent, config.stamp, signal);
assert.ok(!movedSource.items.some((i) => i.id === payload.id));
const movedDestination = await ownedFoldersList(
  config.destination,
  config.stamp,
  signal,
);
assert.deepEqual(
  movedDestination.items.find((i) => i.id === payload.id),
  movedFile,
);
const movedBytes = await ownedFoldersDownload(
  config.destination,
  movedFile,
  config.stamp,
  signal,
);
assert.deepEqual(new Uint8Array(await movedBytes.arrayBuffer()), fixtureBytes);
const rename = {
  parent: config.destination,
  fileId: movedFile.id,
  fileRevision: movedFile.revision,
  parentRevision: movedDestination.current.revision,
  version: movedDestination.version,
  generation: movedDestination.generation,
  name: "完成.bin",
};
await assert.rejects(
  ownedFoldersRenameFile(rename, movedFile, config.stamp, signal),
);
assert.equal(renameSubmissions, 1);
const renamedView = await ownedFoldersList(
  config.destination,
  config.stamp,
  signal,
);
const renamedFile = renamedView.items.find((i) => i.id === movedFile.id);
assert.ok(renamedFile, "fresh HTTPS observation lost the reviewed file");
assert.deepEqual(renamedFile, {
  ...movedFile,
  revision: movedFile.revision + 1,
  name: rename.name,
});
assert.equal(
  renamedView.items.filter(
    (i) => i.id === movedFile.id || i.name === rename.name,
  ).length,
  1,
);
assert.equal(renameSubmissions, 1);
console.log(
  "actual frontend reconciled a lost HTTPS rename receipt by reading once without another submission",
);
injectDownloadDisconnect = true;
const renameBytes = await ownedFoldersDownload(
  config.destination,
  renamedFile,
  config.stamp,
  signal,
);
assert.deepEqual(new Uint8Array(await renameBytes.arrayBuffer()), fixtureBytes);
assert.equal(resumedRequests, 1);
process.stdout.write(
  "actual frontend combined prefix and one HTTPS 206 response\n",
);
const visibility = (
  view: Awaited<ReturnType<typeof ownedFoldersList>>,
  item: typeof renamedFile,
) => ({
  parent: view.current.id,
  parentRevision: view.current.revision,
  fileId: item.id,
  fileRevision: item.revision,
  version: view.version,
  generation: view.generation,
});
// The streamed bytes can reach the client just before the server releases the
// scoped descriptor. Take a fresh read snapshot before the next mutation.
const beforeTrash = await ownedFoldersList(
  config.destination,
  config.stamp,
  signal,
);
const trashed = await ownedFoldersSetTrashed(
  visibility(beforeTrash, renamedFile),
  renamedFile,
  true,
  config.stamp,
  signal,
);
const trashView = await ownedFoldersList(
  config.destination,
  config.stamp,
  signal,
);
assert.equal(
  trashView.items.some((i) => i.id === trashed.id),
  false,
);
assert.deepEqual(
  trashView.trash?.find((i) => i.id === trashed.id),
  trashed,
);
const restored = await ownedFoldersSetTrashed(
  visibility(trashView, trashed),
  trashed,
  false,
  config.stamp,
  signal,
);
const restoredBytes = await ownedFoldersDownload(
  config.destination,
  restored,
  config.stamp,
  signal,
);
assert.deepEqual(
  new Uint8Array(await restoredBytes.arrayBuffer()),
  fixtureBytes,
);
process.stdout.write("ordinary folder frontend transport verified\n");
