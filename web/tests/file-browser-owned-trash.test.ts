import assert from "node:assert/strict";
import test from "node:test";
import * as folderModel from "../src/owned-folders-model.ts";
import * as fileModel from "../src/file-browser-model.ts";
import * as folderCopy from "../src/owned-folders-locales.ts";
import * as mediaCopy from "../src/owned-mounted-media-locales.ts";
import * as artifact from "../src/download-artifact.ts";
import { click, flush, harness } from "./auth-static-harness.ts";

const { ownedFolderView } = folderModel;

test("directory trash is separate and cannot masquerade as an active file", () => {
  const row = {
    id: "f-" + "3".repeat(32),
    name: "合同.bin",
    bytes: 3,
    sha256: "a".repeat(64),
    revision: 2,
    trashed: true,
  };
  const folder = {
    version: 3,
    generation: 3,
    current: {
      id: "root",
      parent: "",
      name: "root",
      revision: 3,
    },
    children: [],
  };
  const view = ownedFolderView({ ...folder, trash: [row] }, "root");
  assert.deepEqual(view.items, []);
  assert.deepEqual(view.trash, [row]);
  assert.throws(() => ownedFolderView({ ...folder, items: [row] }, "root"));
  assert.throws(() =>
    ownedFolderView({ ...folder, trash: [{ ...row, trashed: false }] }, "root"),
  );
  assert.throws(() =>
    ownedFolderView(
      { ...folder, items: [{ ...row, trashed: false }], trash: [row] },
      "root",
    ),
  );
});

test("owned folder trash review does not return when a management hold is released", async (t) => {
  const item = {
    id: "f-" + "3".repeat(32),
    name: "Fixture.txt",
    bytes: 3,
    sha256: "a".repeat(64),
    revision: 2,
    trashed: false,
  };
  const view = ownedFolderView(
    {
      version: 3,
      generation: 3,
      current: { id: "root", parent: "", name: "root", revision: 3 },
      children: [],
      items: [item],
    },
    "root",
  );
  let writes = 0;
  const unexpected = () => {
    throw Error("unexpected operation");
  };
  const host = harness(unexpected, undefined, {
    imports: {
      "./file-browser-model.ts": fileModel,
      "./owned-folders-model.ts": folderModel,
      "./owned-folders-locales.ts": folderCopy,
      "./owned-mounted-media-locales.ts": mediaCopy,
      "./download-artifact.ts": artifact,
    },
  });
  const mounted = host.mount("OwnedFoldersPane.vue", {
    locale: "en",
    canCreate: true,
    scope: "same-owned-scope",
    list: async () => view,
    create: unexpected,
    move: unexpected,
    moveFile: unexpected,
    renameFolder: unexpected,
    renameFile: unexpected,
    upload: unexpected,
    download: unexpected,
    setFileTrashed: async () => {
      writes++;
      throw Error("unexpected trash");
    },
  });
  t.after(() => mounted.app.unmount());
  const form = () =>
    host.nodes().find((n) => n.props.id === "owned-folder-trash-confirm");
  const openReview = () => click(host.id("owned-folder-trash-file-" + item.id));
  await click(host.id("owned-folders-toggle"));
  await openReview();
  const oldSubmit = form()!.props.onSubmit;
  mounted.props.canCreate = false;
  await flush();
  mounted.props.canCreate = true;
  await flush();
  await oldSubmit({ preventDefault() {} });
  assert.equal(writes, 0, "discarded review cannot submit after the hold");
  assert.equal(form(), undefined);
  await openReview();
  assert.ok(form(), "only a fresh explicit choice restores the review");
});
