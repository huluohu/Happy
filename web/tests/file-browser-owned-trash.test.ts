import assert from "node:assert/strict";
import test from "node:test";
import { ownedFolderView } from "../src/owned-folders-model.ts";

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
