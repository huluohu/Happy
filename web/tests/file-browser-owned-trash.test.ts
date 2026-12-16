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

for (const mode of [
  "restore",
  "trash",
  "different ID",
  "different hash",
  "later version",
  "same state",
  "read unavailable",
  "management hold",
  "owner changed",
]) {
  test(
    "A lost recycle-bin reply is reconciled only by a fresh folder read: " +
      mode,
    async (t) => {
      const original = {
        id: "f-" + "3".repeat(32),
        name: "contract.txt",
        bytes: 3,
        sha256: "a".repeat(64),
        revision: 2,
        trashed: mode !== "trash",
      };
      const listing = (after: boolean) => {
        const next = { ...original, revision: 3, trashed: !original.trashed };
        if (mode === "different ID") next.id = "f-" + "4".repeat(32);
        if (mode === "different hash") next.sha256 = "b".repeat(64);
        const item = after && mode !== "same state" ? next : original;
        const version = after ? 4 : 3;
        return ownedFolderView(
          {
            version,
            generation: version + (after && mode === "later version" ? 1 : 0),
            current: {
              id: "root",
              parent: "",
              name: "root",
              revision: version,
            },
            children: [],
            [item.trashed ? "trash" : "items"]: [item],
          },
          "root",
        );
      };
      let reads = 0,
        writes = 0;
      const deny = () => assert.fail("no transfer or other mutation");
      const host = harness(deny, undefined, {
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
        scope: "owner",
        canCreate: true,
        list: async (id: string) => {
          assert.equal(id, "root");
          if (++reads === 2 && mode === "read unavailable")
            throw Object.assign(Error("unavailable"), {
              code: "files_storage_unavailable",
            });
          return { ...listing(reads > 1), observation: "a".repeat(64) };
        },
        create: deny,
        move: deny,
        moveFile: deny,
        renameFolder: deny,
        renameFile: deny,
        upload: deny,
        download: deny,
        setFileTrashed: async (...args: unknown[]) => {
          writes++;
          const dispatch = args[6] as () => void;
          dispatch();
          throw Error("lost reply");
        },
      });
      t.after(() => mounted.app.unmount());
      const status = () =>
        host.nodes().find((n) => n.props.role === "status")?.text;
      const refresh = () =>
        click(
          host
            .nodes()
            .find((n) => n.type === "button" && n.text === "Refresh folder")!,
        );
      await click(host.id("owned-folders-toggle"));
      await click(
        host.id(
          (original.trashed
            ? "owned-folder-restore-file-"
            : "owned-folder-trash-file-") + original.id,
        ),
      );
      const submit = host.id("owned-folder-trash-confirm").props.onSubmit;
      await submit({ preventDefault() {} });
      await flush();
      assert.equal(reads, 1, "no automatic retry or follow-up");
      assert.equal(status(), folderCopy.ownedTrashCopy.en.trashUnknown);
      if (mode === "management hold") {
        mounted.props.canCreate = false;
        await flush();
        mounted.props.canCreate = true;
        await flush();
      }
      if (mode === "owner changed") {
        mounted.props.scope = "another";
        await flush();
        await click(host.id("owned-folders-toggle"));
      } else await refresh();
      if (mode === "read unavailable") {
        assert.equal(
          status(),
          folderCopy.ownedFolderCopy.en.storageUnavailable,
        );
        await refresh();
      }
      await submit({ preventDefault() {} });
      await flush();
      assert.equal(writes, 1);
      assert.equal(reads, mode === "read unavailable" ? 3 : 2);
      if (mode === "management hold" || mode === "owner changed") {
        assert.doesNotMatch(status() ?? "", /original file|not confirmed/i);
      } else if (mode === "restore" || mode === "read unavailable") {
        assert.match(status() ?? "", /original file in this folder/i);
      } else if (mode === "trash") {
        assert.match(status() ?? "", /original file in the recycle bin/i);
      } else assert.match(status() ?? "", /not confirmed/i);
    },
  );
}

for (const mode of [
  "restore",
  "trash",
  "changed mount profile",
  "stale parent",
  "later generation",
  "later version",
  "mounted restore",
  "mounted trash",
  "mounted stale",
  "mounted replaced",
  "mounted unavailable",
  "mounted held",
  "mounted review hold",
  "mounted changed owner",
  "mounted late mismatch",
]) {
  test(
    "Recycle-bin success requires the original folder transition: " + mode,
    async (t) => {
      const folder = {
        id: "d-" + "2".repeat(32),
        name: "Work",
        parent: "root",
        revision: 3,
      };
      const large = mode.startsWith("mounted ");
      const item = {
        id: "f-" + "3".repeat(32),
        name: large ? "invoice.mp4" : "invoice.txt",
        bytes: large ? 32 << 20 : 3,
        sha256: "a".repeat(64),
        revision: 2,
        trashed: mode !== "trash" && mode !== "mounted trash",
      };
      const changed = { ...item, revision: 3, trashed: !item.trashed };
      let writes = 0,
        reads = 0;
      const deny = () => assert.fail("no transfer or other mutation");
      const host = harness(deny, undefined, {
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
        scope: "owner",
        canCreate: true,
        list: async (id: string) => {
          if (id === "root")
            return ownedFolderView(
              {
                current: { id, parent: "", name: "root", revision: 2 },
                children: [folder],
                version: 4,
                generation: 6,
              },
              id,
            );
          assert.equal(id, folder.id);
          ++reads;
          if (large && reads === 2) {
            if (mode === "mounted unavailable") throw Error("unavailable");
            if (mode === "mounted held") {
              mounted.props.canCreate = false;
              await flush();
              mounted.props.canCreate = true;
              await flush();
            }
            if (mode === "mounted review hold") {
              mounted.props.trashReadback = "held";
              await flush();
              mounted.props.trashReadback = "available";
              await flush();
            }
            if (mode === "mounted changed owner") {
              mounted.props.scope = "other";
              await flush();
            }
          }
          const before = reads === 1 || (large && reads === 2);
          const firstReadback = reads === (large ? 3 : 2);
          const row =
            mode === "mounted replaced" && reads === 2
              ? { ...item, sha256: "f".repeat(64) }
              : before
                ? item
                : changed;
          const listing = ownedFolderView(
            {
              current: {
                ...folder,
                revision:
                  before || (firstReadback && mode === "stale parent") ? 3 : 4,
              },
              children: [],
              version: before
                ? 4
                : firstReadback && mode === "later version"
                  ? 6
                  : 5,
              generation: before
                ? mode === "mounted stale" && reads === 2
                  ? 7
                  : 6
                : firstReadback &&
                    (mode === "later generation" ||
                      mode === "mounted late mismatch")
                  ? 8
                  : 7,
              ...(firstReadback && mode === "changed mount profile"
                ? {}
                : { mountedMedia: "mounted-media-v1" }),
              [row.trashed ? "trash" : "items"]: [row],
            },
            id,
          );
          return { ...listing, observation: "b".repeat(64) };
        },
        create: deny,
        move: deny,
        moveFile: deny,
        renameFolder: deny,
        renameFile: deny,
        upload: deny,
        download: deny,
        setFileTrashed: async (...args: unknown[]) => {
          writes++;
          if (large) {
            const catalog = args[5] as folderModel.FolderView;
            assert.equal(catalog.mountedMedia, "mounted-media-v1");
            assert.equal(catalog.current.id, folder.id);
            assert.equal(args[2], !item.trashed);
          }
          return changed;
        },
      });
      t.after(() => mounted.app.unmount());
      const status = () =>
        host.nodes().find((n) => n.props.role === "status")?.text;
      const copy = folderCopy.ownedTrashCopy.en;
      await click(host.id("owned-folders-toggle"));
      await click(
        host.nodes().find((n) => n.type === "bdi" && n.text === folder.name)!
          .parent!,
      );
      await click(
        host.id(
          (item.trashed
            ? "owned-folder-restore-file-"
            : "owned-folder-trash-file-") + item.id,
        ),
      );
      await host
        .id("owned-folder-trash-confirm")
        .props.onSubmit({ preventDefault() {} });
      await flush();
      if (
        large &&
        !["mounted trash", "mounted restore", "mounted late mismatch"].includes(
          mode,
        )
      ) {
        assert.equal(writes, 0);
        assert.equal(reads, 2);
        return;
      }
      assert.equal(reads, large ? 3 : 2);
      assert.equal(writes, 1);
      if (
        ["restore", "trash", "mounted restore", "mounted trash"].includes(mode)
      ) {
        assert.equal(status(), item.trashed ? copy.restored : copy.trashed);
        return;
      }
      assert.equal(status(), copy.trashUnknown);
      await click(
        host
          .nodes()
          .find((n) => n.type === "button" && n.text === "Refresh folder")!,
      );
      assert.equal(status(), copy.foundInFolder);
      assert.equal(reads, large ? 4 : 3);
      assert.equal(writes, 1);
    },
  );
}

for (const mode of [
  "restore",
  "trash",
  "reopen",
  "replacement",
  "authority",
  "expiry",
  "other-folder",
] as const) {
  test(
    "an unchanged mounted listing can precede a dispatched recycle-bin outcome: " +
      mode,
    async (t) => {
      const original = {
        id: "f-" + "4".repeat(32),
        name: "owned-video.mp4",
        bytes: 32 << 20,
        sha256: "a".repeat(64),
        revision: 2,
        trashed: mode !== "trash",
      };
      const other = {
        ...original,
        id: "f-" + "5".repeat(32),
        name: "unrelated.mp4",
      };
      const folder = {
        id: "d-" + "2".repeat(32),
        name: "Movies",
        parent: "root",
        revision: 4,
      };
      const sibling = {
        id: "d-" + "6".repeat(32),
        name: "Another folder",
        parent: folder.id,
        revision: 1,
      };
      const finalStatus = original.trashed
        ? folderCopy.ownedTrashCopy.en.foundInFolder
        : folderCopy.ownedTrashCopy.en.foundInTrash;
      const originalOperation = original.trashed ? "restore" : "trash";
      const transition = Promise.withResolvers<void>();
      const dispatchTime = Date.now();
      let at = dispatchTime;
      if (mode === "expiry") t.mock.method(Date, "now", () => at);
      let committed = false,
        replaced = false,
        writes = 0,
        reads = 0;
      const commands: unknown[] = [];
      const deny = () => assert.fail("no other mutation");
      const host = harness(deny, undefined, {
        imports: {
          "./file-browser-model.ts": fileModel,
          "./owned-folders-model.ts": folderModel,
          "./owned-folders-locales.ts": folderCopy,
          "./owned-mounted-media-locales.ts": mediaCopy,
          "./download-artifact.ts": artifact,
        },
      });
      const pane = host.mount("OwnedFoldersPane.vue", {
        locale: "en",
        scope: "owner",
        canCreate: true,
        trashReadback: "available",
        list: async (id: string) => {
          if (id === "root")
            return ownedFolderView(
              {
                current: { id, parent: "", name: "root", revision: 2 },
                version: 5,
                generation: 9,
                children: [folder],
              },
              id,
            );
          if (id === sibling.id)
            return {
              ...ownedFolderView(
                {
                  current: sibling,
                  version: 5,
                  generation: 9,
                  children: [],
                  mountedMedia: "mounted-media-v1",
                },
                id,
              ),
              observation: "b".repeat(64),
            };
          assert.equal(id, folder.id);
          reads++;
          const row = committed
            ? { ...original, revision: 3, trashed: !original.trashed }
            : original;
          const rows = [row, other];
          return {
            ...ownedFolderView(
              {
                current: {
                  ...folder,
                  revision: folder.revision + Number(committed),
                },
                version: 5 + Number(committed),
                generation: 9 + Number(committed),
                children: [sibling],
                mountedMedia: "mounted-media-v1",
                items: rows.filter((entry) => !entry.trashed),
                ...(rows.some((entry) => entry.trashed)
                  ? { trash: rows.filter((entry) => entry.trashed) }
                  : {}),
              },
              id,
            ),
            observation: (replaced ? "c" : "b").repeat(64),
          };
        },
        create: deny,
        move: deny,
        moveFile: deny,
        renameFolder: deny,
        renameFile: deny,
        upload: deny,
        download: deny,
        setFileTrashed: async (
          selection: unknown,
          row: typeof original,
          trash: boolean,
          _scope: string,
          _signal: AbortSignal,
          _catalog: unknown,
          onDispatch: () => void,
        ) => {
          writes++;
          commands.push(structuredClone({ selection, file: row.id, trash }));
          onDispatch();
          void transition.promise.then(() => {
            committed = true;
          });
          throw Error("lost original reply");
        },
      });
      t.after(() => pane.app.unmount());
      const status = () =>
        host.nodes().find((n) => n.props.role === "status")?.text;
      const refresh = () =>
        click(
          host
            .nodes()
            .find((n) => n.type === "button" && n.text === "Refresh folder")!,
        );
      await click(host.id("owned-folders-toggle"));
      await click(
        host.nodes().find((n) => n.type === "bdi" && n.text === folder.name)!
          .parent!,
      );
      const action = (id: string) =>
        host.id("owned-folder-" + originalOperation + "-file-" + id);
      await click(action(original.id));
      const submit = host.id("owned-folder-trash-confirm").props.onSubmit;
      await submit({ preventDefault() {} });
      await flush();
      assert.equal(
        reads,
        2,
        "initial list and mounted pre-dispatch review only",
      );
      assert.deepEqual(commands, [
        {
          selection: {
            parent: folder.id,
            parentRevision: 4,
            fileId: original.id,
            fileRevision: 2,
            version: 5,
            generation: 9,
          },
          file: original.id,
          trash: !original.trashed,
        },
      ]);
      const copy = folderCopy.ownedTrashCopy.en;
      assert.equal(status(), copy.trashUnknown);
      await refresh();
      assert.equal(reads, 3);
      assert.equal(
        status(),
        copy.trashUnknown,
        "unchanged read cannot settle or discard a dispatched operation",
      );
      assert.equal(action(original.id).props.disabled, true);
      assert.equal(
        action(other.id).props.disabled,
        false,
        "unrelated row stays operable",
      );
      await click(action(original.id));
      assert.ok(
        !host.nodes().some((n) => n.props.id === "owned-folder-trash-confirm"),
      );
      if (mode === "reopen") {
        await click(host.id("owned-folders-toggle"));
        await click(host.id("owned-folders-toggle"));
        assert.equal(status(), copy.trashUnknown);
        assert.equal(action(original.id).props.disabled, true);
      }
      if (mode === "replacement") {
        replaced = true;
        await refresh();
        assert.equal(status(), copy.trashUnknown);
        replaced = false;
      }
      if (mode === "authority") {
        pane.props.trashReadback = "held";
        await flush();
        pane.props.trashReadback = "available";
        await flush();
      }
      if (mode === "expiry") {
        at = dispatchTime + 45_000;
        await refresh();
        assert.equal(status(), copy.trashUnknown);
        assert.equal(action(original.id).props.disabled, true);
        at = dispatchTime + 85_000;
        assert.equal(
          action(original.id).props.disabled,
          true,
          "time alone never permits a repeat",
        );
        await refresh();
        assert.equal(status(), copy.trashMismatch);
        assert.equal(
          action(original.id).props.disabled,
          false,
          "a new action needs this fresh read and review",
        );
        assert.equal(writes, 1);
      }
      if (mode === "other-folder") {
        await click(
          host.nodes().find((n) => n.type === "bdi" && n.text === sibling.name)!
            .parent!,
        );
        assert.equal(status(), folderCopy.ownedFolderCopy.en.empty);
      }
      transition.resolve();
      await flush();
      if (mode === "other-folder") {
        await click(host.id("owned-folders-toggle"));
        await click(host.id("owned-folders-toggle"));
        await click(
          host.nodes().find((n) => n.type === "bdi" && n.text === folder.name)!
            .parent!,
        );
      } else await refresh();
      if (mode === "restore" || mode === "trash" || mode === "reopen")
        assert.equal(status(), finalStatus);
      else assert.notEqual(status(), finalStatus);
      await submit({ preventDefault() {} });
      await flush();
      assert.equal(writes, 1);
    },
  );
}
