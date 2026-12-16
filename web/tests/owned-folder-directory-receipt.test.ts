import { APIError } from "../src/api.ts";
import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import * as folder from "../src/owned-folders-model.ts";
import {
  ownedFolderCopy,
  ownedMoveCopy,
} from "../src/owned-folders-locales.ts";

for (const action of ["create", "move"]) {
  for (const outcome of [
    "exact",
    "missing",
    "namesake",
    "revised",
    ...(action === "move"
      ? [
          "missing-library",
          "missing-before-library",
          "wrong-source-library",
          "wrong-after-library",
          "changed-after-profile",
        ]
      : []),
  ]) {
    test(`owned folder ${action} checks the target listing: ${outcome}`, async (t) => {
      const host = harness(async () => {
        throw Error("unexpected transport");
      });
      const root = { id: "root", name: "root", parent: "", revision: 3 };
      const target = {
        id: "d-" + "1".repeat(32),
        name: "Archive",
        parent: "root",
        revision: 1,
      };
      const source = {
        id: "d-" + "2".repeat(32),
        name: "April",
        parent: "root",
        revision: 1,
      };
      const creating = action === "create";
      const receipt = {
        ...source,
        parent: target.id,
        revision: creating ? 1 : 2,
      };
      const seen =
        outcome === "missing"
          ? []
          : [
              {
                ...receipt,
                ...(outcome === "namesake"
                  ? { id: "d-" + "3".repeat(32) }
                  : {}),
                ...(outcome === "revised"
                  ? { revision: receipt.revision + 1 }
                  : {}),
              },
            ];
      const writes: string[] = [];
      const reads: string[] = [];
      const forbidden = () => {
        throw Error("unexpected write");
      };
      const mount = host.mount("OwnedFoldersPane.vue", {
        locale: "en",
        scope: "owner",
        canCreate: true,
        list: async (id: string) => {
          reads.push(id);
          const version = writes.length ? 6 : 3;
          const view = folder.ownedFolderView(
            {
              version,
              generation: version,
              current:
                id === "root"
                  ? root
                  : { ...target, revision: writes.length ? 3 : 1 },
              children:
                id === "root"
                  ? creating
                    ? [target]
                    : [source, target]
                  : writes.length
                    ? seen
                    : [],
              ...(id === target.id &&
              !(outcome === "changed-after-profile" && writes.length > 0)
                ? { mountedMedia: "mounted-media-v1" }
                : {}),
            },
            id,
          );
          if (
            (outcome === "missing-library" && writes.length > 0) ||
            (outcome === "missing-before-library" && id === target.id)
          )
            return view;
          // The server omits the media profile at root but still returns its
          // current enrollment observation in the response header.
          const replaced =
            (outcome === "wrong-source-library" && id === "root") ||
            (outcome === "wrong-after-library" && writes.length > 0);
          return { ...view, observation: (replaced ? "b" : "a").repeat(64) };
        },
        create: async (input: folder.FolderCreate) => {
          writes.push("create");
          return folder.ownedFolderCreated(
            receipt,
            folder.ownedFolderPayload(input),
          );
        },
        move: async (input: folder.FolderMove, name: string) => {
          writes.push("move");
          return folder.ownedFolderMoved(
            receipt,
            folder.ownedFolderMovePayload(input),
            name,
          );
        },
        moveFile: forbidden,
        renameFolder: forbidden,
        renameFile: forbidden,
        upload: forbidden,
        download: forbidden,
      });
      t.after(() => mount.app.unmount());
      const byID = (id: string) => {
        const node = host.nodes().find((n) => n.props.id === id);
        assert.ok(node, id);
        return node;
      };
      await click(byID("owned-folders-toggle"));
      if (!creating) await click(byID("owned-folder-pick-" + source.id));
      const destination = host
        .nodes()
        .find((n) => n.text === target.name)?.parent;
      assert.ok(destination);
      await click(destination);
      if (
        outcome === "missing-before-library" ||
        outcome === "wrong-source-library"
      ) {
        assert.deepEqual(reads, ["root", target.id]);
        assert.deepEqual(writes, []);
        assert.ok(
          !host
            .nodes()
            .some(
              (n) =>
                n.props.id === "owned-folder-review" ||
                n.props.id === "owned-folder-confirm",
            ),
          "a missing or changed original library cannot reach a write",
        );
        assert.ok(
          host.nodes().some((n) => n.text === ownedFolderCopy.en.conflict),
        );
        return;
      }
      const submit = async () => {
        await byID("owned-folder-form").props.onSubmit({ preventDefault() {} });
        await flush();
      };
      if (creating) {
        await set(byID("owned-folder-name"), source.name);
        await submit();
      } else {
        await click(byID("owned-folder-review"));
        await click(byID("owned-folder-confirm"));
      }
      assert.deepEqual(reads, ["root", target.id, target.id]);
      assert.deepEqual(writes, [action]);
      const status = host.nodes().find((n) => n.props.role === "status")?.text;
      const exact = outcome === "exact";
      assert.equal(
        status,
        creating
          ? exact
            ? ownedFolderCopy.en.created
            : ownedFolderCopy.en.unknown
          : exact
            ? ownedMoveCopy.en.moved
            : ownedMoveCopy.en.moveUnknown,
      );
      if (!exact) {
        await set(byID("owned-folder-name"), "Another");
        await submit();
        assert.deepEqual(
          writes,
          [action],
          "no repeat write without an explicit refresh",
        );
        const refresh = host
          .nodes()
          .find((n) => n.text === ownedFolderCopy.en.refresh);
        assert.ok(refresh);
        await click(refresh);
        assert.deepEqual(reads, ["root", target.id, target.id, target.id]);
        assert.deepEqual(writes, [action]);
      }
    });
  }
}

for (const mode of [
  "move",
  "abandon",
  "version",
  "generation",
  "scope",
  "retry",
  "blocked",
  "files_storage_read_only",
  "files_storage_unavailable",
]) {
  test(
    "failed child navigation returns by an explicit parent read: " + mode,
    async (t) => {
      const host = harness(async () => assert.fail("unexpected transport"));
      const root = { id: "root", parent: "", name: "root", revision: 2 };
      const make = (n: number, name: string, parent: string) => ({
        id: "d-" + String(n).repeat(32),
        name,
        parent,
        revision: 1,
      });
      const parent = { ...make(1, "Parent", root.id), revision: 4 };
      const source = make(2, "Source", parent.id);
      const missing = make(3, "Missing", parent.id);
      const other = make(4, "Other", parent.id);
      const calls: string[] = [];
      const forbidden = () => assert.fail("unexpected write");
      let failed = false;
      let moved = false;
      const v = host.mount("OwnedFoldersPane.vue", {
        locale: "en",
        scope: "first",
        canCreate: true,
        list: async (id: string, scope: string) => {
          calls.push(scope + ":" + id);
          if (id === missing.id) {
            if (failed && mode.startsWith("files_storage_"))
              return folder.ownedFolderView(
                { version: 5, generation: 6, current: missing, children: [] },
                id,
              );
            if (mode.startsWith("files_storage_")) {
              failed = true;
              throw new APIError(mode);
            }
            failed = true;
            throw new APIError(
              mode === "blocked"
                ? "files_forbidden"
                : mode === "retry"
                  ? "files_busy"
                  : "files_not_found",
            );
          }
          return folder.ownedFolderView(
            {
              version: moved || (failed && mode === "version") ? 6 : 5,
              generation:
                moved || (failed && ["version", "generation"].includes(mode))
                  ? 7
                  : 6,
              current:
                id === root.id
                  ? root
                  : id === parent.id
                    ? parent
                    : { ...other, revision: moved ? 2 : 1 },
              children:
                id === root.id
                  ? [parent]
                  : id === parent.id
                    ? [source, missing, other]
                    : moved
                      ? [{ ...source, parent: other.id, revision: 2 }]
                      : [],
            },
            id,
          );
        },
        move: async (input: folder.FolderMove, name: string) => {
          calls.push("move");
          assert.equal(input.from, parent.id);
          assert.equal(input.to, other.id);
          assert.equal(input.folder, source.id);
          moved = true;
          return folder.ownedFolderMoved(
            { ...source, parent: other.id, revision: 2 },
            folder.ownedFolderMovePayload(input),
            name,
          );
        },
        create: forbidden,
        moveFile: forbidden,
        renameFolder: forbidden,
        renameFile: forbidden,
        upload: forbidden,
        download: forbidden,
      });
      t.after(() => v.app.unmount());
      const get = (id: string) =>
        host.nodes().find((n) => n.props.id === "owned-folder-" + id);
      const enter = async (name: string) =>
        click(
          host.nodes().find((n) => n.type === "bdi" && n.text === name)!
            .parent!,
        );
      await click(host.id("owned-folders-toggle"));
      await enter(parent.name);
      if (mode !== "retry") await click(get("pick-" + source.id)!);
      await enter(missing.name);
      const trace = ["first:root", "first:" + parent.id, "first:" + missing.id];
      assert.deepEqual(calls, trace);
      if (mode.startsWith("files_storage_")) {
        assert.ok(!get("return-parent"));
        const exposed = host.nodes().some((n) => n.text === source.name);
        await click(
          host.nodes().find((n) => n.text === ownedFolderCopy.en.refresh)!,
        );
        assert.deepEqual(calls, [...trace, "first:" + missing.id]);
        assert.ok(!get("review"), "mount recovery revived an old move");
        assert.equal(
          exposed,
          false,
          "unavailable storage retained the source name",
        );
        return;
      }
      if (mode === "blocked") {
        assert.ok(!get("return-parent"));
        assert.ok(!get("review"), "forbidden folder retained the old move");
        return;
      }
      const back = get("return-parent");
      assert.ok(back);
      if (mode === "scope") {
        v.props.scope = "second";
        await flush();
        await click(back);
        assert.deepEqual(calls, trace);
        assert.ok(!get("return-parent"));
        return;
      }
      if (mode === "retry") {
        await click(
          host.nodes().find((n) => n.text === ownedFolderCopy.en.refresh)!,
        );
        trace.push("first:" + missing.id);
      }
      if (mode === "abandon")
        await click(
          host.nodes().find((n) => n.text === ownedMoveCopy.en.cancel)!,
        );
      await click(get("return-parent")!);
      trace.push("first:" + parent.id);
      assert.deepEqual(calls, trace);
      assert.ok(!get("return-parent"));
      if (mode !== "move") {
        assert.ok(get("pick-" + source.id));
        assert.ok(!get("review"));
        return;
      }
      assert.ok(get("review")?.props.disabled);
      await enter(other.name);
      await click(get("review")!);
      assert.ok(!moved);
      await click(get("confirm")!);
      assert.deepEqual(calls, [
        ...trace,
        "first:" + other.id,
        "move",
        "first:" + other.id,
      ]);
      assert.ok(
        host
          .nodes()
          .some(
            (n) =>
              n.props.role === "status" && n.text === ownedMoveCopy.en.moved,
          ),
      );
    },
  );
}

test("loaded directory search and ordering preserve canonical rows and the selected restore revision", async (t) => {
  const host = harness(async () => {
    throw Error("unexpected transport");
  });
  const reads: string[] = [];
  const writes: folder.FolderTrashFile[] = [];
  const root = { id: "root", parent: "", name: "root", revision: 8 };
  const child = {
    id: "d-" + "1".repeat(32),
    parent: "root",
    name: "Café 10",
    revision: 2,
  };
  const peer = { ...child, id: "d-" + "2".repeat(32), name: "Café 2" };
  const file = {
    id: "f-" + "a".repeat(32),
    name: "Café 10.txt",
    revision: 1,
    bytes: 15,
    sha256: "a".repeat(64),
    trashed: false,
  };
  const small = {
    ...file,
    id: "f-" + "b".repeat(32),
    name: "Café 2.txt",
    bytes: 1,
  };
  const removed = {
    ...file,
    id: "f-" + "c".repeat(32),
    name: "Café 4.txt",
    revision: 3,
    trashed: true,
  };
  const restored = { ...removed, revision: 4, trashed: false };
  const original = folder.ownedFolderView(
    {
      version: 8,
      generation: 11,
      current: root,
      children: [child, peer],
      items: [file, small],
      trash: [removed],
    },
    "root",
  );
  const forbidden = () => assert.fail("unexpected action");
  const mount = host.mount("OwnedFoldersPane.vue", {
    locale: "en",
    scope: "owner",
    canCreate: true,
    list: async (id: string) => {
      reads.push(id);
      if (id === child.id)
        return folder.ownedFolderView(
          {
            version: 9,
            generation: 12,
            current: child,
            children: [],
            items: [{ ...small, id: "f-" + "d".repeat(32) }],
          },
          id,
        );
      const observation = "a".repeat(64);
      if (!writes.length) return { ...original, observation };
      const listing = folder.ownedFolderView(
        {
          version: 9,
          generation: 12,
          current: { ...root, revision: 9 },
          children: [child, peer],
          items: [file, small, restored],
        },
        id,
      );
      return { ...listing, observation };
    },
    create: forbidden,
    move: forbidden,
    moveFile: forbidden,
    renameFolder: forbidden,
    renameFile: forbidden,
    download: forbidden,
    upload: forbidden,
    setFileTrashed: async (
      input: folder.FolderTrashFile,
      item: typeof file,
      toTrash: boolean,
      scope: string,
    ) => {
      writes.push({ ...input });
      assert.equal(scope, "owner");
      assert.equal(item.id, removed.id);
      assert.equal(toTrash, false);
      return restored;
    },
  });
  t.after(() => mount.app.unmount());
  const names = () =>
    host
      .nodes()
      .filter(
        (n) =>
          n.type === "bdi" &&
          (n.parent?.type === "li" || n.parent?.parent?.type === "li"),
      )
      .map((n) => n.text);
  const search = (query: string) => set(host.id("owned-folder-search"), query);
  const sort = (order: string) => set(host.id("owned-folder-sort"), order);
  await click(host.id("owned-folders-toggle"));
  const all = [child.name, peer.name, file.name, small.name, removed.name];
  assert.deepEqual(names(), all);
  await search("café");
  assert.deepEqual(names(), []);
  assert.ok(host.id("owned-folder-no-matches"));
  await search("Cafe\u0301");
  assert.deepEqual(names(), all);
  await sort("name");
  assert.deepEqual(names(), [
    peer.name,
    child.name,
    small.name,
    file.name,
    removed.name,
  ]);
  await sort("smallest");
  assert.deepEqual(names(), [
    child.name,
    peer.name,
    small.name,
    file.name,
    removed.name,
  ]);
  await sort("largest");
  assert.deepEqual(names(), all);
  await sort("smallest");
  await search("4.txt");
  assert.deepEqual(names(), [removed.name]);
  await click(host.id("owned-folder-restore-file-" + removed.id));
  assert.equal(host.id("owned-folder-search").props.disabled, true);
  assert.equal(host.id("owned-folder-sort").props.disabled, true);
  assert.deepEqual(reads, ["root"]);
  assert.deepEqual(writes, []);
  assert.deepEqual(original.items, [file, small]);
  assert.deepEqual(original.children, [child, peer]);
  await host
    .id("owned-folder-trash-confirm")
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.deepEqual(writes, [
    {
      parent: "root",
      parentRevision: 8,
      fileId: removed.id,
      fileRevision: 3,
      version: 8,
      generation: 11,
    },
  ]);
  assert.deepEqual(reads, ["root", "root"]);
  assert.deepEqual(names(), all);
  await search("10");
  await sort("smallest");
  await click(host.nodes().find((n) => n.text === child.name)!.parent!);
  assert.deepEqual(reads, ["root", "root", child.id]);
  assert.deepEqual(names(), [small.name]);
  await search("missing");
  await click(host.id("owned-folder-search-clear"));
  assert.deepEqual(names(), [small.name]);
  await search("missing");
  mount.props.scope = "owner-next";
  await flush();
  assert.deepEqual(names(), []);
  await click(host.id("owned-folders-toggle"));
  assert.deepEqual(names(), all);
  assert.equal(writes.length, 1);
});
