import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import * as folder from "../src/owned-folders-model.ts";
import {
  ownedFolderCopy,
  ownedMoveCopy,
} from "../src/owned-folders-locales.ts";

for (const action of ["create", "move"]) {
  for (const outcome of ["exact", "missing", "namesake", "revised"]) {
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
          return folder.ownedFolderView(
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
              ...(id === target.id ? { mountedMedia: "mounted-media-v1" } : {}),
            },
            id,
          );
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
