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
