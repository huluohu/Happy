import assert from "node:assert/strict";
import { resolveObjectURL } from "node:buffer";
import test from "node:test";
import {
  ownedFoldersDownload,
  ownedFoldersList,
  ownedFoldersSetTrashed,
  setExpectedSession,
} from "../src/api.ts";
import * as folderModel from "../src/owned-folders-model.ts";
import * as fileModel from "../src/file-browser-model.ts";
import * as folderCopy from "../src/owned-folders-locales.ts";
import * as mediaCopy from "../src/owned-mounted-media-locales.ts";
import * as artifact from "../src/download-artifact.ts";
import { click, flush, harness } from "./auth-static-harness.ts";

for (const mode of [
  "round trip",
  "interrupted",
  "forbidden",
  "new owner",
  "hold",
  "changed parent",
  "changed generation",
  "changed hash",
  "changed profile",
  "rotated grant",
  "missing original",
]) {
  test("acknowledged recycle-bin readback: " + mode, async (t) => {
    const stamp = "a".repeat(64),
      child = {
        id: "d-" + "2".repeat(32),
        name: "Archive",
        parent: "root",
        revision: 2,
      };
    const bytes = new Uint8Array([3, 0, 1]);
    const original = {
      id: "f-" + "4".repeat(32),
      revision: 1,
      name: "invoice.bin",
      bytes: 3,
      sha256: await fileModel.fileSHA256(bytes),
      trashed: false,
    };
    const base = "/api/files/folders";
    const writes: string[] = [],
      reads: string[] = [];
    let needsRead = false;
    const blocked = Promise.withResolvers<void>();
    const started = Promise.withResolvers<void>();
    const row = () => ({
      ...original,
      revision: 1 + writes.length,
      trashed: writes.length === 1,
    });
    setExpectedSession(stamp);
    t.mock.method(
      globalThis,
      "fetch",
      async (url: string, init: RequestInit) => {
        assert.equal(new Headers(init.headers).get("X-Happy-Session"), stamp);
        const version = 3 + writes.length;
        if (init.method === "GET") {
          const id = url.slice((base + "?parent=").length);
          reads.push(id);
          if (id === "root")
            return Response.json({
              current: { id, parent: "", name: "root", revision: 2 },
              children: [child],
              generation: version,
              version,
            });
          assert.equal(id, child.id);
          if (needsRead) {
            needsRead = false;
            if (mode === "forbidden")
              return Response.json(
                { code: "files_forbidden" },
                { status: 403 },
              );
            if (mode === "interrupted") {
              started.resolve();
              await blocked.promise;
            } else
              return Response.json(
                { code: "files_storage_unavailable" },
                { status: 503 },
              );
          }
          const changed = writes.length > 0;
          const current = {
            ...child,
            revision: child.revision + writes.length,
          };
          const item = row();
          if (changed && mode === "changed parent")
            current.parent = "d-" + "1".repeat(32);
          if (changed && mode === "changed hash") item.sha256 = "e".repeat(64);
          return Response.json(
            {
              current,
              version,
              generation:
                version + Number(changed && mode === "changed generation"),
              children: [],
              [item.trashed ? "trash" : "items"]: [item],
              ...(changed && mode === "changed profile"
                ? {}
                : { mountedMedia: "mounted-media-v1" }),
            },
            {
              headers:
                !changed && mode === "missing original"
                  ? {}
                  : {
                      "X-Happy-Folder-Observation": (changed &&
                      mode === "rotated grant"
                        ? "c"
                        : "b"
                      ).repeat(64),
                    },
            },
          );
        }
        const body = JSON.parse(String(init.body));
        if (url === base + "/download") {
          assert.deepEqual(body, {
            parent: child.id,
            fileId: original.id,
            revision: 3,
            sha256: original.sha256,
          });
          return new Response(bytes, {
            headers: {
              "Content-Type": "application/octet-stream",
              "Content-Length": "3",
              "Cache-Control": "no-store",
              "X-Content-Type-Options": "nosniff",
              "Referrer-Policy": "no-referrer",
              "Content-Disposition": 'attachment; filename="invoice.bin"',
              "Content-Security-Policy": "sandbox; default-src 'none'",
              "X-Happy-Folder-Validator": '"' + "4".repeat(64) + '"',
            },
          });
        }
        assert.equal(
          url,
          base + (writes.length ? "/restore-file" : "/trash-file"),
        );
        assert.deepEqual(body, {
          parent: child.id,
          parentRevision: 2 + writes.length,
          fileId: original.id,
          fileRevision: 1 + writes.length,
          version,
          generation: version,
        });
        writes.push(url);
        needsRead = true;
        return Response.json(row());
      },
    );
    const no = () => assert.fail("no other operation");
    const host = harness(no, undefined, {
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
      create: no,
      move: no,
      moveFile: no,
      renameFile: no,
      renameFolder: no,
      upload: no,
      list: (id: string, _scope: string, signal: AbortSignal) =>
        ownedFoldersList(id, stamp, signal),
      setFileTrashed: (
        payload: folderModel.FolderTrashFile,
        current: fileModel.FileItem,
        trash: boolean,
        _scope: string,
        signal: AbortSignal,
        view?: folderModel.FolderView,
        onDispatch?: () => void,
      ) =>
        ownedFoldersSetTrashed(
          payload,
          current,
          trash,
          stamp,
          signal,
          view,
          onDispatch,
        ),
      download: (
        id: string,
        item: fileModel.FileItem,
        _scope: string,
        signal: AbortSignal,
      ) => ownedFoldersDownload(id, item, stamp, signal),
    });
    t.after(() => {
      pane.app.unmount();
      setExpectedSession("");
    });
    const toggle = () => click(host.id("owned-folders-toggle"));
    const status = () =>
      host.nodes().find((n) => n.props.role === "status")?.text;
    const change = async (action: string) => {
      await click(host.id("owned-folder-" + action + "-file-" + original.id));
      const submit = host.id("owned-folder-trash-confirm").props.onSubmit;
      const process = submit({ preventDefault() {} });
      if (mode === "interrupted") {
        await started.promise;
        await toggle();
        blocked.resolve();
      }
      await process;
      await flush();
      if (mode !== "interrupted") {
        assert.ok(!host.nodes().some((n) => n.text === original.name));
        if (mode === "forbidden") return;
        assert.equal(
          status(),
          folderCopy.ownedFolderCopy.en.storageUnavailable,
        );
        await toggle();
      }
      assert.ok(folderCopy.ownedTrashCopy.en.trashReadPending);
      assert.equal(status(), folderCopy.ownedTrashCopy.en.trashReadPending);
      if (mode === "new owner") {
        pane.props.scope = "new";
        await flush();
      }
      if (mode === "hold") {
        pane.props.trashReadback = "held";
        await flush();
        pane.props.trashReadback = "available";
        await flush();
      }
      if (mode === "hold" || mode === "new owner")
        assert.equal(status(), undefined);
      await toggle();
      await submit({ preventDefault() {} });
      await flush();
    };
    const copy = folderCopy.ownedTrashCopy.en;
    await toggle();
    await click(
      host.nodes().find((n) => n.type === "bdi" && n.text === child.name)!
        .parent!,
    );
    await change("trash");
    assert.deepEqual(writes, [base + "/trash-file"]);
    if (mode === "forbidden") {
      await click(
        host
          .nodes()
          .find(
            (n) =>
              n.type === "button" &&
              n.text === folderCopy.ownedFolderCopy.en.refresh,
          )!,
      );
      assert.notEqual(status(), copy.foundInTrash);
      return;
    }
    if (mode === "new owner" || mode === "hold") {
      assert.equal(reads.at(-1), "root");
      assert.notEqual(status(), copy.foundInTrash);
      return;
    }
    assert.deepEqual(reads, ["root", child.id, child.id, child.id]);
    if (mode === "rotated grant" || mode === "missing original") {
      assert.equal(status(), copy.trashUnknown);
      assert.equal(writes.length, 1);
      return;
    }
    if (mode.startsWith("changed")) {
      assert.equal(status(), copy.trashReadMismatch);
      return;
    }
    assert.equal(status(), copy.foundInTrash);
    if (mode !== "round trip") return;
    await change("restore");
    assert.equal(status(), copy.foundInFolder);
    await click(host.id("owned-folder-download-" + original.id));
    const saved = resolveObjectURL(host.id("owned-folder-save").props.href);
    assert.ok(saved);
    assert.deepEqual(new Uint8Array(await saved.arrayBuffer()), bytes);
    assert.deepEqual(reads, ["root", ...Array(5).fill(child.id)]);
    assert.deepEqual(writes, [base + "/trash-file", base + "/restore-file"]);
  });
}
