import assert from "node:assert/strict";
import test from "node:test";
import {
  ownedFoldersMove,
  ownedFoldersMoveFile,
  ownedFoldersList,
  setExpectedSession,
} from "../src/api.ts";
import { click, harness } from "./auth-static-harness.ts";
import {
  ownedFolderCopy,
  ownedMoveCopy,
} from "../src/owned-folders-locales.ts";

for (const mode of [
  "file",
  "folder",
  "namesake",
  "hash",
  "revision",
  "bytes",
  "version",
  "generation",
  "target",
  "source",
  "still present",
  "relinked",
  "missing",
  "malformed",
  "rotation",
  "late rotation",
  "profile",
  "denied",
  "expired",
  "hold",
  "owner",
]) {
  test("lost move: explicit read only / " + mode, async (t) => {
    const host = harness(async () => assert.fail("unexpected network"));
    const root = { id: "root", parent: "", name: "root", revision: 3 };
    const from = {
      id: "d-" + "1".repeat(32),
      parent: "root",
      name: "Source",
      revision: 2,
    };
    const to = { ...from, id: "d-" + "2".repeat(32), name: "Target" };
    const folder = {
      ...from,
      id: "d-" + "3".repeat(32),
      name: "April",
      parent: from.id,
      revision: 1,
    };
    const file = {
      id: "f-" + "4".repeat(32),
      name: "April.wav",
      revision: 1,
      bytes: 7,
      sha256: "a".repeat(64),
      trashed: false,
    };
    const directory = mode === "folder";
    let writes = 0;
    const reads: string[] = [];
    const oldFetch = globalThis.fetch;
    const session = "f".repeat(64);
    setExpectedSession(session);
    t.after(() => {
      globalThis.fetch = oldFetch;
      setExpectedSession("");
    });
    globalThis.fetch = async (input, init) => {
      if (init?.method === "POST") {
        writes++;
        assert.ok(
          String(input).endsWith(
            directory ? "/folders/move" : "/folders/move-file",
          ),
        );
        if (mode === "denied")
          return new Response(JSON.stringify({ code: "files_forbidden" }), {
            status: 403,
            headers: { "Content-Type": "application/json" },
          });
        throw new TypeError("lost response");
      }
      assert.equal(init?.method, "GET");
      const id = String(input).split("parent=")[1];
      reads.push(id);
      const source = id === from.id,
        target = id === to.id;
      const current = source ? from : target ? to : root;
      const after = !!writes;
      const header =
        mode === "missing"
          ? ""
          : mode === "malformed"
            ? "bad"
            : (after &&
                  (mode === "rotation" ||
                    (mode === "late rotation" && source))) ||
                (mode === "relinked" && source && !after)
              ? "b".repeat(64)
              : "c".repeat(64);
      return new Response(
        JSON.stringify({
          ...(mode === "profile" && target && after
            ? { mountedMedia: "mounted-media-v1" }
            : {}),
          current: {
            ...current,
            revision:
              current.revision +
              writes +
              Number(
                after &&
                  ((mode === "source" && source) ||
                    (mode === "target" && target)),
              ),
          },
          version: 4 + writes + Number(after && mode === "version"),
          generation: 5 + writes + Number(after && mode === "generation"),
          children:
            id === "root"
              ? [from, to]
              : !directory
                ? []
                : source && !after
                  ? [folder]
                  : target && after
                    ? [{ ...folder, parent: to.id, revision: 2 }]
                    : [],
          items: directory
            ? []
            : source && (!after || mode === "still present")
              ? [file]
              : target && after
                ? [
                    {
                      ...file,
                      revision: mode === "revision" ? 3 : 2,
                      ...(mode === "namesake"
                        ? { id: "f-" + "9".repeat(32) }
                        : {}),
                      ...(mode === "hash" ? { sha256: "d".repeat(64) } : {}),
                      ...(mode === "bytes" ? { bytes: 8 } : {}),
                    },
                  ]
                : [],
        }),
        {
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            ...(header ? { "X-Happy-Folder-Observation": header } : {}),
          },
        },
      );
    };
    const forbidden = () => assert.fail("unrelated write");
    const mount = host.mount("OwnedFoldersPane.vue", {
      locale: "en",
      scope: "owner",
      canCreate: true,
      trashReadback: "available",
      list: (id: string, _: string, signal: AbortSignal) =>
        ownedFoldersList(id, session, signal),
      move: (
        input: Parameters<typeof ownedFoldersMove>[0],
        name: string,
        _: string,
        signal: AbortSignal,
      ) => ownedFoldersMove(input, name, session, signal),
      moveFile: (
        input: Parameters<typeof ownedFoldersMoveFile>[0],
        item: typeof file,
        _: string,
        signal: AbortSignal,
      ) => ownedFoldersMoveFile(input, item, session, signal),
      create: forbidden,
      renameFile: forbidden,
      renameFolder: forbidden,
      upload: forbidden,
      download: forbidden,
    });
    t.after(() => mount.app.unmount());
    const byID = (id: string) => {
      const n = host.nodes().find((n) => n.props.id === id);
      assert.ok(n, id);
      return n;
    };
    const button = (label: string) => {
      const n = host.nodes().find((n) => n.text === label);
      assert.ok(n, label);
      return n.type === "button" ? n : n.parent!;
    };
    await click(byID("owned-folders-toggle"));
    await click(button(from.name));
    await click(
      byID(
        directory
          ? "owned-folder-pick-" + folder.id
          : "owned-folder-move-file-" + file.id,
      ),
    );
    await click(button(ownedFolderCopy.en.up));
    await click(button(to.name));
    await click(byID("owned-folder-review"));
    await click(byID("owned-folder-confirm"));
    assert.equal(writes, 1);
    assert.deepEqual(reads, ["root", from.id, "root", to.id]);
    assert.ok(
      host.nodes().some((n) => n.text === ownedMoveCopy.en.moveUnknown),
    );
    if (mode === "owner") {
      mount.props.scope = "other";
      await new Promise((resolve) => setTimeout(resolve, 0));
    } else {
      if (mode === "hold") {
        mount.props.trashReadback = "held";
        await new Promise((resolve) => setTimeout(resolve, 0));
        mount.props.trashReadback = "available";
      }
      const now = Date.now;
      try {
        if (mode === "expired") Date.now = () => now() + 61000;
        await click(button(ownedFolderCopy.en.refresh));
      } finally {
        Date.now = now;
      }
    }
    const match = mode === "file" || directory;
    const observed = () =>
      host
        .nodes()
        .some(
          (n) =>
            n.text ===
            "Both folders match the requested move. No receipt was received. Nothing was resubmitted.",
        );
    assert.equal(observed(), match);
    if (match) assert.deepEqual(reads.slice(4), [to.id, from.id]);
    assert.equal(writes, 1);
    assert.equal(
      host.nodes().some((n) => n.props.id === "owned-folder-confirm"),
      false,
    );
  });
}
