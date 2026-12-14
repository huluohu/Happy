import assert from "node:assert/strict";
import test from "node:test";
import {
  ownedFoldersList,
  ownedFoldersRename,
  ownedFoldersRenameFile,
  setExpectedSession,
} from "../src/api.ts";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import {
  ownedFolderCopy,
  ownedRenameCopy,
  ownedDirectoryRenameCopy,
} from "../src/owned-folders-locales.ts";

for (const mode of [
  "ordinary",
  "folder",
  "mounted",
  "missing",
  "renamed other",
  "folder namesake",
  "same bytes",
  "digest",
  "size",
  "revision",
  "generation",
  "version",
  "parent revision",
  "parent name",
  "profile",
  "prior missing",
  "new login",
  "hold",
  "scope during read",
  "parallel refresh",
  "expired",
  "replaced during refresh",
  "source name retained",
  "denied",
  "confirmed",
]) {
  test(
    "owned rename requires a unique adjacent observation: " + mode,
    async (t) => {
      const host = harness(async () => assert.fail("unexpected network"));
      let session = "a".repeat(64);
      const root = { id: "root", name: "root", parent: "", revision: 2 };
      const parent = {
        id: "d-" + "1".repeat(32),
        name: "Audio",
        parent: "root",
        revision: 3,
      };
      const directory = mode.startsWith("folder");
      const entry = directory
        ? {
            id: "d-" + "2".repeat(32),
            name: "April",
            parent: parent.id,
            revision: 1,
          }
        : {
            id: "f-" + "3".repeat(32),
            name: "April.wav",
            bytes: mode === "ordinary" || mode === "profile" ? 10 : 16777220,
            sha256: "d".repeat(64),
            revision: 1,
            trashed: false,
          };
      const name = directory ? "May" : "May.wav";
      const renamed = { ...entry, name, revision: 2 };
      const reads: string[] = [];
      const writes: string[] = [];
      let resume!: () => void;
      const paused = new Promise<void>((resolve) => {
        resume = resolve;
      });
      const delayed = [
        "scope during read",
        "parallel refresh",
        "replaced during refresh",
      ].includes(mode);
      const old = globalThis.fetch;
      setExpectedSession(session);
      t.after(() => {
        resume();
        globalThis.fetch = old;
        setExpectedSession("");
      });
      globalThis.fetch = async (input, init) => {
        const url = String(input);
        if (init?.method === "POST") {
          writes.push(url);
          if (mode === "confirmed") return Response.json(renamed);
          if (mode === "denied")
            return Response.json({ code: "files_forbidden" }, { status: 403 });
          throw new TypeError("lost reply");
        }
        const id = url.split("parent=")[1];
        reads.push(id);
        const after = writes.length > 0;
        if (after && delayed) await paused;
        const marker =
          after && mode === "new login" ? "b".repeat(64) : "c".repeat(64);
        const row = after
          ? {
              ...renamed,
              ...([
                "folder namesake",
                "same bytes",
                "replaced during refresh",
              ].includes(mode)
                ? { id: (directory ? "d-" : "f-") + "8".repeat(32) }
                : {}),
              ...(mode === "renamed other" ? { name: "June.wav" } : {}),
              ...(mode === "digest" ? { sha256: "f".repeat(64) } : {}),
              ...(mode === "size" ? { bytes: 16777221 } : {}),
              ...(mode === "revision" ? { revision: 3 } : {}),
            }
          : entry;
        const rows =
          after && mode === "missing"
            ? []
            : after && mode === "source name retained"
              ? [row, { ...entry, id: "f-" + "7".repeat(32) }]
              : [row];
        return Response.json(
          {
            version: 5 + Number(after) + Number(after && mode === "version"),
            generation:
              6 + Number(after) + Number(after && mode === "generation"),
            current:
              id === "root"
                ? root
                : {
                    ...parent,
                    revision:
                      3 +
                      Number(after) +
                      Number(after && mode === "parent revision"),
                    ...(after && mode === "parent name"
                      ? { name: "Other" }
                      : {}),
                  },
            children: id === "root" ? [parent] : directory ? rows : [],
            items: id === "root" || directory ? [] : rows,
            ...(id !== "root" &&
            mode !== "ordinary" &&
            !(after && mode === "profile")
              ? { mountedMedia: "mounted-media-v1" }
              : {}),
          },
          {
            headers:
              mode === "prior missing" && !after
                ? {}
                : { "X-Happy-Folder-Observation": marker },
          },
        );
      };
      const forbidden = () => assert.fail("unexpected write");
      const mount = host.mount("OwnedFoldersPane.vue", {
        locale: "en",
        scope: "owner",
        canCreate: true,
        trashReadback: "available",
        list: (id: string, _: string, signal: AbortSignal) =>
          ownedFoldersList(id, session, signal),
        renameFolder: (
          input: Parameters<typeof ownedFoldersRename>[0],
          _: string,
          signal: AbortSignal,
        ) => ownedFoldersRename(input, session, signal),
        renameFile: (
          input: Parameters<typeof ownedFoldersRenameFile>[0],
          item: Parameters<typeof ownedFoldersRenameFile>[1],
          _: string,
          signal: AbortSignal,
          catalog: Parameters<typeof ownedFoldersRenameFile>[4],
        ) => ownedFoldersRenameFile(input, item, session, signal, catalog),
        create: forbidden,
        move: forbidden,
        moveFile: forbidden,
        upload: forbidden,
        download: forbidden,
      });
      t.after(() => mount.app.unmount());
      const button = (label: string) => {
        const n = host.nodes().find((n) => n.text === label);
        assert.ok(n, label);
        return n.type === "button" ? n : n.parent!;
      };
      const displays = (text: string) =>
        host.nodes().some((n) => n.text === text);
      await click(host.id("owned-folders-toggle"));
      await click(button(parent.name));
      await click(
        host.id(
          "owned-folder-rename-" + (directory ? "dir-" : "file-") + entry.id,
        ),
      );
      await set(host.id("owned-folder-rename-name"), name);
      const form = host.id("owned-folder-rename-form");
      const submit = () => form.props.onSubmit({ preventDefault() {} });
      await submit();
      await flush();
      assert.equal(writes.length, 1);
      assert.ok(
        writes[0].endsWith(
          directory ? "/folders/rename" : "/folders/rename-file",
        ),
      );
      if (mode !== "confirmed") {
        assert.deepEqual(reads, ["root", parent.id]);
        assert.ok(
          displays(
            directory
              ? ownedDirectoryRenameCopy.en.folderRenameUnknown
              : ownedRenameCopy.en.renameUnknown,
          ),
        );
        await submit();
        if (mode === "new login") {
          session = "b".repeat(64);
          setExpectedSession(session);
        }
        if (mode === "hold") {
          mount.props.trashReadback = "held";
          await flush();
          mount.props.trashReadback = "available";
          await flush();
        }
        const now = Date.now;
        try {
          if (mode === "expired") Date.now = () => now() + 61000;
          const refresh = button(ownedFolderCopy.en.refresh);
          const waiting = click(refresh);
          if (delayed) {
            await flush();
            if (mode === "scope during read") {
              mount.props.scope = "other";
              await flush();
            }
            if (mode === "parallel refresh")
              await refresh.props.onClick({ preventDefault() {} });
            resume();
          }
          await waiting;
        } finally {
          Date.now = now;
        }
      }
      assert.deepEqual(reads, ["root", parent.id, parent.id]);
      const exact = [
        "ordinary",
        "mounted",
        "folder",
        "parallel refresh",
      ].includes(mode);
      assert.equal(
        displays(
          "The original item now has the requested name. No receipt was received. Nothing was resubmitted.",
        ),
        exact,
      );
      assert.equal(
        displays(ownedRenameCopy.en.renamed) ||
          displays(ownedDirectoryRenameCopy.en.folderRenamed),
        mode === "confirmed",
      );
      if (!exact && mode !== "confirmed" && mode !== "scope during read")
        assert.ok(
          displays(
            directory
              ? ownedDirectoryRenameCopy.en.folderRenameUnknown
              : ownedRenameCopy.en.renameUnknown,
          ),
          "ambiguous observation did not remain unknown",
        );
      assert.equal(writes.length, 1);
    },
  );
}
