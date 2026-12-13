import assert from "node:assert/strict";
import { resolveObjectURL } from "node:buffer";
import { createHash } from "node:crypto";
import test from "node:test";
import {
  ownedFoldersDownload,
  ownedFoldersList,
  setExpectedSession,
} from "../src/api.ts";
import { fileMessages } from "../src/file-browser-locales.ts";
import * as fileModel from "../src/file-browser-model.ts";
import * as folderModel from "../src/owned-folders-model.ts";
import * as folderCopy from "../src/owned-folders-locales.ts";
import * as mediaCopy from "../src/owned-mounted-media-locales.ts";
import * as artifact from "../src/download-artifact.ts";
import { click, flush, harness } from "./auth-static-harness.ts";

for (const profile of ["ordinary", "mounted ordinary", "mounted media"]) {
  const larger = profile === "mounted media";
  test(`cancel an enrolled ${profile} download in place without affecting its successor`, async (t) => {
    const session = "1".repeat(64);
    const child = {
      id: "d-" + "2".repeat(32),
      parent: "root",
      name: "Fixture folder",
      revision: 2,
    };
    const bytes = new Uint8Array(
      larger ? folderModel.MAX_FOLDER_UPLOAD_BYTES + 4 : 5,
    );
    bytes.set([103, 114, 101, 101, 110]);
    const item = {
      id: "f-" + "3".repeat(32),
      name: larger ? "Fixture.WAV" : "Fixture.txt",
      bytes: bytes.length,
      revision: 1,
      sha256: createHash("sha256").update(bytes).digest("hex"),
      trashed: false,
    };
    const envelope = {
      "Content-Type": "application/octet-stream",
      "Content-Length": String(bytes.length),
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Disposition": 'attachment; filename="irrelevant.bin"',
      "Content-Security-Policy": "sandbox; default-src 'none'",
      "X-Happy-Folder-Validator": '"' + "4".repeat(64) + '"',
    };
    let reads = 0,
      cancelledBodies = 0;
    let firstSignal: AbortSignal | null | undefined,
      secondSignal: AbortSignal | null | undefined;
    let releaseSecond: ((r: Response) => void) | undefined;
    const calls: string[] = [];
    t.mock.method(
      globalThis,
      "fetch",
      async (url: string, init: RequestInit) => {
        calls.push(init.method + " " + url);
        assert.equal(new Headers(init.headers).get("X-Happy-Session"), session);
        if (url.startsWith("/api/files/folders?parent=")) {
          assert.equal(init.method, "GET");
          const root = url.endsWith("=root");
          assert.equal(
            url,
            "/api/files/folders?parent=" + (root ? "root" : child.id),
          );
          return new Response(
            JSON.stringify({
              version: 4,
              generation: 4,
              current: root
                ? { id: "root", parent: "", name: "root", revision: 2 }
                : child,
              children: root ? [child] : [],
              items: root ? [] : [item],
              ...(!root && profile !== "ordinary"
                ? { mountedMedia: "mounted-media-v1" }
                : {}),
            }),
            { headers: { "Content-Type": "application/json" } },
          );
        }
        assert.equal(url, "/api/files/folders/download");
        assert.equal(init.method, "POST");
        assert.deepEqual(JSON.parse(String(init.body)), {
          parent: child.id,
          fileId: item.id,
          revision: item.revision,
          sha256: item.sha256,
        });
        reads++;
        if (reads === 1) {
          firstSignal = init.signal;
          return new Response(
            new ReadableStream({
              start(controller) {
                controller.enqueue(bytes.slice(0, 1));
              },
              cancel() {
                cancelledBodies++;
              },
            }),
            { headers: envelope },
          );
        }
        assert.equal(reads, 2);
        secondSignal = init.signal;
        return new Promise<Response>((resolve) => {
          releaseSecond = resolve;
        });
      },
    );
    const host = harness(
      async () => {
        throw Error("unexpected generic API call");
      },
      undefined,
      {
        imports: {
          "./file-browser-model.ts": fileModel,
          "./owned-folders-model.ts": folderModel,
          "./owned-folders-locales.ts": folderCopy,
          "./owned-mounted-media-locales.ts": mediaCopy,
          "./download-artifact.ts": artifact,
        },
      },
    );
    setExpectedSession(session);
    const mustNotWrite = () => {
      throw Error("download entered a write operation");
    };
    const mount = host.mount("OwnedFoldersPane.vue", {
      locale: "en",
      canCreate: true,
      scope: "owned-scope",
      list: (id: string, _scope: string, signal: AbortSignal) =>
        ownedFoldersList(id, session, signal),
      download: (
        parent: string,
        file: typeof item,
        _scope: string,
        signal: AbortSignal,
        mountedView?: folderModel.FolderView,
      ) => ownedFoldersDownload(parent, file, session, signal, mountedView),
      create: mustNotWrite,
      move: mustNotWrite,
      moveFile: mustNotWrite,
      renameFolder: mustNotWrite,
      renameFile: mustNotWrite,
      upload: mustNotWrite,
    });
    t.after(() => {
      mount.app.unmount();
      setExpectedSession("");
    });
    const node = (id: string) => host.nodes().find((n) => n.props.id === id);
    const button = (id: string) => {
      const found = node(id);
      assert.ok(found, id);
      return found;
    };
    await click(button("owned-folders-toggle"));
    const openChild = host
      .nodes()
      .find(
        (n) =>
          n.type === "button" && n.children.some((c) => c.text === child.name),
      );
    assert.ok(openChild);
    await click(openChild);
    const download = "owned-folder-download-" + item.id;
    const cancel = "owned-folder-cancel-download";
    const save = "owned-folder-save";
    const compare = "owned-folder-compare-" + item.id;
    if (larger) assert.equal(node(compare), undefined);
    else {
      await click(button(compare));
      const picker = button("owned-folder-verify-copy");
      const result = () => node("owned-folder-copy-result")?.text;
      assert.equal(
        button("owned-folder-copy-help").text,
        fileMessages.en.localCopyHelp,
      );
      assert.equal(button("owned-folder-copy-sha").text, item.sha256);
      const chooseLocal = async (file: unknown) => {
        Object.assign(picker, { files: [file], value: "local.txt" });
        await picker.props.onChange({ target: picker });
        await flush();
        assert.equal(picker.value, "");
      };
      await chooseLocal(new File([bytes], "another.txt"));
      assert.equal(result(), fileMessages.en.localCopyMatch);
      await chooseLocal(new File(["wrong"], item.name));
      assert.equal(result(), fileMessages.en.localCopyMismatch);
      assert.equal(node(save), undefined);
      assert.equal(button("owned-folder-upload").props.disabled, true);
      assert.equal(calls.length, 2, "only the two folder listings");
      let release!: (buffer: ArrayBuffer) => void;
      const late = chooseLocal({
        size: item.bytes,
        arrayBuffer: () =>
          new Promise<ArrayBuffer>((resolve) => {
            release = resolve;
          }),
      });
      await flush();
      assert.equal(result(), fileMessages.en.localCopyChecking);
      await click(button("owned-folder-end-compare"));
      const buffer = bytes.slice().buffer;
      release(buffer);
      await late;
      assert.equal(result(), undefined);
      assert.ok(new Uint8Array(buffer).every((n) => n === 0));
      assert.equal(calls.length, 2);
    }
    void button(download).props.onClick();
    await flush();
    assert.equal(reads, 1);
    assert.equal(firstSignal?.aborted, false);
    const cancelReadA = button(cancel).props.onClick;
    button(cancel).focus();
    await click(button(cancel));
    assert.equal(
      host.focused,
      download,
      "keyboard focus returns to the current row",
    );
    assert.equal(firstSignal?.aborted, true);
    assert.equal(cancelledBodies, 1);
    assert.equal(node(cancel), undefined);
    assert.equal(node(save), undefined);
    assert.equal(button(download).props.disabled, false);
    assert.equal(
      host.nodes().find((n) => n.props.role === "status")?.text,
      "Download cancelled. No file was prepared.",
    );
    assert.equal(
      calls.length,
      3,
      "cancel must not reload the folder or resume the stream",
    );
    void button(download).props.onClick();
    await flush();
    assert.equal(reads, 2);
    await cancelReadA();
    assert.equal(
      secondSignal?.aborted,
      false,
      "stale cancellation targeted a new transfer",
    );
    assert.ok(releaseSecond);
    releaseSecond(new Response(bytes, { headers: envelope }));
    for (let i = 0; i < 200 && !node(save); i++) await flush();
    assert.equal(node(save)?.props.download, item.name);
    const url = node(save)?.props.href;
    assert.match(url, /^blob:/);
    const saved = resolveObjectURL(url);
    assert.ok(saved);
    assert.equal(saved.size, bytes.length);
    assert.equal(
      createHash("sha256")
        .update(new Uint8Array(await saved.arrayBuffer()))
        .digest("hex"),
      item.sha256,
    );
    const verify = "owned-folder-verify-copy";
    const result = () => node("owned-folder-copy-result")?.text;
    if (larger) {
      assert.equal(node(verify), undefined);
    } else {
      const original = button(verify);
      await click(button(compare));
      assert.notEqual(button(verify), original);
      assert.equal(button(save).props.href, url);
      assert.equal(
        button("owned-folder-copy-help").text,
        fileMessages.en.localCopyHelp,
      );
      await click(button("owned-folder-end-compare"));
      assert.equal(
        button("owned-folder-copy-help").text,
        folderCopy.ownedSavedCopy.en.help,
      );
      assert.equal(button(save).props.href, url);
      const picker = button(verify);
      const choose = async (file: unknown) => {
        Object.assign(picker, { files: [file], value: "private.bin" });
        await picker.props.onChange({ target: picker });
        assert.equal(picker.value, "");
        await flush();
      };
      await choose(new File([await saved.arrayBuffer()], "renamed.txt"));
      assert.equal(result(), fileMessages.en.localCopyMatch);
      let reads = 0;
      await choose({
        size: item.bytes + 1,
        arrayBuffer() {
          reads++;
        },
      });
      assert.equal(reads, 0, "do not read a different-sized file");
      assert.equal(result(), folderCopy.ownedSavedCopy.en.mismatch);
      await choose(new File(["wrong"], item.name));
      assert.equal(result(), folderCopy.ownedSavedCopy.en.mismatch);
      await choose({
        size: item.bytes,
        arrayBuffer() {
          throw Error("gone");
        },
      });
      assert.equal(result(), fileMessages.en.localCopyUnavailable);
      let release!: (buffer: ArrayBuffer) => void;
      const delayed = choose({
        size: item.bytes,
        arrayBuffer: () =>
          new Promise<ArrayBuffer>((r) => {
            release = r;
          }),
      });
      await flush();
      assert.equal(result(), fileMessages.en.localCopyChecking);
      mount.props.canCreate = false;
      await flush();
      mount.props.canCreate = true;
      await flush();
      const buffer = bytes.slice().buffer;
      release(buffer);
      await delayed;
      assert.equal(result(), undefined);
      assert.ok(new Uint8Array(buffer).every((b) => b === 0));
      await choose({
        size: item.bytes,
        arrayBuffer() {
          reads++;
        },
      });
      assert.equal(reads, 0, "a stale picker cannot read another copy");
    }
    assert.equal(calls.length, 4);
  });
}

const refusals = [
  "files_storage_read_only",
  "files_storage_unavailable",
  "files_storage_uncertain",
  "wrong status",
  "malformed",
  "network",
] as const;
for (const { mode, refusal } of [
  "ordinary",
  "mounted",
  "mounted range",
].flatMap((mode) => refusals.map((refusal) => ({ mode, refusal })))) {
  test(
    mode +
      " folder download distinguishes explicit mount refusal from an uncertain response: " +
      refusal,
    async (t) => {
      const session = "6".repeat(64);
      const larger = mode !== "ordinary";
      const child = {
        id: "d-" + "8".repeat(32),
        parent: "root",
        name: "Owned media",
        revision: 2,
      };
      const parent = larger ? child.id : "root";
      const item = {
        id: "f-" + "7".repeat(32),
        name: larger ? "Record.WAV" : "Previously listed report.txt",
        bytes: larger ? folderModel.MAX_FOLDER_UPLOAD_BYTES + 4 : 5,
        revision: 1,
        sha256: createHash("sha256").update("green").digest("hex"),
        trashed: false,
      };
      const requests: string[] = [];
      const next = { ...item, id: "f-" + "9".repeat(32) };
      let refreshed = false;
      t.mock.method(
        globalThis,
        "fetch",
        async (path: string, init: RequestInit) => {
          assert.equal(
            new Headers(init.headers).get("X-Happy-Session"),
            session,
          );
          requests.push(init.method + " " + path);
          const json = (value: unknown, status = 200) =>
            new Response(JSON.stringify(value), {
              status,
              headers: {
                "Content-Type": "application/json",
                "Cache-Control": "no-store",
              },
            });
          const deny = () => {
            if (refusal === "network")
              throw Object.assign(Error("files_storage_unavailable"), {
                code: "files_storage_unavailable",
              });
            if (refusal === "wrong status")
              return json({ code: "files_storage_read_only" }, 409);
            if (refusal === "malformed")
              return json(
                { code: "files_storage_unavailable", extra: true },
                503,
              );
            return json({ code: refusal }, 503);
          };
          if (path === "/api/files/folders?parent=root") {
            assert.equal(init.method, "GET");
            return json({
              version: 3,
              generation: 3,
              current: { id: "root", parent: "", name: "root", revision: 2 },
              children: larger ? [child] : [],
              items: larger ? [] : [item],
            });
          }
          if (larger && path === "/api/files/folders?parent=" + parent) {
            assert.equal(init.method, "GET");
            return json({
              version: refreshed ? 4 : 3,
              generation: refreshed ? 4 : 3,
              current: child,
              children: [],
              items: [refreshed ? next : item],
              mountedMedia: "mounted-media-v1",
            });
          }
          if (
            mode === "mounted range" &&
            path === "/api/files/folders/download-range"
          ) {
            assert.equal(init.method, "GET");
            assert.equal(new Headers(init.headers).get("Range"), "bytes=2-");
            return deny();
          }
          assert.equal(path, "/api/files/folders/download");
          assert.equal(init.method, "POST");
          assert.deepEqual(JSON.parse(String(init.body)), {
            parent,
            fileId: item.id,
            revision: item.revision,
            sha256: item.sha256,
          });
          if (mode === "mounted range")
            return new Response(Uint8Array.of(1, 2), {
              headers: {
                "Content-Type": "application/octet-stream",
                "Content-Length": String(item.bytes),
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "no-referrer",
                "Content-Disposition": "attachment",
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "X-Happy-Folder-Validator": '"' + "a".repeat(64) + '"',
              },
            });
          return deny();
        },
      );
      const host = harness(
        async () => {
          throw Error("unexpected generic API call");
        },
        undefined,
        {
          imports: {
            "./file-browser-model.ts": fileModel,
            "./owned-folders-model.ts": folderModel,
            "./owned-folders-locales.ts": folderCopy,
            "./owned-mounted-media-locales.ts": mediaCopy,
            "./download-artifact.ts": artifact,
          },
        },
      );
      const write = () => {
        throw Error("download must not change storage");
      };
      setExpectedSession(session);
      const mounted = host.mount("OwnedFoldersPane.vue", {
        locale: "en",
        canCreate: true,
        scope: "fixture",
        create: write,
        move: write,
        moveFile: write,
        renameFolder: write,
        renameFile: write,
        upload: write,
        list: (id: string, _scope: string, signal: AbortSignal) =>
          ownedFoldersList(id, session, signal),
        download: (
          parent: string,
          file: typeof item,
          _scope: string,
          signal: AbortSignal,
          mountedView?: folderModel.FolderView,
        ) => ownedFoldersDownload(parent, file, session, signal, mountedView),
      });
      t.after(() => {
        mounted.app.unmount();
        setExpectedSession("");
      });
      const node = (id: string) =>
        host.nodes().find((row) => row.props.id === id);
      const status = () =>
        host.nodes().find((row) => row.props.role === "status")?.text;
      const downloadId = "owned-folder-download-" + item.id;
      const first = node("owned-folders-toggle");
      assert.ok(first);
      await click(first);
      if (larger) {
        const childButton = host
          .nodes()
          .find(
            (n) =>
              n.type === "button" &&
              n.children.some((c) => c.text === child.name),
          );
        assert.ok(childButton);
        await click(childButton);
      }
      const download = node(downloadId);
      assert.ok(download);
      assert.ok(node("owned-folder-form"));
      await click(download);
      await flush();
      const copy = folderCopy.ownedFolderCopy.en;
      const uncertain =
        refusal !== "files_storage_read_only" &&
        refusal !== "files_storage_unavailable";
      assert.equal(
        status(),
        refusal === "files_storage_read_only"
          ? copy.storageReadOnly
          : refusal === "files_storage_unavailable"
            ? copy.storageUnavailable
            : folderCopy.ownedFileCopy.en.downloadFailed,
      );
      assert.equal(!!node(downloadId), uncertain);
      assert.equal(!!node("owned-folder-form"), uncertain);
      assert.equal(
        !!node("owned-folder-local-setup"),
        refusal === "files_storage_unavailable",
      );
      assert.equal(!!node("owned-folder-save"), false);
      assert.deepEqual(requests, [
        "GET /api/files/folders?parent=root",
        ...(larger ? ["GET /api/files/folders?parent=" + parent] : []),
        "POST /api/files/folders/download",
        ...(mode === "mounted range"
          ? ["GET /api/files/folders/download-range"]
          : []),
      ]);
      if (!uncertain) {
        const refresh = host
          .nodes()
          .find((row) => row.type === "button" && row.text === copy.refresh);
        assert.ok(refresh);
        const count = requests.length;
        refreshed = true;
        await click(refresh);
        if (larger) {
          assert.ok(!node(downloadId));
          assert.ok(node("owned-folder-download-" + next.id));
          await download.props.onClick();
          await flush();
        } else assert.ok(node(downloadId));
        assert.ok(node("owned-folder-form"));
        assert.deepEqual(requests.slice(count), [
          "GET /api/files/folders?parent=" + parent,
        ]);
      }
    },
  );
}
