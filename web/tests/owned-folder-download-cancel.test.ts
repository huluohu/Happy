import assert from "node:assert/strict";
import { resolveObjectURL } from "node:buffer";
import { createHash } from "node:crypto";
import test from "node:test";
import {
  ownedFoldersDownload,
  ownedFoldersList,
  setExpectedSession,
} from "../src/api.ts";
import * as fileModel from "../src/file-browser-model.ts";
import * as folderModel from "../src/owned-folders-model.ts";
import * as folderCopy from "../src/owned-folders-locales.ts";
import * as mediaCopy from "../src/owned-mounted-media-locales.ts";
import * as artifact from "../src/download-artifact.ts";
import { click, flush, harness } from "./auth-static-harness.ts";

for (const larger of [false, true]) {
  test(`cancel an enrolled ${larger ? "mounted media" : "ordinary"} download in place without affecting its successor`, async (t) => {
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
              ...(!root && larger ? { mountedMedia: "mounted-media-v1" } : {}),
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
    assert.equal(calls.length, 4);
  });
}
