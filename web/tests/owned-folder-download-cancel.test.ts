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
  "files_conflict",
  "files_not_found",
  "wrong conflict status",
  "conflict with extra keys",
  "network conflict",
  "other conflict",
  "cacheable conflict",
  "redirected conflict",
  "late conflict",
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
      let release: (() => void) | undefined;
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
            assert.equal(init.mode, "same-origin");
            if (
              refusal === "cacheable conflict" ||
              refusal === "redirected conflict"
            ) {
              const response = json({ code: "files_conflict" }, 409);
              if (refusal === "cacheable conflict")
                response.headers.delete("Cache-Control");
              else
                Object.defineProperty(response, "redirected", { value: true });
              return response;
            }
            if (refusal === "late conflict")
              return json({ code: "files_conflict" }, 409);
            if (refusal === "files_conflict")
              return json({ code: refusal }, 409);
            if (refusal === "files_not_found")
              return json({ code: refusal }, 404);
            if (refusal === "wrong conflict status")
              return json({ code: "files_conflict" }, 404);
            if (refusal === "conflict with extra keys")
              return json({ code: "files_conflict", extra: true }, 409);
            if (refusal === "other conflict")
              return json({ code: "files_name_conflict" }, 409);
            if (refusal === "network conflict")
              throw Object.assign(Error("files_conflict"), {
                status: 409,
                code: "files_conflict",
              });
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
              version: refreshed ? 4 : 3,
              generation: refreshed ? 4 : 3,
              current: { id: "root", parent: "", name: "root", revision: 2 },
              children: larger ? [child] : [],
              items: larger ? [] : [refreshed ? next : item],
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
        ) =>
          ownedFoldersDownload(
            parent,
            file,
            session,
            signal,
            mountedView,
          ).catch(async (error) => {
            if (refusal === "late conflict")
              await new Promise<void>((resolve) => {
                release = resolve;
              });
            throw error;
          }),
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
      if (refusal === "late conflict") {
        const attempt = download.props.onClick();
        for (let i = 0; i < 100 && !release; i++) await flush();
        assert.ok(release);
        mounted.props.scope = "other owner";
        await flush();
        refreshed = true;
        await click(host.id("owned-folders-toggle"));
        if (larger)
          await click(
            host
              .nodes()
              .find(
                (n) =>
                  n.type === "button" &&
                  n.children.some((c) => c.text === child.name),
              )!,
          );
        const count = requests.length;
        release();
        await attempt;
        await flush();
        assert.ok(node("owned-folder-download-" + next.id));
        assert.ok(node("owned-folder-form"));
        assert.ok(!node("owned-folder-save"));
        assert.equal(requests.length, count);
        return;
      }
      await click(download);
      await flush();
      const copy = folderCopy.ownedFolderCopy.en;
      const stale =
        refusal === "files_conflict" || refusal === "files_not_found";
      const uncertain =
        !stale &&
        refusal !== "files_storage_read_only" &&
        refusal !== "files_storage_unavailable";
      assert.equal(
        status(),
        stale
          ? copy.conflict
          : refusal === "files_storage_read_only"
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
        assert.ok(!node(downloadId));
        assert.ok(node("owned-folder-download-" + next.id));
        await download.props.onClick();
        await flush();
        assert.ok(node("owned-folder-form"));
        assert.deepEqual(requests.slice(count), [
          "GET /api/files/folders?parent=" + parent,
        ]);
      }
    },
  );
}

async function trashComparison(t: test.TestContext, mounted = false) {
  const bytes = "alpha";
  const row = (id: string, name: string, body: string) => ({
    id: "f-" + id.repeat(32),
    name,
    bytes: body.length,
    revision: 2,
    trashed: true,
    sha256: createHash("sha256").update(body).digest("hex"),
  });
  const a = row("a", "a.txt", bytes),
    b = row("b", "b.txt", "bravo");
  const child = {
    id: "d-" + "3".repeat(32),
    name: "Child folder",
    revision: mounted ? 3 : 1,
    parent: "root",
  };
  let latest = folderModel.ownedFolderView(
    {
      version: 8,
      generation: 9,
      current: { id: "root", name: "root", parent: "", revision: 7 },
      children: [child],
      trash: [a, b],
    },
    "root",
  );
  const reads: string[] = [];
  const attempted: string[] = [];
  const forbidden = () => {
    attempted.push("unexpected transport or write");
    throw Error("Unexpected transport or write");
  };
  t.mock.method(globalThis, "fetch", forbidden);
  const host = harness(forbidden, undefined, {
    imports: {
      "./file-browser-model.ts": fileModel,
      "./owned-folders-model.ts": folderModel,
    },
    globals: { fetch: forbidden },
  });
  const mount = host.mount("OwnedFoldersPane.vue", {
    locale: "en",
    scope: "owned",
    canCreate: true,
    list: async (id: string) => {
      reads.push(id);
      return id === "root"
        ? latest
        : folderModel.ownedFolderView(
            {
              version: 8,
              generation: 9,
              current: child,
              children: [],
              ...(mounted
                ? {
                    mountedMedia: "mounted-media-v1",
                    trash: [
                      {
                        ...a,
                        id: "f-" + "c".repeat(32),
                        name: "record.wav",
                        bytes: folderModel.MAX_FOLDER_UPLOAD_BYTES + 1,
                      },
                    ],
                  }
                : {}),
            },
            id,
          );
    },
    download: forbidden,
    move: forbidden,
    moveFile: forbidden,
    create: forbidden,
    renameFolder: forbidden,
    renameFile: forbidden,
    upload: forbidden,
    setFileTrashed: forbidden,
  });
  t.after(() => {
    mount.app.unmount();
    assert.deepEqual(attempted, []);
  });
  await click(host.id("owned-folders-toggle"));
  const find = (id: string) => host.nodes().find((n) => n.props.id === id);
  const compare = (item: typeof a) =>
    host.id("owned-folder-compare-" + item.id);
  const picker = () => host.id("owned-folder-verify-copy");
  const result = () => find("owned-folder-copy-result")?.text;
  const choose = async (file: unknown, input = picker()) => {
    Object.assign(input, { files: [file], value: "synthetic.txt" });
    await input.props.onChange({ target: input });
    await flush();
    assert.equal(input.value, "");
  };
  const hold = () => {
    let release!: (buffer: ArrayBuffer) => void;
    const done = choose({
      size: 5,
      arrayBuffer: () => new Promise<ArrayBuffer>((r) => (release = r)),
    });
    return async () => {
      const copy = new TextEncoder().encode(bytes);
      release(copy.buffer);
      await done;
      assert.ok(copy.every((n) => n === 0));
    };
  };
  const refresh = async (next: typeof a) => {
    latest = { ...latest, version: 9, generation: 10, trash: [next, b] };
    await click(
      host
        .nodes()
        .find((n) => n.text === folderCopy.ownedFolderCopy.en.refresh)!,
    );
  };
  return {
    host,
    mount,
    a,
    b,
    child,
    reads,
    find,
    compare,
    picker,
    result,
    choose,
    hold,
    refresh,
  };
}
test("trash compares a local copy without fetching, restoring, or reading an oversized selection", async (t) => {
  const x = await trashComparison(t);
  assert.equal(x.find("owned-folder-download-" + x.a.id), undefined);
  await click(x.compare(x.a));
  assert.equal(x.host.id("owned-folder-copy-sha").text, x.a.sha256);
  let reads = 0;
  await x.choose({
    size: folderModel.MAX_FOLDER_UPLOAD_BYTES + 1,
    arrayBuffer() {
      reads++;
    },
  });
  assert.equal(reads, 0);
  assert.equal(x.result(), fileMessages.en.localSelectionTooLarge);
  await x.choose(new File(["other"], x.a.name));
  assert.equal(x.result(), fileMessages.en.localCopyMismatch);
  await x.choose(new File(["alpha"], "renamed.txt"));
  assert.equal(x.result(), fileMessages.en.localCopyMatch);
  assert.equal(x.find("owned-folder-trash-confirm"), undefined);
  await click(x.host.id("owned-folder-restore-file-" + x.a.id));
  assert.ok(x.host.id("owned-folder-trash-confirm"));
  assert.equal(x.result(), undefined);
  assert.deepEqual(x.reads, ["root"]);
});
test("late trash reads cannot replace the next selected record or read from a stale picker", async (t) => {
  const x = await trashComparison(t);
  await click(x.compare(x.a));
  const old = x.picker();
  const release = x.hold();
  await flush();
  await click(x.compare(x.b));
  assert.equal(x.picker().props.disabled, false);
  await x.choose(new File(["alpha"], x.b.name));
  assert.equal(x.result(), fileMessages.en.localCopyMismatch);
  let reads = 0;
  await x.choose(
    {
      size: 5,
      arrayBuffer() {
        reads++;
      },
    },
    old,
  );
  assert.equal(reads, 0);
  await release();
  assert.equal(x.result(), fileMessages.en.localCopyMismatch);
  assert.equal(x.host.id("owned-folder-copy-sha").text, x.b.sha256);
  assert.deepEqual(x.reads, ["root"]);
});
for (const mode of [
  "owner",
  "folder",
  "revision",
  "hash",
  "unavailable",
  "oversize",
  "permissions",
]) {
  test("trash comparison retires stale results on " + mode, async (t) => {
    const x = await trashComparison(t);
    const old = x.compare(x.a);
    await click(old);
    const release = x.hold();
    await flush();
    if (mode === "owner") x.mount.props.scope = "different owner";
    else if (mode === "folder")
      await click(x.host.nodes().find((n) => n.text === x.child.name)!.parent!);
    else if (mode === "permissions") x.mount.props.setFileTrashed = undefined;
    else
      await x.refresh({
        ...x.a,
        ...(mode === "revision"
          ? { revision: 3 }
          : mode === "hash"
            ? { sha256: x.b.sha256 }
            : mode === "oversize"
              ? { bytes: folderModel.MAX_FOLDER_UPLOAD_BYTES + 1 }
              : { sha256: "unknown" }),
      });
    await flush();
    await release();
    await click(old);
    assert.equal(x.result(), undefined);
    assert.equal(x.find("owned-folder-verify-copy"), undefined);
    if (mode === "unavailable" || mode === "oversize")
      assert.equal(x.find("owned-folder-compare-" + x.a.id), undefined);
    assert.equal(
      x.reads.length,
      mode === "owner" || mode === "permissions" ? 1 : 2,
    );
  });
}

test("trash comparisons cap outstanding buffers and do not infer a match if SHA-256 fails", async (t) => {
  const x = await trashComparison(t);
  await click(x.compare(x.a));
  const releaseA = x.hold();
  await flush();
  await click(x.compare(x.b));
  const releaseB = x.hold();
  await flush();
  await click(x.compare(x.a));
  assert.equal(x.picker().props.disabled, true);
  let reads = 0;
  await x.choose({
    size: 5,
    arrayBuffer() {
      reads++;
    },
  });
  assert.equal(reads, 0);
  await releaseB();
  assert.equal(x.picker().props.disabled, false);
  t.mock.method(globalThis.crypto.subtle, "digest", async () => {
    throw Error("unavailable");
  });
  await x.choose(new File(["alpha"], x.a.name));
  assert.equal(x.result(), fileMessages.en.localCopyUnavailable);
  await releaseA();
  assert.equal(x.result(), fileMessages.en.localCopyUnavailable);
  assert.deepEqual(x.reads, ["root"]);
});

test("trash offers comparison at exactly 16 MiB but not one byte above it", async (t) => {
  const x = await trashComparison(t);
  const limit = folderModel.MAX_FOLDER_UPLOAD_BYTES;
  await x.refresh({ ...x.a, bytes: limit });
  assert.ok(x.find("owned-folder-restore-file-" + x.a.id));
  await click(x.compare(x.a));
  assert.equal(x.picker().props.disabled, false);
  await x.refresh({ ...x.a, bytes: limit + 1 });
  assert.equal(x.find("owned-folder-compare-" + x.a.id), undefined);
  assert.equal(x.find("owned-folder-verify-copy"), undefined);
  // An oversize row cannot become restorable from an unprofiled root.
  assert.equal(x.find("owned-folder-restore-file-" + x.a.id), undefined);
  assert.deepEqual(x.reads, ["root", "root", "root"]);
});

test("a profiled child supports restore, not local comparison, above 16 MiB", async (t) => {
  const x = await trashComparison(t, true);
  const open = x.host
    .nodes()
    .find(
      (n) =>
        n.type === "button" && n.children.some((c) => c.text === x.child.name),
    );
  assert.ok(open);
  await click(open);
  const id = "f-" + "c".repeat(32);
  const restore = x.find("owned-folder-restore-file-" + id);
  assert.ok(restore);
  assert.ok(!restore.props.disabled);
  assert.equal(x.find("owned-folder-compare-" + id), undefined);
  assert.deepEqual(x.reads, ["root", x.child.id]);
});
