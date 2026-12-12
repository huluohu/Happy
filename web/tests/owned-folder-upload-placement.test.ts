import assert from "node:assert/strict";
import test from "node:test";
import { APIError, ownedFoldersList, setExpectedSession } from "../src/api.ts";
import { ownedFoldersUpload, type FolderUploadControls } from "../src/api.ts";
import * as fileModel from "../src/file-browser-model.ts";
import * as folderModel from "../src/owned-folders-model.ts";
import * as folderCopy from "../src/owned-folders-locales.ts";
import * as mediaCopy from "../src/owned-mounted-media-locales.ts";
import * as artifact from "../src/download-artifact.ts";
import { click, flush, harness, set } from "./auth-static-harness.ts";

for (const mode of ["ack", "lost", "scope", "finish"] as const) {
  test("mounted folder upload: " + mode, async (t) => {
    const stamp = "c".repeat(64);
    setExpectedSession(stamp);
    const file = new File([new Uint8Array(524289)], "fixture.bin");
    const host = harness(async () => assert.fail(), undefined, {
      imports: {
        "./file-browser-model.ts": fileModel,
        "./owned-folders-model.ts": folderModel,
        "./owned-folders-locales.ts": folderCopy,
        "./owned-mounted-media-locales.ts": mediaCopy,
        "./download-artifact.ts": artifact,
      },
    });
    const no = () => assert.fail();
    const panel = host.mount("OwnedFoldersPane.vue", {
      locale: "en",
      scope: "owner",
      canCreate: true,
      list: async () => ({
        version: 1,
        generation: 1,
        current: { id: "root", parent: "", name: "root", revision: 1 },
        children: [],
        items: [],
      }),
      upload: (
        input: folderModel.FolderCreate,
        f: File,
        _: string,
        signal: AbortSignal,
        controls: FolderUploadControls,
      ) => ownedFoldersUpload(input, f, stamp, signal, controls),
      create: no,
      move: no,
      moveFile: no,
      renameFolder: no,
      renameFile: no,
      download: no,
    });
    t.after(() => {
      panel.app.unmount();
      setExpectedSession("");
    });
    const wait = Promise.withResolvers<void>();
    const entered = Promise.withResolvers<void>();
    const seen: string[] = [];
    t.mock.method(globalThis, "fetch", async (_: string, init: RequestInit) => {
      const { action, offset } = JSON.parse(
        Buffer.from(
          new Headers(init.headers).get("X-Happy-Folder-Resume")!,
          "base64url",
        ).toString(),
      );
      seen.push(action);
      const reply = (n: number) =>
        Response.json(
          { id: "7".repeat(32), offset: n, size: file.size },
          { status: action === "start" ? 201 : 200 },
        );
      if (action === "start") return reply(0);
      if (action === "chunk" && offset === 0) return reply(524288);
      if (action === "chunk" && mode === "finish") return reply(file.size);
      if (action === "cancel") {
        if (mode === "lost") throw new TypeError("lost cancel");
        return reply(file.size);
      }
      entered.resolve();
      await wait.promise;
      if (action === "finish") throw new TypeError("lost finish");
      return reply(file.size);
    });
    const node = (id: string) =>
      host.nodes().find((n) => n.props.id === "owned-folder-" + id);
    await click(host.id("owned-folders-toggle"));
    node("upload-input")!.props.onChange({
      target: { files: [file], value: "" },
    });
    await flush();
    const uploading = click(node("upload")!);
    await entered.promise;
    panel.props.canCreate = false;
    await flush();
    try {
      assert.equal(
        node("upload-progress")?.props.value,
        mode === "finish" ? file.size : 524288,
      );
      assert.equal(node("upload-progress")?.props.max, file.size);
      if (mode === "finish") assert.equal(node("cancel-upload"), undefined);
      else {
        const button = node("cancel-upload")!;
        await click(button);
        assert.equal(node("cancel-upload"), undefined);
        assert.deepEqual(seen, ["start", "chunk", "chunk"]);
        if (mode === "scope") {
          panel.props.scope = "other";
          await flush();
        }
      }
    } finally {
      wait.resolve();
      await uploading;
    }
    assert.deepEqual(seen, [
      "start",
      "chunk",
      "chunk",
      ...(mode === "scope" ? [] : [mode === "finish" ? "finish" : "cancel"]),
    ]);
    assert.equal(node("upload-progress"), undefined);
    panel.props.canCreate = true;
    await flush();
    const copy = folderCopy.ownedFileCopy.en;
    if (mode === "scope") assert.equal(node("upload-input"), undefined);
    else {
      assert.ok(
        host
          .nodes()
          .some(
            (n) =>
              n.text ===
              (mode === "ack" ? copy.uploadReleased : copy.uploadUnknown),
          ),
      );
      assert.equal(node("upload-input")!.props.disabled, mode !== "ack");
    }
  });
}

test("ordinary owner uploads can require a rechecked separate file mount, without rebinding any path", async (t) => {
  const session = "a".repeat(64),
    scope = "owner-session";
  const child = {
    id: "d-" + "1".repeat(32),
    parent: "root",
    name: "Media",
    revision: 1,
  };
  const file = new File(["ok"], "sample.txt");
  const item = {
    id: "f-" + "2".repeat(32),
    revision: 1,
    name: file.name,
    sha256: "a".repeat(64),
    bytes: file.size,
    trashed: false,
  };
  const host = harness(
    async () => assert.fail("no generic requests"),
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
  const writes: string[] = [];
  let refusal = "";
  let dispatchedFailure = false;
  let marked = false,
    reads = 0;
  let wait = false,
    release!: () => void;
  const fetch = t.mock.method(
    globalThis,
    "fetch",
    async (url: string, req: RequestInit) => {
      assert.equal(req.method, "GET");
      assert.equal(new Headers(req.headers).get("X-Happy-Session"), session);
      const root = url.endsWith("=root");
      assert.equal(
        url,
        "/api/files/folders?parent=" + (root ? "root" : child.id),
      );
      if (!root) reads++;
      if (refusal === "offline") throw new TypeError("network unavailable");
      if (refusal)
        return new Response(JSON.stringify({ code: refusal }), {
          status: refusal === "files_forbidden" ? 403 : 503,
          headers: { "Content-Type": "application/json" },
        });
      if (wait)
        await new Promise<void>((r) => {
          release = r;
        });
      return new Response(
        JSON.stringify({
          version: 3,
          generation: 3,
          current: root
            ? { id: "root", parent: "", name: "root", revision: 2 }
            : { ...child, revision: writes.length + 1 },
          children: root ? [child] : [],
          items: root || !writes.length ? [] : [item],
          ...(!root && marked ? { mountedMedia: "mounted-media-v1" } : {}),
        }),
        { headers: { "Content-Type": "application/json" } },
      );
    },
  );
  setExpectedSession(session);
  const deny = () => assert.fail("not an upload");
  const panel = host.mount("OwnedFoldersPane.vue", {
    locale: "en",
    scope,
    canCreate: true,
    list: (id: string, who: string, signal: AbortSignal) =>
      ownedFoldersList(id, session, signal),
    upload: async (input: folderModel.FolderCreate, f: File, who: string) => {
      assert.equal(who, scope);
      assert.equal(f, file);
      assert.equal(input.parent, child.id);
      assert.ok(marked);
      if (dispatchedFailure) throw new APIError("files_storage_read_only");
      writes.push(input.parent);
      return item;
    },
    create: deny,
    move: deny,
    moveFile: deny,
    renameFolder: deny,
    renameFile: deny,
    download: deny,
  });
  t.after(() => {
    panel.app.unmount();
    setExpectedSession("");
  });
  const node = (id: string) =>
    host.nodes().find((n) => n.props.id === "owned-folder-" + id);
  const select = async () => {
    node("upload-input")!.props.onChange({
      target: { files: [file], value: "" },
    });
    await flush();
  };
  const refresh = async () =>
    click(
      host
        .nodes()
        .find(
          (n) =>
            n.type === "button" &&
            n.text === folderCopy.ownedFolderCopy.en.refresh,
        )!,
    );
  await click(host.id("owned-folders-toggle"));
  await select();
  assert.equal(node("upload")!.props.disabled, false);
  assert.ok(node("require-mount"));
  await set(node("require-mount")!, true);
  const messages = folderCopy.ownedFileCopy.en;
  assert.equal(node("placement")!.text, messages.mountRoot);
  assert.equal(node("upload-input")!.props.disabled, true);
  await select();
  await click(node("upload")!);
  assert.deepEqual(writes, []);
  assert.equal(fetch.mock.callCount(), 1);
  await click(
    host
      .nodes()
      .find(
        (n) =>
          n.type === "button" && n.children.some((c) => c.text === child.name),
      )!,
  );
  assert.equal(
    node("upload-input")!.props.disabled,
    true,
    "ordinary is unknown, not proof",
  );
  assert.equal(node("placement")!.text, messages.mountUnknown);
  marked = true;
  await refresh();
  assert.equal(node("upload-input")!.props.disabled, false);
  await select();
  marked = false;
  await click(node("upload")!);
  assert.equal(reads, 3);
  assert.deepEqual(writes, []);
  assert.ok(host.nodes().some((n) => n.text?.includes("No file was sent")));
  marked = true;
  await refresh();
  await select();
  await click(node("upload")!);
  assert.deepEqual(writes, [child.id]);
  assert.equal(reads, 6);
  for (const [reason, expected] of [
    ["files_storage_read_only", messages.mountReadOnly],
    ["files_storage_unavailable", messages.mountUnavailable],
    ["files_forbidden", messages.mountUnverified],
    ["offline", messages.mountUnverified],
  ] as const) {
    assert.equal(node("placement")!.text, messages.mountObserved);
    await select();
    refusal = reason;
    await click(node("upload")!);
    assert.ok(
      host.nodes().some((n) => n.text === expected),
      reason,
    );
    assert.deepEqual(writes, [child.id]);
    assert.ok(!node("upload-input"));
    assert.ok(!node("local-setup"));
    refusal = "";
    await refresh();
    assert.equal(node("upload")!.props.disabled, true);
  }
  dispatchedFailure = true;
  await select();
  await click(node("upload")!);
  assert.ok(host.nodes().some((n) => n.text === messages.uploadUnknown));
  assert.ok(!host.nodes().some((n) => n.text === messages.mountReadOnly));
  dispatchedFailure = false;
  await refresh();
  await select();
  wait = true;
  const held = click(node("upload")!);
  await flush();
  panel.props.canCreate = false;
  await flush();
  panel.props.canCreate = true;
  await flush();
  wait = false;
  release();
  await held;
  assert.deepEqual(
    writes,
    [child.id],
    "authorization interrupted during recheck",
  );
  await refresh();
  await select();
  wait = true;
  const pending = click(node("upload")!);
  await flush();
  panel.props.scope = "new-owner";
  await flush();
  release();
  await pending;
  assert.deepEqual(writes, [child.id]);
  assert.ok(!node("upload"));
  wait = false;
  await click(host.id("owned-folders-toggle"));
  assert.equal(
    node("upload-input")!.props.disabled,
    false,
    "old preference is not inherited by another owner",
  );
});

test("all six locales distinguish root, no proof, read-only and unavailable storage", () => {
  const entries = Object.values(folderCopy.ownedFileCopy);
  assert.equal(entries.length, 6);
  assert.match(folderCopy.ownedFileCopy.eo.mountRoot, /muntita datumportilo/);
  for (const copy of entries) {
    const labels = [
      copy.mountRoot,
      copy.mountUnknown,
      copy.mountObserved,
      copy.mountReadOnly,
      copy.mountUnavailable,
      copy.mountUnverified,
    ];
    assert.ok(labels.every((s) => s?.trim()));
    assert.equal(new Set(labels).size, labels.length);
  }
});
