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

for (const mode of ["ack", "lost", "scope", "finish", "lost chunk"] as const) {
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
      if (action === "status") return reply(file.size);
      entered.resolve();
      await wait.promise;
      if (mode === "lost chunk") throw new TypeError("lost chunk");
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
    const clear = node("clear-selection")!;
    assert.ok(clear);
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
      assert.equal(node("clear-selection"), undefined);
      await click(clear);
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
      ...(mode === "lost chunk" ? ["status"] : []),
      ...(mode === "scope" ? [] : [mode === "finish" ? "finish" : "cancel"]),
    ]);
    assert.equal(node("upload-progress"), undefined);
    panel.props.canCreate = true;
    await flush();
    const copy = folderCopy.ownedFileCopy.en;
    const released = mode === "ack" || mode === "lost chunk";
    if (mode === "scope") assert.equal(node("upload-input"), undefined);
    else {
      assert.ok(
        host
          .nodes()
          .some(
            (n) =>
              n.text === (released ? copy.uploadReleased : copy.uploadUnknown),
          ),
      );
      assert.equal(node("upload-input")!.props.disabled, !released);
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

for (const failure of [
  "unreadable",
  "short read",
  "retired owner",
  "lost start",
] as const) {
  test("ordinary upload before first block: " + failure, async (t) => {
    const stamp = "4".repeat(64);
    setExpectedSession(stamp);
    const original = new File(["old"], "report.txt");
    const replacement = new File(["new"], original.name);
    const sha256 = await fileModel.fileSHA256(new TextEncoder().encode("new"));
    const item = {
      id: "f-" + "5".repeat(32),
      revision: 1,
      name: replacement.name,
      bytes: replacement.size,
      sha256,
      trashed: false,
    };
    const entered = Promise.withResolvers<void>(),
      read = Promise.withResolvers<ArrayBuffer>();
    if (failure !== "lost start")
      t.mock.method(original, "arrayBuffer", () => {
        entered.resolve();
        return read.promise;
      });
    const never = () => assert.fail("no other writes");
    const host = harness(never, undefined, {
      imports: {
        "./file-browser-model.ts": fileModel,
        "./owned-folders-model.ts": folderModel,
        "./owned-folders-locales.ts": folderCopy,
        "./owned-mounted-media-locales.ts": mediaCopy,
        "./download-artifact.ts": artifact,
      },
    });
    const trace: string[] = [];
    let published = false;
    t.mock.method(
      globalThis,
      "fetch",
      async (url: string, init: RequestInit) => {
        assert.equal(url, "/api/files/folders/upload-resume");
        const headers = new Headers(init.headers);
        assert.equal(headers.get("X-Happy-Session"), stamp);
        const request = JSON.parse(
          Buffer.from(
            headers.get("X-Happy-Folder-Resume")!,
            "base64url",
          ).toString(),
        );
        trace.push(request.action);
        if (failure === "lost start")
          throw new DOMException("unavailable", "NotReadableError");
        if (request.action === "start") {
          assert.equal(request.upload.parent, "root");
          assert.equal(request.sha256, sha256);
        } else if (request.action === "chunk") {
          assert.equal(await (init.body as Blob).text(), "new");
        } else if (request.action === "finish") published = true;
        else assert.fail("unexpected action");
        return Response.json(
          {
            id: "7".repeat(32),
            offset: request.action === "start" ? 0 : item.bytes,
            size: item.bytes,
            ...(published ? { item } : {}),
          },
          { status: request.action === "chunk" ? 200 : 201 },
        );
      },
    );
    const panel = host.mount("OwnedFoldersPane.vue", {
      scope: "owner",
      locale: "en",
      canCreate: true,
      list: async (id: string) => {
        trace.push("list " + id);
        return folderModel.ownedFolderView(
          {
            version: published ? 2 : 1,
            generation: published ? 3 : 1,
            current: {
              id: "root",
              parent: "",
              name: "root",
              revision: published ? 2 : 1,
            },
            children: [],
            items: published ? [item] : [],
          },
          id,
        );
      },
      upload: (
        meta: folderModel.FolderCreate,
        file: File,
        _scope: string,
        signal: AbortSignal,
        controls: FolderUploadControls,
      ) => ownedFoldersUpload(meta, file, stamp, signal, controls),
      create: never,
      move: never,
      moveFile: never,
      renameFolder: never,
      renameFile: never,
      download: never,
    });
    t.after(() => {
      panel.app.unmount();
      setExpectedSession("");
    });
    const pick = async (file: File) => {
      host
        .id("owned-folder-upload-input")
        .props.onChange({ target: { files: [file], value: "" } });
      await flush();
    };
    await click(host.id("owned-folders-toggle"));
    await pick(original);
    const submitting = click(host.id("owned-folder-upload"));
    if (failure !== "lost start") {
      await entered.promise;
      if (failure === "retired owner") {
        panel.props.scope = "other";
        await flush();
        await click(host.id("owned-folders-toggle"));
      }
      if (failure === "short read") read.resolve(new ArrayBuffer(1));
      else read.reject(new DOMException("unavailable", "NotReadableError"));
    }
    await submitting;
    await flush();
    const status = () =>
      host.nodes().find((n) => n.props.role === "status")?.text;
    const copy = folderCopy.ownedFileCopy.en;
    if (failure === "lost start") {
      assert.deepEqual(trace, ["list root", "start"]);
      assert.equal(status(), copy.uploadUnknown);
      assert.ok(host.id("owned-folder-upload-input").props.disabled);
      return;
    }
    if (failure === "retired owner") {
      assert.deepEqual(trace, ["list root", "list root"]);
      assert.equal(status(), folderCopy.ownedFolderCopy.en.empty);
      return;
    }
    assert.deepEqual(trace, ["list root"]);
    assert.equal(host.id("owned-folder-upload-input").props.disabled, false);
    assert.ok(host.id("owned-folder-upload").props.disabled);
    assert.equal(status(), copy.uploadLocalReadFailed);
    assert.ok(!host.nodes().some((n) => n.text === original.name));
    await pick(replacement);
    assert.deepEqual(trace, ["list root"]);
    await click(host.id("owned-folder-upload"));
    assert.deepEqual(trace, [
      "list root",
      "start",
      "chunk",
      "finish",
      "list root",
    ]);
    assert.equal(status(), copy.uploaded);
  });
}

for (const outcome of [
  "cleared",
  "wrong id",
  "wrong size",
  "advanced",
  "missing",
  "extra keys",
  "wrong status",
  "retired owner",
  "conflict",
  "foreign observation",
] as const) {
  test(
    "automatic cleanup after a twice unreceived block: " + outcome,
    async (t) => {
      const session = "8".repeat(64),
        id = "e".repeat(32),
        block = 512 * 1024;
      const file = new File([new Uint8Array(block + 1)], "ordinary.bin");
      setExpectedSession(session);
      const never = () => assert.fail("no unrelated write or read");
      const host = harness(never, undefined, {
        imports: {
          "./file-browser-model.ts": fileModel,
          "./owned-folders-model.ts": folderModel,
          "./owned-folders-locales.ts": folderCopy,
          "./owned-mounted-media-locales.ts": mediaCopy,
          "./download-artifact.ts": artifact,
        },
      });
      const trace: string[] = [];
      const panel = host.mount("OwnedFoldersPane.vue", {
        locale: "en",
        scope: "owner",
        canCreate: true,
        list: async (parent: string) => {
          trace.push("list " + parent);
          return folderModel.ownedFolderView(
            {
              version: 1,
              generation: 1,
              current: { id: "root", name: "root", revision: 1, parent: "" },
              children: [],
            },
            parent,
          );
        },
        upload: (
          input: folderModel.FolderCreate,
          local: File,
          _scope: string,
          signal: AbortSignal,
          controls: FolderUploadControls,
        ) => ownedFoldersUpload(input, local, session, signal, controls),
        create: never,
        move: never,
        moveFile: never,
        renameFolder: never,
        renameFile: never,
        download: never,
      });
      t.after(() => {
        panel.app.unmount();
        setExpectedSession("");
      });
      let attempts = 0;
      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, init: RequestInit) => {
          assert.equal(url, "/api/files/folders/upload-resume");
          const headers = new Headers(init.headers);
          assert.equal(headers.get("X-Happy-Session"), session);
          const req = JSON.parse(
            Buffer.from(
              headers.get("X-Happy-Folder-Resume")!,
              "base64url",
            ).toString(),
          );
          trace.push(req.action);
          assert.equal(req.id, req.action === "start" ? "" : id);
          const ok = { id, size: file.size, offset: block };
          if (req.action === "start")
            return Response.json({ ...ok, offset: 0 }, { status: 201 });
          if (req.action === "chunk") {
            if (req.offset === 0) return Response.json(ok);
            assert.equal(req.offset, block);
            assert.equal((init.body as Blob).size, 1);
            attempts++;
            if (attempts === 2 && outcome === "conflict")
              return Response.json({ code: "files_conflict" }, { status: 409 });
            throw new TypeError("lost");
          }
          if (req.action === "status")
            return Response.json(
              outcome === "foreign observation" && attempts === 2
                ? { ...ok, offset: 1 }
                : ok,
            );
          assert.equal(req.action, "cancel");
          if (outcome === "retired owner") {
            panel.props.scope = "other";
            await flush();
          }
          if (outcome === "missing") throw new TypeError("lost");
          return Response.json(
            {
              ...ok,
              ...(outcome === "wrong id" ? { id: "b".repeat(32) } : {}),
              ...(outcome === "wrong size" ? { size: block + 2 } : {}),
              ...(outcome === "advanced" ? { offset: file.size } : {}),
              ...(outcome === "extra keys" ? { cleared: true } : {}),
            },
            { status: outcome === "wrong status" ? 201 : 200 },
          );
        },
      );
      await click(host.id("owned-folders-toggle"));
      host
        .id("owned-folder-upload-input")
        .props.onChange({ target: { files: [file], value: "" } });
      await flush();
      await click(host.id("owned-folder-upload"));
      await flush();
      assert.deepEqual(trace, [
        "list root",
        "start",
        "chunk",
        "chunk",
        "status",
        "chunk",
        "status",
        "cancel",
      ]);
      assert.equal(attempts, 2);
      const text = folderCopy.ownedFileCopy.en;
      const shown = (label: string) =>
        host.nodes().some((n) => n.text === label);
      assert.ok(!shown(text.uploaded));
      if (outcome === "retired owner") {
        assert.ok(!shown(text.uploadReleased));
        assert.ok(
          !host.nodes().some((n) => n.props.id === "owned-folder-upload-input"),
        );
        return;
      }
      assert.ok(
        shown(outcome === "cleared" ? text.uploadReleased : text.uploadUnknown),
      );
      assert.equal(
        host.id("owned-folder-upload-input").props.disabled,
        outcome !== "cleared",
      );
      assert.ok(host.id("owned-folder-upload").props.disabled);
    },
  );
}

for (const transition of [
  "enter folder",
  "refresh",
  "new scope",
  "change placement",
  "write hold",
  "remove selection",
]) {
  test(
    "a late mobile file choice cannot replace the current upload: " +
      transition,
    async (t) => {
      const stamp = "c".repeat(64);
      setExpectedSession(stamp);
      const child = {
        id: "d-" + "2".repeat(32),
        parent: "root",
        revision: 1,
        name: "Owned",
      };
      const old = new File(["old"], "photo.bin");
      const fresh = new File(["new"], "photo.bin");
      const sent: string[] = [];
      let item: fileModel.FileItem | undefined;
      const host = harness(async () => assert.fail(), undefined, {
        components: ["./OwnedMountedMediaIntake.vue"],
        imports: {
          "./file-browser-model.ts": fileModel,
          "./owned-folders-model.ts": folderModel,
          "./owned-folders-locales.ts": folderCopy,
          "./owned-mounted-media-locales.ts": mediaCopy,
          "./download-artifact.ts": artifact,
        },
      });
      const no = () => assert.fail();
      const pane = host.mount("OwnedFoldersPane.vue", {
        scope: "owner",
        locale: "en",
        canCreate: true,
        mediaIntake: { preview: no, write: no, cancel: no },
        list: (id: string, _scope: string, signal: AbortSignal) =>
          ownedFoldersList(id, stamp, signal),
        upload: (
          input: folderModel.FolderCreate,
          file: File,
          _scope: string,
          signal: AbortSignal,
          controls: FolderUploadControls,
        ) => ownedFoldersUpload(input, file, stamp, signal, controls),
        create: no,
        move: no,
        moveFile: no,
        renameFile: no,
        renameFolder: no,
        download: no,
      });
      t.after(() => {
        pane.app.unmount();
        setExpectedSession("");
      });
      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, init: RequestInit) => {
          if (init.method === "GET") {
            const root = url.endsWith("=root");
            return Response.json({
              version: item ? 3 : 2,
              generation: item ? 3 : 2,
              current: root
                ? { id: "root", parent: "", name: "root", revision: 2 }
                : { ...child, revision: item ? 2 : 1 },
              children: root ? [child] : [],
              items: !root && item ? [item] : [],
              ...(root ? {} : { mountedMedia: "mounted-media-v1" }),
            });
          }
          assert.equal(url, "/api/files/folders/upload-resume");
          const meta = JSON.parse(
            Buffer.from(
              new Headers(init.headers).get("X-Happy-Folder-Resume")!,
              "base64url",
            ).toString(),
          );
          const result = { id: "7".repeat(32), offset: 3, size: 3 };
          if (meta.action === "start") {
            sent.push("start:" + meta.upload.parent);
            item = {
              id: "f-" + "3".repeat(32),
              name: "photo.bin",
              revision: 1,
              bytes: 3,
              sha256: meta.sha256,
              trashed: false,
            };
            return Response.json({ ...result, offset: 0 }, { status: 201 });
          }
          if (meta.action === "chunk") {
            sent.push("chunk:" + (await (init.body as Blob).text()));
            return Response.json(result);
          }
          sent.push(meta.action);
          return Response.json({ ...result, item }, { status: 201 });
        },
      );
      const enter = () =>
        click(
          host
            .nodes()
            .find(
              (n) =>
                n.type === "button" &&
                n.children.some((c) => c.text === child.name),
            )!,
        );
      const picker = () => host.id("owned-folder-upload-input");
      const choose = async (input: ReturnType<typeof picker>, file: File) => {
        Object.assign(input, { files: [file], value: "local" });
        input.props.onChange({ target: input, currentTarget: input });
        await flush();
        assert.equal(input.value, "");
      };
      await click(host.id("owned-folders-toggle"));
      if (transition !== "enter folder") await enter();
      const prior = picker();
      await choose(prior, old);
      const clear = host.id("owned-folder-clear-selection");
      if (transition === "remove selection") {
        assert.equal(host.id("owned-media-file").props.disabled, true);
        await click(clear);
        assert.equal(host.focused, "owned-folder-upload-input");
        assert.equal(host.id("owned-media-file").props.disabled, false);
        assert.ok(
          !host
            .nodes()
            .some((n) => n.props.id === "owned-folder-clear-selection"),
        );
        await choose(prior, old);
        await click(host.id("owned-folder-upload"));
        assert.deepEqual(sent, []);
      }
      if (transition === "enter folder") await enter();
      if (transition === "refresh")
        await click(
          host
            .nodes()
            .find(
              (n) =>
                n.type === "button" &&
                n.text === folderCopy.ownedFolderCopy.en.refresh,
            )!,
        );
      if (transition === "new scope") {
        pane.props.scope = "other";
        await flush();
        await click(host.id("owned-folders-toggle"));
        await enter();
      }
      if (transition === "change placement") {
        for (const setting of [true, false, true])
          await set(host.id("owned-folder-require-mount"), setting);
      }
      if (transition === "write hold") {
        pane.props.canCreate = false;
        await flush();
        await choose(picker(), old);
        assert.equal(host.id("owned-folder-upload").props.disabled, true);
        await click(host.id("owned-folder-upload"));
        assert.deepEqual(sent, []);
        pane.props.canCreate = true;
        await flush();
      }
      assert.equal(host.id("owned-folder-upload").props.disabled, true);
      await choose(picker(), fresh);
      await click(clear);
      await choose(prior, old);
      assert.deepEqual(sent, []);
      await click(host.id("owned-folder-upload"));
      assert.deepEqual(sent, ["start:" + child.id, "chunk:new", "finish"]);
      assert.notEqual(prior, picker());
      assert.equal(
        item?.sha256,
        await fileModel.fileSHA256(new Uint8Array(await fresh.arrayBuffer())),
      );
    },
  );
}
