import assert from "node:assert/strict";
import test from "node:test";
import { ownedFoldersList, setExpectedSession } from "../src/api.ts";
import * as fileModel from "../src/file-browser-model.ts";
import * as folderModel from "../src/owned-folders-model.ts";
import * as folderCopy from "../src/owned-folders-locales.ts";
import * as mediaCopy from "../src/owned-mounted-media-locales.ts";
import * as artifact from "../src/download-artifact.ts";
import { click, flush, harness, set } from "./auth-static-harness.ts";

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
