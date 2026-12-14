import test, { type TestContext } from "node:test";
import assert from "node:assert/strict";
import { harness, click, flush, set } from "./auth-static-harness.ts";
import {
  ownedFoldersList,
  ownedFoldersCreate,
  setExpectedSession,
} from "../src/api.ts";
import * as fileModel from "../src/file-browser-model.ts";
import * as folderModel from "../src/owned-folders-model.ts";
import * as folderCopy from "../src/owned-folders-locales.ts";
import * as mediaCopy from "../src/owned-mounted-media-locales.ts";
import * as artifact from "../src/download-artifact.ts";

function reply(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}
const root = { id: "root", name: "root", parent: "", revision: 1 };

async function mountFolders(t: TestContext) {
  const authority = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    identityVersion: 1,
  };
  const h = harness(
    async (path) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state")
        return {
          ...authority,
          version: 1,
          appliedVersion: 1,
          canWrite: true,
          canManageAccounts: true,
          writeBlocked: false,
          services: [],
          snapshots: [],
          jobs: [],
          audit: [],
          runtime: {},
        };
      return {};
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
      components: ["./OwnedFoldersPane.vue"],
      routes: ["files"],
      expose: ["refresh"],
      api: { ownedFoldersList, ownedFoldersCreate, setExpectedSession },
    },
  );
  const view = h.mount("App.vue");
  t.after(() => {
    view.app.unmount();
    setExpectedSession("");
  });
  await flush();
  const present = (id: string) =>
    h.nodes().some((node) => node.props.id === id);
  return { h, view, authority, present };
}

test("a disconnected known library must not be offered enrollment after revisiting Files", async (t) => {
  let reads = 0,
    online = false;
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    assert.equal(url, "/api/files/folders?parent=root");
    assert.equal(init.method, "GET");
    reads++;
    return online
      ? reply({
          current: root,
          version: 1,
          generation: 1,
          items: [],
          children: [],
        })
      : reply({ code: "files_storage_unavailable" }, 503);
  });
  const { h, view, authority, present } = await mountFolders(t);
  const visit = async (available: boolean) => {
    online = available;
    await click(h.id("nav-files"));
    await click(h.id("owned-folders-toggle"));
  };
  await visit(false);
  await click(h.id("owned-folder-new-library"));
  assert.ok(present("owned-folder-local-setup-openwrt"));
  assert.ok(present("owned-folder-local-setup-linux"));
  await click(h.id("nav-settings"));
  await visit(true);
  assert.ok(present("owned-folder-form"));
  await click(h.id("nav-settings"));
  await view.exposed.value.testState.refresh();
  await flush();
  await visit(false);
  assert.equal(reads, 3);
  assert.ok(present("owned-folder-local-setup"));
  assert.equal(present("owned-folder-new-library"), false);
  for (const changed of [
    { identityVersion: 2 },
    { sessionStamp: "c".repeat(64) },
    { ownerStamp: "d".repeat(64), sessionStamp: "e".repeat(64) },
  ]) {
    await click(h.id("nav-settings"));
    await visit(true);
    assert.ok(present("owned-folder-form"));
    await click(h.id("nav-settings"));
    Object.assign(authority, changed);
    await view.exposed.value.testState.refresh();
    await flush();
    await visit(false);
    assert.ok(present("owned-folder-new-library"));
    assert.equal(present("owned-folder-local-setup-linux"), false);
  }
  assert.equal(reads, 9);
});

test("return to the parent after a newly created folder becomes busy on refresh", async (t) => {
  const child = {
    id: "d-" + "2".repeat(32),
    parent: "root",
    name: "Album",
    revision: 1,
  };
  const calls: string[] = [];
  let busy = false;
  const base = "/api/files/folders";
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    calls.push(init.method + " " + url);
    assert.equal(
      new Headers(init.headers).get("X-Happy-Session"),
      "a".repeat(64),
    );
    if (url === base + "/create") {
      assert.deepEqual(JSON.parse(String(init.body)), {
        parent: "root",
        parentRevision: 1,
        name: child.name,
        version: 1,
        generation: 1,
      });
      return reply(child, 201);
    }
    if (url === base + "?parent=root") {
      const version = calls.length === 1 ? 1 : 2;
      return reply({
        current: { ...root, revision: version },
        version,
        generation: version,
        children: version === 1 ? [] : [child],
      });
    }
    assert.equal(url, base + "?parent=" + child.id);
    return busy
      ? reply({ code: "files_busy" }, 429)
      : reply({
          current: child,
          version: 2,
          generation: 2,
          children: [],
          mountedMedia: "mounted-media-v1",
        });
  });
  const { h, present } = await mountFolders(t);
  const visit = async () => {
    await click(h.id("nav-files"));
    await click(h.id("owned-folders-toggle"));
  };
  await visit();
  await set(h.id("owned-folder-name"), child.name);
  await h.id("owned-folder-form").props.onSubmit({ preventDefault() {} });
  await flush();
  const album = () =>
    h
      .nodes()
      .find(
        (n) =>
          n.type === "button" && n.children.some((c) => c.text === child.name),
      );
  assert.ok(album());
  await click(h.id("nav-settings"));
  await visit();
  await click(album()!);
  assert.ok(present("owned-folder-form"));
  busy = true;
  const refresh = h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        n.text === folderCopy.ownedFolderCopy["zh-Hans"].refresh,
    );
  assert.ok(refresh);
  await click(refresh);
  assert.equal(calls.length, 8);
  assert.ok(present("owned-folder-return-parent"));
  await click(h.id("owned-folder-return-parent"));
  assert.ok(album());
  const list = "GET " + base + "?parent=";
  assert.deepEqual(calls, [
    list + "root",
    "POST " + base + "/create",
    list + "root",
    list + "root",
    ...Array(4).fill(list + child.id),
    list + "root",
  ]);
});

for (const condition of [
  "missing",
  "parent",
  "revision",
  "name",
  "changed-profile",
  "same-profile",
  "version",
  "generation",
  "permission",
  "offline",
  "root",
  "owner",
]) {
  test("refresh fallback: " + condition, async (t) => {
    const child = {
      id: "d-" + "2".repeat(32),
      parent: "root",
      name: "Album",
      revision: 1,
    };
    let failed = false;
    const calls: string[] = [];
    t.mock.method(
      globalThis,
      "fetch",
      async (url: string, init: RequestInit) => {
        calls.push(init.method + " " + url);
        if (failed) {
          if (condition === "permission")
            return reply({ code: "files_forbidden" }, 403);
          if (condition === "offline")
            return reply({ code: "files_storage_unavailable" }, 503);
          return reply({ code: "files_not_found" }, 404);
        }
        if (url.endsWith("=root"))
          return reply({
            current: { ...root, revision: 2 },
            version: 3,
            generation: 3,
            children: [child],
          });
        return reply({
          current: {
            ...child,
            ...(condition === "parent"
              ? { parent: "d-" + "3".repeat(32) }
              : {}),
            name: condition === "name" ? "Different" : child.name,
            revision: condition === "revision" ? 2 : 1,
          },
          version: condition === "version" ? 2 : 3,
          generation: condition === "generation" ? 4 : 3,
          children: [],
          ...(condition === "changed-profile" && calls.length === 3
            ? {}
            : { mountedMedia: "mounted-media-v1" }),
        });
      },
    );
    const { h, present, view, authority } = await mountFolders(t);
    await click(h.id("nav-files"));
    await click(h.id("owned-folders-toggle"));
    if (condition !== "root")
      await click(
        h
          .nodes()
          .find(
            (n) =>
              n.type === "button" &&
              n.children.some((c) => c.text === child.name),
          )!,
      );
    assert.ok(present("owned-folder-form"));
    const refresh = () =>
      click(
        h
          .nodes()
          .find(
            (n) =>
              n.type === "button" &&
              n.text === folderCopy.ownedFolderCopy["zh-Hans"].refresh,
          )!,
      );
    const repeated =
      condition === "changed-profile" || condition === "same-profile";
    if (repeated) await refresh();
    failed = true;
    await refresh();
    assert.equal(present("owned-folder-form"), false);
    assert.equal(
      present("owned-folder-return-parent"),
      condition === "missing" ||
        condition === "owner" ||
        condition === "same-profile",
    );
    assert.equal(calls.length, condition === "root" ? 2 : repeated ? 4 : 3);
    if (condition === "owner") {
      const back = h.id("owned-folder-return-parent");
      authority.sessionStamp = "e".repeat(64);
      authority.ownerStamp = "d".repeat(64);
      await view.exposed.value.testState.refresh();
      await flush();
      assert.equal(present("owned-folder-return-parent"), false);
      await click(back);
      assert.equal(calls.length, 3);
    }
  });
}
