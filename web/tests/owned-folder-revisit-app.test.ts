import test from "node:test";
import assert from "node:assert/strict";
import { harness, click, flush } from "./auth-static-harness.ts";
import * as fileModel from "../src/file-browser-model.ts";
import * as folderModel from "../src/owned-folders-model.ts";
import * as folderCopy from "../src/owned-folders-locales.ts";
import * as mediaCopy from "../src/owned-mounted-media-locales.ts";
import * as artifact from "../src/download-artifact.ts";

test("a disconnected known library must not be offered enrollment after revisiting Files", async (t) => {
  let reads = 0;
  let online = false;
  let authority = {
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
      api: {
        async ownedFoldersList(id: string) {
          assert.equal(id, "root");
          reads++;
          if (!online)
            throw Object.assign(new Error(), {
              code: "files_storage_unavailable",
            });
          return {
            current: { id, name: "root", parent: "", revision: 1 },
            version: 1,
            generation: 1,
            items: [],
            children: [],
            mountedMedia: "mounted-media-v1",
          };
        },
      },
    },
  );
  const view = h.mount("App.vue");
  t.after(() => view.app.unmount());
  await flush();
  const present = (id: string) =>
    h.nodes().some((node) => node.props.id === id);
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
    authority = { ...authority, ...changed };
    await view.exposed.value.testState.refresh();
    await flush();
    await visit(false);
    assert.ok(present("owned-folder-new-library"));
    assert.equal(present("owned-folder-local-setup-linux"), false);
  }
  assert.equal(reads, 9);
});
