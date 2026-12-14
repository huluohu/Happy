import assert from "node:assert/strict";
import test from "node:test";
import type { FolderUploadControls } from "../src/api.ts";
import { ownedFileCopy } from "../src/owned-folders-locales.ts";
import { click, flush, harness, set } from "./auth-static-harness.ts";

for (const change of [
  "before",
  "after",
  "missing",
  "unmounted",
  "same",
  "legacy",
]) {
  test("ordinary resume library check: " + change, async (t) => {
    const deny = () => assert.fail("unexpected request");
    const host = harness(deny);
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
    let reads = 0;
    const uploads: boolean[] = [];
    const panel = host.mount("OwnedFoldersPane.vue", {
      locale: "en",
      scope: "owner",
      canCreate: true,
      list: async (id: string) => {
        const root = id === "root";
        if (!root) reads++;
        const changed =
          (change === "before" && reads >= 2) ||
          (change === "after" && reads === 3);
        const saved = uploads.length > 0;
        return {
          version: saved ? 2 : 1,
          generation: saved ? 2 : 1,
          observation:
            change === "legacy" || (change === "missing" && reads === 2)
              ? undefined
              : (changed ? "b" : "a").repeat(64),
          mountedMedia:
            root || (change === "unmounted" && saved)
              ? undefined
              : "mounted-media-v1",
          current: root
            ? { id, parent: "", name: "root", revision: 1 }
            : { ...child, revision: saved ? 2 : 1 },
          children: root ? [child] : [],
          items: saved ? [item] : [],
        };
      },
      upload: async (
        _input: unknown,
        _file: File,
        _scope: string,
        _signal: AbortSignal,
        controls: FolderUploadControls,
      ) => {
        uploads.push(!!controls.continueInterrupted);
        return item;
      },
      create: deny,
      move: deny,
      moveFile: deny,
      renameFile: deny,
      renameFolder: deny,
      download: deny,
    });
    t.after(() => panel.app.unmount());
    await click(host.id("owned-folders-toggle"));
    await set(host.id("owned-folder-require-mount"), true);
    await click(
      host
        .nodes()
        .find(
          (n) =>
            n.type === "button" &&
            n.children.some((c) => c.text === child.name),
        )!,
    );
    host.id("owned-folder-upload-input").props.onChange({
      target: { files: [file], value: "" },
    });
    await flush();
    await click(host.id("owned-folder-continue"));
    const rejected = change === "before" || change === "missing";
    assert.deepEqual(uploads, rejected ? [] : [true]);
    assert.equal(reads, rejected ? 2 : 3);
    const copy = ownedFileCopy.en;
    const expected = rejected
      ? copy.mountUnverified
      : change === "same" || change === "legacy"
        ? copy.uploaded
        : copy.uploadUnknown;
    assert.ok(
      host.nodes().some((n) => n.text === expected),
      expected,
    );
  });
}
