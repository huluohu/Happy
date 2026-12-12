import assert from "node:assert/strict";
import test from "node:test";
import { ownedFoldersList, setExpectedSession } from "../src/api.ts";
import * as fileModel from "../src/file-browser-model.ts";
import * as folderModel from "../src/owned-folders-model.ts";
import * as folderCopy from "../src/owned-folders-locales.ts";
import * as mediaCopy from "../src/owned-mounted-media-locales.ts";
import * as artifact from "../src/download-artifact.ts";
import { click, flush, harness } from "./auth-static-harness.ts";

test("owner folder library distinguishes mount refusals and does not retry or show write controls", async (t) => {
  const session = "1".repeat(64);
  const host = harness(
    async () => {
      throw new Error("unexpected generic API call");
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
  let problem: string | null = null;
  let releaseReadOnly: (() => void) | undefined;
  const network = t.mock.method(
    globalThis,
    "fetch",
    async (path: string, init: RequestInit) => {
      assert.equal(path, "/api/files/folders?parent=root");
      assert.equal(init.method, "GET");
      if (problem === null) {
        return new Response(
          JSON.stringify({
            version: 2,
            generation: 2,
            current: { id: "root", parent: "", name: "root", revision: 2 },
            children: [
              {
                id: "d-" + "2".repeat(32),
                parent: "root",
                name: "Previously owned files",
                revision: 1,
              },
            ],
            items: [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (problem === "files_storage_read_only") {
        await new Promise<void>((resolve) => {
          releaseReadOnly = resolve;
        });
      }
      return new Response(JSON.stringify({ code: problem }), {
        status: 503,
        headers: { "Content-Type": "application/json" },
      });
    },
  );
  setExpectedSession(session);
  const mustNotRun = () => {
    throw new Error("unavailable library dispatched a file action");
  };
  const mount = host.mount("OwnedFoldersPane.vue", {
    locale: "en",
    canCreate: true,
    scope: "fixture-scope",
    create: mustNotRun,
    move: mustNotRun,
    moveFile: mustNotRun,
    renameFolder: mustNotRun,
    renameFile: mustNotRun,
    upload: mustNotRun,
    download: mustNotRun,
    list: (id: string, _scope: string, signal: AbortSignal) =>
      ownedFoldersList(id, session, signal),
  });
  t.after(() => {
    mount.app.unmount();
    setExpectedSession("");
  });
  const button = (name: string) => {
    const candidate = host
      .nodes()
      .find((n) => n.type === "button" && n.text === name);
    assert.ok(candidate, name);
    return candidate;
  };
  const status = () =>
    host.nodes().find((n) => n.props.role === "status")?.text;
  const guide = () =>
    host.nodes().find((n) => n.props.id === "owned-folder-local-setup");
  assert.equal(guide(), undefined);
  await click(button(folderCopy.ownedFolderCopy.en.open));
  assert.ok(host.nodes().some((n) => n.text === "Previously owned files"));
  assert.ok(host.nodes().some((n) => n.props.id === "owned-folder-form"));
  problem = "files_storage_read_only";
  const refresh = click(button(folderCopy.ownedFolderCopy.en.refresh));
  await flush();
  assert.ok(releaseReadOnly, "refresh reached the storage response");
  try {
    assert.equal(
      host.nodes().some((n) => n.text === "Previously owned files"),
      false,
    );
    assert.equal(
      host.nodes().some((n) => n.props.id === "owned-folder-form"),
      false,
    );
  } finally {
    releaseReadOnly();
    await refresh;
  }
  assert.equal(
    host.nodes().some((n) => n.text === "Previously owned files"),
    false,
  );
  assert.equal(
    host.nodes().some((n) => n.props.id === "owned-folder-form"),
    false,
  );
  assert.equal(status(), folderCopy.ownedFolderCopy.en.storageReadOnly);
  assert.match(
    status() ?? "",
    /configured folder location.*identity was not verified/i,
  );
  assert.equal(network.mock.callCount(), 2);
  assert.equal(guide(), undefined, "readonly does not suggest enrollment");
  problem = "files_storage_unavailable";
  await click(button(folderCopy.ownedFolderCopy.en.refresh));
  assert.equal(status(), folderCopy.ownedFolderCopy.en.storageUnavailable);
  assert.equal(network.mock.callCount(), 3);
  assert.equal(
    guide()?.type,
    "details",
    "unavailable storage has a guarded local handoff",
  );
  const visible = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  assert.match(visible(), /only if .* never .* enrolled/i);
  assert.match(visible(), /previously had .* or .* unsure.*do not enroll/i);
  assert.match(
    visible(),
    /happy folders-enroll --data APP_DATA --owner-input OWNER_INPUT --media-root USER_FILES_MOUNT/i,
  );
  const command = (id: string) => {
    const element = host.nodes().find((n) => n.props.id === id);
    assert.equal(element?.type, "code");
    return (element.text ?? "").replace(/\s+/g, " ").trim();
  };
  assert.equal(
    command("owned-folder-local-setup-openwrt"),
    "start-stop-daemon -S -c happy:happy -x /usr/sbin/happy -- folders-enroll --data=/mnt/happy-data/state --owner-input=OWNER_INPUT --media-root=/mnt/happy-user-files --media-profile=mounted-media-v1",
  );
  assert.equal(
    command("owned-folder-local-setup-linux"),
    "happy folders-enroll --data APP_DATA --owner-input OWNER_INPUT --media-root USER_FILES_MOUNT",
  );
  assert.match(
    folderCopy.ownedFolderCopy.en.localSetupOpenWrt,
    /approved UUIDs.*without importing.*cannot be upgraded in place/i,
  );
  for (const [locale, copy] of Object.entries(folderCopy.ownedFolderCopy)) {
    mount.props.locale = locale;
    await flush();
    assert.ok(visible().includes(copy.localSetupTitle), locale);
    assert.ok(visible().includes(copy.localSetupRecover), locale);
    assert.ok(visible().includes(copy.localSetupFirst), locale);
    assert.ok(visible().includes(copy.localSetupReview), locale);
    assert.ok(visible().includes(copy.localSetupOpenWrt), locale);
    assert.ok(visible().includes(copy.localSetupOtherLinux), locale);
  }
  mount.props.locale = "en";
  await flush();
  assert.equal(
    network.mock.callCount(),
    3,
    "guidance does not start enrollment",
  );
  problem = "files_invalid";
  await click(button(folderCopy.ownedFolderCopy.en.refresh));
  assert.equal(
    guide(),
    undefined,
    "an invalid reply does not suggest enrollment",
  );
  problem = "files_storage_unavailable";
  await click(button(folderCopy.ownedFolderCopy.en.refresh));
  assert.ok(guide());
  mount.props.scope = "other-session";
  await flush();
  assert.equal(
    guide(),
    undefined,
    "a session change withdraws the prior guide",
  );
  assert.equal(network.mock.callCount(), 5);
  assert.equal(
    host.nodes().some((n) => n.type === "form" || n.type === "input"),
    false,
  );
});
