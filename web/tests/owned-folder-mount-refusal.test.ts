import assert from "node:assert/strict";
import test from "node:test";
import { APIError, ownedFoldersList, setExpectedSession } from "../src/api.ts";
import * as fileModel from "../src/file-browser-model.ts";
import * as folderModel from "../src/owned-folders-model.ts";
import * as folderCopy from "../src/owned-folders-locales.ts";
import * as mediaCopy from "../src/owned-mounted-media-locales.ts";
import * as artifact from "../src/download-artifact.ts";
import { click, flush, harness, set } from "./auth-static-harness.ts";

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
  const byId = (id: string) => host.nodes().find((n) => n.props.id === id);
  const fresh = () => byId("owned-folder-new-library");
  const choose = (id: string) => click(byId(id)!);
  const linux = "owned-folder-local-setup-linux";
  const profile = "owned-folder-linux-profile";
  assert.match(visible(), /previously had .* or .* unsure.*do not enroll/i);
  assert.doesNotMatch(
    visible(),
    /folders-enroll/,
    "known library must be reconnected, never set up again",
  );
  assert.equal(fresh(), undefined);
  await click(button(folderCopy.ownedFolderCopy.en.close));
  await click(button(folderCopy.ownedFolderCopy.en.open));
  assert.equal(
    fresh(),
    undefined,
    "same scope retains evidence through close/open",
  );
  assert.equal(network.mock.callCount(), 4);
  mount.props.scope = "new-instance";
  await flush();
  await click(button(folderCopy.ownedFolderCopy.en.open));
  assert.ok(fresh());
  assert.doesNotMatch(
    visible(),
    /folders-enroll/,
    "unavailable is not proof of first use",
  );
  const oldFresh = fresh()!.props.onClick;
  await choose("owned-folder-new-library");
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
  const regular = command(linux);
  const optIn =
    regular + " --media-profile=mounted-media-v1 --registration-receipt=sha256";
  const showProfile = byId(profile)!.props.onClick;
  await choose(profile);
  assert.equal(command(linux), optIn);
  assert.equal(host.nodes().filter((n) => n.props.id === linux).length, 1);
  assert.doesNotMatch(
    command("owned-folder-local-setup-openwrt"),
    /registration-receipt/,
  );
  assert.match(visible(), /different file systems/i);
  assert.match(visible(), /registrationSHA256/);
  for (const [locale, copy] of Object.entries(folderCopy.ownedFolderCopy)) {
    mount.props.locale = locale;
    await flush();
    assert.ok(visible().includes(copy.localSetupTitle), locale);
    assert.ok(visible().includes(copy.localSetupRecover), locale);
    assert.ok(visible().includes(copy.localSetupFirst), locale);
    assert.ok(visible().includes(copy.localSetupReview), locale);
    assert.ok(visible().includes(copy.localSetupOpenWrt), locale);
    assert.ok(visible().includes(copy.localSetupOtherLinux), locale);
    assert.ok(visible().includes(copy.localSetupReceipt), locale);
    assert.equal(command(linux), optIn);
  }
  mount.props.locale = "en";
  await flush();
  await choose(profile);
  assert.equal(command(linux), regular);
  await choose(profile);
  mount.props.canCreate = false;
  await flush();
  assert.equal(fresh(), undefined);
  assert.equal(byId(linux), undefined);
  mount.props.canCreate = true;
  await flush();
  assert.ok(fresh());
  await oldFresh();
  await showProfile();
  await flush();
  assert.equal(byId(linux), undefined);
  assert.equal(
    network.mock.callCount(),
    5,
    "guidance does not start enrollment",
  );
  await choose("owned-folder-new-library");
  await choose(profile);
  await click(button(folderCopy.ownedFolderCopy.en.refresh));
  assert.ok(fresh());
  assert.equal(
    byId(linux),
    undefined,
    "refresh requires a new explicit choice",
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
  assert.equal(network.mock.callCount(), 8);
  assert.equal(
    host.nodes().some((n) => n.type === "form" || n.type === "input"),
    false,
  );
});

test("a verified read-only enrolled location suppresses first-use commands after disconnection", async (t) => {
  for (const scenario of [
    "verified",
    "wrong-status",
    "code-only",
    "message-only",
    "late",
  ] as const) {
    await t.test(scenario, async (sub) => {
      const session = "7".repeat(64);
      setExpectedSession(session);
      let first = true;
      let release: (() => void) | undefined;
      const reports: string[] = [];
      const fetchCalls = sub.mock.method(
        globalThis,
        "fetch",
        async (path: string, init: RequestInit) => {
          assert.equal(path, "/api/files/folders?parent=root");
          assert.equal(init.method, "GET");
          const code = first
            ? "files_storage_read_only"
            : "files_storage_unavailable";
          const status = first && scenario === "wrong-status" ? 409 : 503;
          first = false;
          if (scenario === "late" && code === "files_storage_read_only") {
            await new Promise<void>((resolve) => {
              release = resolve;
            });
          }
          return new Response(JSON.stringify({ code }), {
            status,
            headers: { "Content-Type": "application/json" },
          });
        },
      );
      const host = harness(
        async () => {
          throw Error("unexpected generic API call");
        },
        undefined,
        {
          api: { APIError },
          imports: {
            "./file-browser-model.ts": fileModel,
            "./owned-folders-model.ts": folderModel,
            "./owned-folders-locales.ts": folderCopy,
            "./owned-mounted-media-locales.ts": mediaCopy,
            "./download-artifact.ts": artifact,
          },
        },
      );
      const noWrite = () => {
        throw Error("unexpected write");
      };
      const mount = host.mount("OwnedFoldersPane.vue", {
        locale: "en",
        scope: "owner-visit-1",
        canCreate: true,
        librarySeen: false,
        onLibrarySeen: (scope: string) => reports.push(scope),
        create: noWrite,
        move: noWrite,
        moveFile: noWrite,
        renameFolder: noWrite,
        renameFile: noWrite,
        upload: noWrite,
        download: noWrite,
        list: (id: string, _scope: string, signal: AbortSignal) => {
          if (
            first &&
            (scenario === "message-only" || scenario === "code-only")
          ) {
            first = false;
            return Promise.reject(
              scenario === "message-only"
                ? new Error("files_storage_read_only")
                : { code: "files_storage_read_only" },
            );
          }
          return ownedFoldersList(id, session, signal);
        },
      });
      sub.after(() => {
        mount.app.unmount();
        setExpectedSession("");
      });
      const { open, refresh, close, storageUnavailable } =
        folderCopy.ownedFolderCopy.en;
      const button = (name: string) => {
        const candidate = host
          .nodes()
          .find((n) => n.type === "button" && n.text === name);
        assert.ok(candidate, name);
        return candidate;
      };
      const initial = click(button(open));
      if (scenario === "late") {
        await flush();
        assert.ok(release);
        mount.props.scope = "replacement-owner-visit";
        await flush();
        release();
        await initial;
        await click(button(open));
      } else {
        await initial;
        await click(button(refresh));
      }
      assert.ok(
        host
          .nodes()
          .some(
            (n) => n.props.role === "status" && n.text === storageUnavailable,
          ),
      );
      const firstUse = () =>
        host.nodes().find((n) => n.props.id === "owned-folder-new-library");
      const verified = scenario === "verified";
      assert.equal(
        !!firstUse(),
        !verified,
        "only original scoped evidence rules out first use",
      );
      assert.deepEqual(reports, verified ? ["owner-visit-1"] : []);
      assert.ok(
        !host
          .nodes()
          .some((n) => n.props.id === "owned-folder-local-setup-linux"),
      );
      if (verified) {
        await click(button(close));
        // Simulate App preserving only the existing boolean across its visit key.
        mount.props.librarySeen = reports.includes("owner-visit-1");
        mount.props.scope = "owner-visit-2";
        await flush();
        await click(button(open));
        assert.equal(firstUse(), undefined);
        assert.ok(
          !host
            .nodes()
            .some((n) => n.props.id === "owned-folder-local-setup-linux"),
        );
      }
      assert.equal(
        fetchCalls.mock.callCount(),
        verified
          ? 3
          : scenario === "message-only" || scenario === "code-only"
            ? 1
            : 2,
      );
    });
  }
});

test("a folder draft only returns after mount refusal if the original enrollment and folder are re-read", async (t) => {
  for (const mode of [
    "healthy",
    "same",
    "changed",
    "unmarked",
    "folder revised",
  ]) {
    await t.test(mode, async (sub) => {
      const host = harness(
        async () => assert.fail("unexpected transport"),
        undefined,
        { api: { APIError } },
      );
      const session = "d".repeat(64);
      setExpectedSession(session);
      let outage = false,
        checkingRecovery = false;
      const network = sub.mock.method(
        globalThis,
        "fetch",
        async (url: string, init: RequestInit) => {
          assert.equal(url, "/api/files/folders?parent=root");
          assert.equal(init.method, "GET");
          if (outage)
            return Response.json(
              {
                code:
                  mode === "changed"
                    ? "files_storage_read_only"
                    : "files_storage_unavailable",
              },
              { status: 503 },
            );
          const headers = new Headers();
          if (!(checkingRecovery && mode === "unmarked"))
            headers.set(
              "X-Happy-Folder-Observation",
              (checkingRecovery && mode === "changed" ? "b" : "a").repeat(64),
            );
          return Response.json(
            {
              version: 2,
              generation: 2,
              current: {
                id: "root",
                parent: "",
                name: "root",
                revision: checkingRecovery && mode === "folder revised" ? 2 : 1,
              },
              children: [],
              items: [],
            },
            { headers },
          );
        },
      );
      const noWrite = () =>
        assert.fail("reading the reconnected library never writes");
      const panel = host.mount("OwnedFoldersPane.vue", {
        locale: "en",
        scope: "same-owner",
        canCreate: true,
        list: (id: string, _scope: string, signal: AbortSignal) =>
          ownedFoldersList(id, session, signal),
        create: noWrite,
        move: noWrite,
        moveFile: noWrite,
        renameFile: noWrite,
        renameFolder: noWrite,
        upload: noWrite,
        download: noWrite,
      });
      sub.after(() => {
        panel.app.unmount();
        setExpectedSession("");
      });
      const present = (id: string) =>
        host.nodes().some((n) => n.props.id === id);
      const refresh = () =>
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
      await set(host.id("owned-folder-name"), "Original draft");
      if (mode !== "healthy") {
        outage = true;
        await refresh();
        assert.equal(present("owned-folder-form"), false);
        assert.equal(present("owned-folder-new-library"), false);
        outage = false;
        checkingRecovery = true;
      }
      await refresh();
      assert.ok(present("owned-folder-form"));
      assert.equal(
        host.id("owned-folder-name").value,
        ["healthy", "same"].includes(mode) ? "Original draft" : "",
      );
      assert.equal(network.mock.callCount(), mode === "healthy" ? 2 : 3);
    });
  }
});
