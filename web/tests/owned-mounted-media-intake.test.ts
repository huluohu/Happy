import test from "node:test";
import {
  APIError,
  ownedFoldersList,
  previewMountedMedia,
  setExpectedSession,
} from "../src/api.ts";
import { ownedFolderView } from "../src/owned-folders-model.ts";
import { ownedFolderCopy } from "../src/owned-folders-locales.ts";
import type { FolderCreate } from "../src/owned-folders-model.ts";
import assert from "node:assert/strict";
import { harness, click, flush } from "./auth-static-harness.ts";

const file = { name: "source.wav", size: 17 * 1024 * 1024 };
const folder = {
  id: "d-" + "1".repeat(32),
  parent: "root",
  name: "Audio",
  revision: 2,
};
const id = "c".repeat(32);

test("a placement hold cannot revive a mounted media upload approval", async (t) => {
  for (const phase of [
    "selected",
    "hashing",
    "review",
    "expiry",
    "scope",
    "writing",
    "failed",
  ]) {
    await t.test(phase, async (t) => {
      const calls: string[] = [];
      const wait = Promise.withResolvers<void>();
      let signal: AbortSignal | undefined;
      let expire: (() => void) | undefined;
      const h = harness(
        async () => assert.fail("unexpected network call"),
        undefined,
        {
          globals: {
            setTimeout: (f: () => void) => {
              expire = f;
              return 1;
            },
            clearTimeout: () => {
              expire = undefined;
            },
          },
        },
      );
      const view = h.mount("OwnedMountedMediaIntake.vue", {
        list: () => assert.fail("unexpected comparison"),
        locale: "en",
        scope: "owner-a",
        disabled: false,
        view: {
          current: folder,
          version: 4,
          generation: 6,
          mountedMedia: "mounted-media-v1",
        },
        preview: async (
          upload: unknown,
          _file: unknown,
          scope: string,
          abort: AbortSignal,
        ) => {
          calls.push("preview:" + scope);
          signal = abort;
          if (phase === "hashing") await wait.promise;
          return {
            id,
            requestedAt: { wall: Date.now(), mono: performance.now() },
            destination: folder,
            expires: new Date(Date.now() + 60000).toISOString(),
            proposal: { upload, bytes: file.size, sha256: "e".repeat(64) },
          };
        },
        write: async (
          plan: { id: string },
          _file: unknown,
          scope: string,
          abort: AbortSignal,
          dispatch: { sent: () => void },
        ) => {
          dispatch.sent();
          calls.push("write:" + scope + ":" + plan.id);
          signal = abort;
          await wait.promise;
          if (phase === "failed") throw Error("lost receipt");
          return { name: file.name };
        },
        cancel: async (token: string, scope: string) =>
          calls.push("cancel:" + scope + ":" + token),
        onUploaded: () => calls.push("uploaded"),
        onUncertain: () => calls.push("uncertain"),
      });
      t.after(() => view.app.unmount());
      const has = (key: string) =>
        h.nodes().some((n) => n.props.id === "owned-media-" + key);
      const button = (key: string) => h.id("owned-media-" + key);
      button("file").props.onChange({ target: { files: [file], value: "" } });
      await flush();
      if (phase !== "selected") {
        button("preview").props.onClick();
        await flush();
      }
      const writing = phase === "writing" || phase === "failed";
      const oldClick = has("confirm")
        ? button("confirm").props.onClick
        : undefined;
      if (writing) {
        oldClick!();
        await flush();
      }
      view.props.disabled = true;
      await flush();
      if (phase === "review") {
        assert.equal(button("cancel").props.disabled, true);
        await button("cancel").props.onClick();
        assert.deepEqual(calls, ["preview:owner-a"]);
      }
      if (phase === "scope") view.props.scope = "owner-b";
      view.props.disabled = false;
      await flush();
      wait.resolve();
      await flush();
      if (writing) {
        assert.deepEqual(calls, [
          "preview:owner-a",
          "write:owner-a:" + id,
          phase === "failed" ? "uncertain" : "uploaded",
        ]);
        return;
      }
      if (phase === "hashing") assert.equal(signal?.aborted, true);
      if (oldClick) await oldClick();
      await flush();
      assert.deepEqual(calls, phase === "selected" ? [] : ["preview:owner-a"]);
      assert.equal(has("confirm"), false);
      assert.equal(
        h.nodes().some((n) => n.text === file.name),
        false,
      );
      if (phase === "review") {
        assert.equal(has("cancel"), true);
        await click(button("cancel"));
        assert.deepEqual(calls, ["preview:owner-a", "cancel:owner-a:" + id]);
      }
      if (phase === "expiry") {
        assert.equal(has("cancel"), true);
        expire!();
        await flush();
        assert.deepEqual(calls, ["preview:owner-a"]);
      }
      assert.equal(has("cancel"), false);
      assert.equal(button("preview").props.disabled, true);
    });
  }
});

test("manual refresh compares only a lost mounted upload's original catalog transition", async (t) => {
  for (const mode of [
    "match",
    "closed",
    "closedOwner",
    "closedHold",
    "closedReadOnly",
    "closedDigest",
    "closedRotation",
    "missingInitial",
    "missingRefresh",
    "stop",
    "digest",
    "revision",
    "generation",
    "rename",
    "reuse",
    "replaced",
    "retry",
    "missingMount",
    "readOnly",
    "changedEntry",
    "badStatus",
    "denied",
    "unmarked",
    "owner",
    "hold",
  ]) {
    await t.test(mode, async (t) => {
      const calls: string[] = [];
      const h = harness(
        async () => assert.fail("unexpected network"),
        undefined,
        {
          components: ["./OwnedMountedMediaIntake.vue"],
        },
      );
      const pending = Promise.withResolvers<void>();
      const original = {
        id: "f-" + "2".repeat(32),
        name: "prior.wav",
        revision: 1,
        bytes: file.size,
        sha256: "b".repeat(64),
        trashed: false,
      };
      const added = {
        ...original,
        id: mode === "reuse" ? original.id : "f-" + "3".repeat(32),
        name: file.name,
        sha256: (mode === "digest" || mode === "closedDigest"
          ? "d"
          : "e"
        ).repeat(64),
        revision: mode === "revision" ? 2 : 1,
      };
      const outage = [
        "missingMount",
        "closedReadOnly",
        "readOnly",
        "changedEntry",
        "badStatus",
        "denied",
        "unmarked",
      ].includes(mode);
      const retry = outage || mode === "retry";
      const stamp = "a".repeat(64);
      const fetch = t.mock.method(
        globalThis,
        "fetch",
        async (path: string, init: RequestInit) => {
          assert.equal(path, "/api/files/folders?parent=" + folder.id);
          assert.equal(init.method, "GET");
          assert.equal(new Headers(init.headers).get("X-Happy-Session"), stamp);
          const code =
            mode === "readOnly" || mode === "closedReadOnly"
              ? "files_storage_read_only"
              : mode === "denied"
                ? "files_forbidden"
                : "files_storage_unavailable";
          return Response.json(
            { code },
            { status: mode === "badStatus" || mode === "denied" ? 403 : 503 },
          );
        },
      );
      if (outage) {
        setExpectedSession(stamp);
        t.after(() => setExpectedSession(""));
      }
      let reads = 0;
      const list = async (
        target: string,
        scope: string,
        signal: AbortSignal,
      ) => {
        calls.push("list:" + target + ":" + scope);
        if (target === "root")
          return ownedFolderView(
            {
              current: { id: "root", name: "root", parent: "", revision: 2 },
              children: [folder],
              version: 4,
              generation: 6,
            },
            target,
          );
        reads++;
        if (reads === 2 && mode === "retry") throw new APIError("files_busy");
        if (reads === 2 && outage)
          return ownedFoldersList(target, stamp, signal);
        const changed = reads > 1;
        if (changed && mode === "unmarked")
          return {
            observation: "9".repeat(64),
            ...ownedFolderView(
              {
                current: { ...folder, revision: 3 },
                children: [],
                version: 5,
                generation: 8,
                items: [],
              },
              target,
            ),
          };
        const result = ownedFolderView(
          {
            current: changed
              ? {
                  ...folder,
                  revision: 3,
                  name: mode === "rename" ? "Other" : folder.name,
                }
              : folder,
            children: [],
            version: changed ? 5 : 4,
            generation: changed ? (mode === "generation" ? 9 : 8) : 6,
            mountedMedia: "mounted-media-v1",
            items: changed
              ? mode === "reuse"
                ? [added]
                : mode === "replaced"
                  ? [{ ...original, id: "f-" + "4".repeat(32) }, added]
                  : [
                      mode === "changedEntry"
                        ? { ...original, revision: 2, sha256: "4".repeat(64) }
                        : original,
                      added,
                    ]
              : [original],
          },
          target,
        );
        if (changed ? mode !== "missingRefresh" : mode !== "missingInitial")
          result.observation = (
            changed && mode === "closedRotation" ? "8" : "9"
          ).repeat(64);
        return result;
      };
      const noWrite = () => assert.fail("unexpected extra mutation");
      const view = h.mount("OwnedFoldersPane.vue", {
        locale: "en",
        scope: "owner-a",
        canCreate: true,
        trashReadback: "available",
        list,
        create: noWrite,
        move: noWrite,
        moveFile: noWrite,
        renameFile: noWrite,
        renameFolder: noWrite,
        upload: noWrite,
        download: noWrite,
        mediaIntake: {
          preview: async (upload: unknown) => {
            calls.push("preview");
            return {
              id,
              requestedAt: { wall: Date.now(), mono: performance.now() },
              destination: folder,
              expires: new Date(Date.now() + 60000).toISOString(),
              proposal: { upload, bytes: file.size, sha256: "e".repeat(64) },
            };
          },
          write: async (
            _plan: unknown,
            _body: unknown,
            _scope: string,
            _signal: AbortSignal,
            dispatch: { dispatched: () => void },
          ) => {
            dispatch.dispatched();
            calls.push("write");
            await pending.promise;
            throw Error("reply unavailable");
          },
          cancel: noWrite,
        },
      });
      t.after(() => view.app.unmount());
      const observed = () =>
        h.nodes().find((n) => n.props.id === "owned-media-readback");
      const refresh = () =>
        click(
          h
            .nodes()
            .find((n) => n.type === "button" && n.text === "Refresh folder")!,
        );
      await click(h.id("owned-folders-toggle"));
      await click(
        h.nodes().find((n) => n.type === "bdi" && n.text === folder.name)!
          .parent!,
      );
      h.id("owned-media-file").props.onChange({
        target: { files: [file], value: "" },
      });
      await flush();
      await click(h.id("owned-media-preview"));
      const submit = h.id("owned-media-confirm").props.onClick();
      view.props.canCreate = false;
      if (mode === "hold") view.props.trashReadback = "held";
      await flush();
      if (mode === "stop") await click(h.id("owned-media-stop"));
      pending.resolve();
      await submit;
      view.props.canCreate = true;
      view.props.trashReadback = "available";
      await flush();
      assert.deepEqual(calls, [
        "list:root:owner-a",
        "list:" + folder.id + ":owner-a",
        "preview",
        "write",
      ]);
      assert.ok(!observed());
      if (mode === "owner") {
        view.props.scope = "owner-b";
        await flush();
        assert.ok(!observed());
        assert.equal(
          h.nodes().some((n) => n.text === file.name),
          false,
        );
        return;
      }
      const reopen = async () => {
        const count = calls.length;
        await click(h.id("owned-folders-toggle"));
        assert.equal(calls.length, count);
        assert.ok(!observed());
        if (mode === "closedOwner") view.props.scope = "owner-b";
        if (mode === "closedHold") view.props.trashReadback = "held";
        await flush();
        view.props.trashReadback = "available";
        await flush();
        await click(h.id("owned-folders-toggle"));
        assert.equal(calls.length, count + 1);
      };
      if (mode.startsWith("closed") && !retry) await reopen();
      else await refresh();
      if (mode === "closedOwner" || mode === "closedHold") {
        assert.deepEqual(calls.slice(4), [
          "list:root:" + (mode === "closedOwner" ? "owner-b" : "owner-a"),
        ]);
        assert.ok(!observed());
        return;
      }
      if (retry) {
        assert.equal(fetch.mock.callCount(), outage ? 1 : 0);
        assert.equal(calls.filter((c) => c === "write").length, 1);
        assert.ok(
          !h.nodes().some((n) => n.props.id === "owned-folder-new-library"),
        );
        assert.ok(!observed());
        if (mode === "closedReadOnly") await reopen();
        else await refresh();
      }
      if (
        [
          "hold",
          "denied",
          "badStatus",
          "closedRotation",
          "missingInitial",
          "missingRefresh",
        ].includes(mode)
      )
        assert.ok(!observed());
      else {
        const matched = [
          "match",
          "closed",
          "closedReadOnly",
          "retry",
          "stop",
          "missingMount",
          "readOnly",
        ].includes(mode);
        assert.equal(
          observed()?.props["data-result"],
          matched ? "matches" : "different",
        );
        assert.match(
          h
            .nodes()
            .map((n) => n.text ?? "")
            .join(" "),
          /original upload is still unconfirmed/,
        );
      }
      assert.equal(fetch.mock.callCount(), outage ? 1 : 0);
      assert.deepEqual(
        calls.slice(4),
        Array(retry ? 2 : 1).fill("list:" + folder.id + ":owner-a"),
      );
    });
  }
});

test("mounted review deadline uses elapsed request time even if the tab timer has not run", async (t) => {
  for (const mode of [
    "wall",
    "monotonic",
    "slow-response",
    "clock-skew",
    "live",
  ]) {
    await t.test(mode, async (t) => {
      let wall = Date.parse("2026-12-14T09:00:00Z"),
        mono = 123;
      let delay = 0;
      const calls: string[] = [];
      const h = harness(
        async () => assert.fail("unexpected network"),
        undefined,
        {
          globals: {
            Date: class extends Date {
              static now() {
                return wall;
              }
            },
            performance: { now: () => mono },
            setTimeout: (_fn: () => void, ms: number) => {
              delay = ms;
              return 1;
            },
            clearTimeout: () => {
              delay = 0;
            },
          },
        },
      );
      const view = h.mount("OwnedMountedMediaIntake.vue", {
        list: () => assert.fail("unexpected comparison"),
        locale: "en",
        scope: "owner-a",
        disabled: false,
        view: {
          current: folder,
          version: 4,
          generation: 6,
          mountedMedia: "mounted-media-v1",
        },
        preview: async (upload: unknown) => {
          calls.push("preview");
          // Hash time does not consume an unissued review.
          wall += 90_000;
          mono += 90_000;
          const requestedAt = { wall, mono };
          const expires = new Date(
            wall + (mode === "clock-skew" ? -3_600_000 : 75_000),
          ).toISOString();
          mono += mode === "slow-response" ? 75_000 : 5_000;
          return {
            id,
            requestedAt,
            destination: folder,
            expires,
            proposal: { upload, bytes: file.size, sha256: "e".repeat(64) },
          };
        },
        write: async (
          _plan: unknown,
          _body: unknown,
          _scope: string,
          _signal: AbortSignal,
          dispatch: { sent: () => void },
        ) => {
          dispatch.sent();
          calls.push("write");
          return { name: file.name };
        },
        cancel: async () => calls.push("cancel"),
        onUploaded: () => calls.push("uploaded"),
        onUncertain: () => calls.push("uncertain"),
      });
      t.after(() => view.app.unmount());
      const has = (key: string) =>
        h.nodes().some((n) => n.props.id === "owned-media-" + key);
      h.id("owned-media-file").props.onChange({
        target: { files: [file], value: "" },
      });
      await flush();
      await click(h.id("owned-media-preview"));
      if (mode !== "slow-response") {
        const confirm = h.id("owned-media-confirm").props.onClick;
        wall += mode === "wall" ? 75_000 : -1_000;
        mono += mode === "monotonic" ? 70_000 : 69_999;
        const originalDelay = delay;
        await confirm();
        await confirm();
        await flush();
        assert.deepEqual(
          calls,
          mode === "live" || mode === "clock-skew"
            ? ["preview", "write", "uploaded"]
            : ["preview"],
        );
        assert.equal(originalDelay, 70_000);
      }
      if (mode !== "live" && mode !== "clock-skew") {
        assert.deepEqual(calls, ["preview"]);
        assert.ok(
          h
            .nodes()
            .some((n) => n.text === "Review expired. Choose the file again."),
        );
      }
      assert.ok(!has("confirm") && !has("cancel"));
      assert.equal(h.id("owned-media-preview").props.disabled, true);
      assert.equal(delay, 0);
    });
  }
});

test("a withdrawn unsent upload cannot extend or release another review", async (t) => {
  let elapsed = 0;
  let token = id;
  const releases: string[] = [];
  const host = harness(
    async () => assert.fail("unexpected request"),
    undefined,
    {
      globals: {
        performance: { now: () => elapsed },
        Date: class extends Date {
          static now() {
            return 1000;
          }
        },
      },
    },
  );
  const mounted = host.mount("OwnedMountedMediaIntake.vue", {
    list: () => assert.fail("unexpected comparison"),
    locale: "en",
    scope: "owner-a",
    disabled: false,
    view: {
      current: folder,
      version: 4,
      generation: 6,
      mountedMedia: "mounted-media-v1",
    },
    preview: async (upload: unknown) => ({
      id: token,
      requestedAt: { wall: 1000, mono: elapsed },
      destination: folder,
      proposal: { upload, bytes: file.size, sha256: "e".repeat(64) },
    }),
    write: async (
      _plan: unknown,
      _body: unknown,
      _scope: string,
      _signal: AbortSignal,
      dispatch: { current: () => boolean },
    ) => {
      assert.ok(dispatch.current());
      elapsed += 70_000;
      throw Error("never sent");
    },
    cancel: async (ref: string) => releases.push(ref),
    onUncertain: () => releases.push("unexpected unknown"),
    onUploaded: () => releases.push("unexpected success"),
  });
  t.after(() => mounted.app.unmount());
  async function stage() {
    host
      .id("owned-media-file")
      .props.onChange({ target: { files: [file], value: "" } });
    await flush();
    await click(host.id("owned-media-preview"));
    await click(host.id("owned-media-confirm"));
    return host.id("owned-media-cancel").props.onClick;
  }
  const prior = await stage();
  elapsed += 5_000;
  await prior();
  await flush();
  assert.deepEqual(releases, []);
  assert.ok(!host.nodes().some((n) => n.props.id === "owned-media-cancel"));
  token = "d".repeat(32);
  const current = await stage();
  await prior();
  assert.deepEqual(releases, []);
  await current();
  assert.deepEqual(releases, [token]);
});

test("a refused mounted preview or comparison withdraws the stale folder until an explicit read", async (t) => {
  const selected = new File([new Uint8Array(file.size)], file.name);
  const stamp = "a".repeat(64);
  for (const action of ["preview", "compare"]) {
    for (const mode of [
      "readOnly",
      "unavailable",
      "wrongStatus",
      "codeOnly",
      "late",
    ]) {
      await t.test(action + ":" + mode, async (sub) => {
        const h = harness(async () => assert.fail(), undefined, {
          components: ["./OwnedMountedMediaIntake.vue"],
          api: { APIError },
        });
        setExpectedSession(stamp);
        const code =
          mode === "unavailable"
            ? "files_storage_unavailable"
            : "files_storage_read_only";
        const entered = Promise.withResolvers<void>();
        const release = Promise.withResolvers<void>();
        const routes: string[] = [];
        sub.mock.method(
          globalThis,
          "fetch",
          async (path: string, init: RequestInit) => {
            routes.push(init.method + " " + path);
            entered.resolve();
            if (mode === "late") await release.promise;
            if (mode === "codeOnly") throw { code };
            const body = JSON.stringify({ code });
            return new Response(body, {
              status: mode === "wrongStatus" ? 409 : 503,
              headers: {
                "Content-Type": "application/json",
                "Content-Length": String(body.length),
              },
            });
          },
        );
        const reads: string[] = [];
        let writes = 0;
        const noWrite = () => {
          writes++;
          throw Error("unexpected write");
        };
        const panel = h.mount("OwnedFoldersPane.vue", {
          locale: "en",
          scope: "owner",
          canCreate: true,
          list: async (target: string, _scope: string, signal: AbortSignal) => {
            reads.push(target);
            if (action === "compare" && reads.length === 3)
              return ownedFoldersList(target, stamp, signal);
            return {
              observation: "9".repeat(64),
              version: 4,
              generation: 6,
              items: [],
              ...(target === "root"
                ? {
                    current: {
                      id: "root",
                      parent: "",
                      name: "root",
                      revision: 2,
                    },
                    children: [folder],
                  }
                : {
                    current: folder,
                    children: [],
                    mountedMedia: "mounted-media-v1",
                  }),
            };
          },
          create: noWrite,
          move: noWrite,
          moveFile: noWrite,
          renameFile: noWrite,
          renameFolder: noWrite,
          upload: noWrite,
          download: noWrite,
          mediaIntake: {
            preview: (
              input: FolderCreate,
              f: File,
              _scope: string,
              signal: AbortSignal,
            ) => previewMountedMedia(input, f, stamp, signal),
            write: noWrite,
            cancel: noWrite,
          },
        });
        sub.after(() => {
          panel.app.unmount();
          setExpectedSession("");
        });
        const has = (name: string) =>
          h.nodes().some((n) => n.props.id === name);
        const button = (title: string) =>
          h.nodes().find((n) => n.type === "button" && n.text === title)!;
        await click(h.id("owned-folders-toggle"));
        await click(
          h.nodes().find((n) => n.type === "bdi" && n.text === folder.name)!
            .parent!,
        );
        h.id("owned-media-file").props.onChange({
          target: { files: [selected], value: "" },
        });
        await flush();
        const pending = click(h.id("owned-media-" + action));
        if (mode === "late") {
          await Promise.race([entered.promise, pending]);
          await click(button(ownedFolderCopy.en.refresh));
          release.resolve();
        }
        await pending;
        assert.deepEqual(routes, [
          action === "compare"
            ? "GET /api/files/folders?parent=" + folder.id
            : "POST /api/files/folders/media-intake/preview",
        ]);
        const refused = mode === "readOnly" || mode === "unavailable";
        assert.equal(
          has("owned-folder-form"),
          !refused,
          "no stale mutation controls",
        );
        assert.equal(has("owned-media-file"), !refused);
        assert.equal(has("owned-folder-new-library"), false);
        assert.equal(has("owned-media-confirm"), false);
        const message =
          mode === "unavailable"
            ? ownedFolderCopy.en.storageUnavailable
            : ownedFolderCopy.en.storageReadOnly;
        assert.equal(
          h.nodes().some((n) => n.text === message),
          refused,
        );
        if (refused) {
          const count = reads.length;
          await click(button(ownedFolderCopy.en.refresh));
          assert.equal(reads.length, count + 1);
          assert.equal(reads.at(-1), folder.id);
          assert.ok(has("owned-folder-form"));
          assert.equal(h.id("owned-media-preview").props.disabled, true);
        }
        assert.equal(writes, 0);
        assert.equal(routes.length, 1);
      });
    }
  }
});
