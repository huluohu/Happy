import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { runInNewContext } from "node:vm";
import { effectScope, ref, watch } from "vue";
import {
  APIError,
  ownedFoldersUpload,
  setExpectedSession,
} from "../src/api.ts";
import { fileSHA256 } from "../src/file-browser-model.ts";

const stamp = "1".repeat(64);
const id = "2".repeat(32);
const original = new Uint8Array([1, 2, 0, 255]);
const file = new File([original], "fixture.bin");
const folder = {
  parent: "root",
  name: file.name,
  parentRevision: 1,
  version: 1,
  generation: 1,
};
const digest = await fileSHA256(original);

// Run the actual App scope, sync watcher and mutation/operation wrappers with
// Vue refs and the production resume transport. Only the auth queue, workspace
// and remote responses are controlled; this is not an App or a browser mount.
const source = readFileSync(new URL("../src/App.vue", import.meta.url), "utf8");
function section(start: string, end: string) {
  const at = source.indexOf(start),
    until = source.indexOf(end, at);
  assert.ok(at >= 0 && until > at);
  return source.slice(at, until);
}
const appUpload = stripTypeScriptTypes(
  [
    section("function ownedFoldersScope()", "function listOwnedFolders("),
    section("function uploadOwnedFolder(", "const ownedMediaIntake ="),
    section("async function mutateOwnedFolder<", "function fileEvents("),
    "({ownedFoldersScope,uploadOwnedFolder})",
  ].join("\n"),
);

for (const boundary of ["queued", "chunk", "cancel", "finish"] as const) {
  test(
    "App owner upload loses its operation on same-tick tab return: " + boundary,
    async (t) => {
      setExpectedSession(stamp);
      t.after(() => setExpectedSession(""));
      const tab = ref("files"),
        ownedFolderPending = ref<symbol | null>(null);
      const replacement = Symbol();
      const invalidate = () => {
        tab.value = "overview";
        assert.equal(ownedFolderPending.value, null);
        tab.value = "files";
        ownedFolderPending.value = replacement;
      };
      const scope = effectScope();
      t.after(() => scope.stop());
      const app = scope.run(() =>
        runInNewContext(appUpload, {
          ref,
          watch,
          tab,
          ownedFolderPending,
          authenticated: ref(true),
          authMode: ref("local-account"),
          state: ref({
            canManageAccounts: true,
            canWrite: true,
            ownerStamp: "owner",
            identityVersion: 1,
          }),
          sessionViewKey: ref("view"),
          sessionStamp: ref(stamp),
          mutationHeld: ref(false),
          workspace: { ticket: () => 1, accepts: () => true },
          APIError,
          ownedFoldersUpload,
          authenticationTransaction: async (action: () => Promise<unknown>) => {
            if (boundary === "queued") invalidate();
            return action();
          },
        }),
      );
      const actions: string[] = [],
        counts: number[] = [];
      const stop = new AbortController();
      let released = false;
      t.mock.method(
        globalThis,
        "fetch",
        async (_: string, init: RequestInit) => {
          const { action } = JSON.parse(
            Buffer.from(
              new Headers(init.headers).get("X-Happy-Folder-Resume")!,
              "base64url",
            ).toString(),
          );
          actions.push(action);
          if (action === "chunk" && boundary === "cancel") stop.abort();
          if (action === boundary) invalidate();
          return Response.json(
            {
              id,
              size: file.size,
              offset: action === "start" ? 0 : file.size,
              ...(action === "finish" ? { item } : {}),
            },
            { status: action === "start" || action === "finish" ? 201 : 200 },
          );
        },
      );
      const initial = app.ownedFoldersScope();
      await assert.rejects(
        app.uploadOwnedFolder(
          folder,
          file,
          initial,
          new AbortController().signal,
          {
            stop: stop.signal,
            progress: (n: number, final: boolean) => {
              if (!final) counts.push(n);
            },
            released: () => {
              released = true;
            },
          },
        ),
      );
      assert.notEqual(initial, app.ownedFoldersScope());
      assert.deepEqual(
        JSON.parse(initial).slice(0, 4),
        JSON.parse(app.ownedFoldersScope()).slice(0, 4),
      );
      assert.equal(ownedFolderPending.value, replacement);
      assert.deepEqual(
        actions,
        boundary === "queued"
          ? []
          : boundary === "chunk"
            ? ["start", "chunk"]
            : ["start", "chunk", boundary],
      );
      assert.deepEqual(
        counts,
        boundary === "queued"
          ? []
          : boundary === "chunk"
            ? [0]
            : [0, file.size],
      );
      assert.equal(released, false);
    },
  );
}

const appReads = stripTypeScriptTypes(
  section("function ownedFoldersScope()", "function fileEvents(") +
    "\n({ownedFoldersScope,listOwnedFolders,downloadOwnedFolder})",
);

for (const boundary of ["tab", "permission"] as const) {
  for (const operation of ["list", "download"] as const) {
    test(
      "App folder read cannot outlive a same-tick " +
        boundary +
        " change: " +
        operation,
      async (t) => {
        const tab = ref("files");
        const state = ref({
          canManageAccounts: true,
          canWrite: true,
          ownerStamp: "owner",
          identityVersion: 1,
        });
        const cross = () => {
          if (boundary === "tab") {
            tab.value = "overview";
            tab.value = "files";
          } else {
            state.value.canManageAccounts = false;
            state.value.canManageAccounts = true;
          }
        };
        let phase = "queued";
        const calls: string[] = [];
        const record = (name: string, identity: string) => {
          calls.push(name);
          assert.equal(identity, stamp);
          if (phase === "sent") cross();
          return "owned fixture";
        };
        const scope = effectScope();
        t.after(() => scope.stop());
        const app = scope.run(() =>
          runInNewContext(appReads, {
            ref,
            watch,
            tab,
            state,
            APIError,
            ownedFolderPending: ref(null),
            authenticated: ref(true),
            authMode: ref("local-account"),
            sessionViewKey: ref("view"),
            sessionStamp: ref(stamp),
            workspace: { ticket: () => 1, accepts: () => true },
            authenticationTransaction: async (
              action: () => Promise<unknown>,
            ) => {
              if (phase === "queued") cross();
              return action();
            },
            ownedFoldersList: (_: string, identity: string) =>
              record("list", identity),
            ownedFoldersDownload: (
              _: string,
              _item: unknown,
              identity: string,
            ) => record("download", identity),
          }),
        );
        const read = (visit: string) => {
          const signal = new AbortController().signal;
          return operation === "list"
            ? app.listOwnedFolders("root", visit, signal)
            : app.downloadOwnedFolder("root", item, visit, signal);
        };
        const initial = app.ownedFoldersScope();
        await assert.rejects(read(initial), /cancelled/);
        assert.deepEqual(calls, []);
        phase = "sent";
        await assert.rejects(read(app.ownedFoldersScope()), /cancelled/);
        assert.deepEqual(calls, [operation]);
        phase = "current";
        await assert.rejects(read(initial), /cancelled/);
        assert.equal(await read(app.ownedFoldersScope()), "owned fixture");
        assert.deepEqual(calls, [operation, operation]);
      },
    );
  }
}

const item = {
  id: "f-" + "a".repeat(32),
  name: file.name,
  bytes: file.size,
  revision: 1,
  sha256: digest,
  trashed: false,
};

for (const scenario of [
  "missing-chunk",
  "missing-status",
  "lost-final",
  "foreign-offset",
  "cancel",
] as const) {
  test("resumable upload " + scenario, async (t) => {
    setExpectedSession(stamp);
    const nativeFetch = globalThis.fetch;
    t.after(() => {
      globalThis.fetch = nativeFetch;
      setExpectedSession("");
    });
    const signal = new AbortController();
    let offset = 0;
    let attempts = 0;
    let checks = 0;
    const seen: string[] = [];
    globalThis.fetch = async (path, init) => {
      assert.equal(path, "/api/files/folders/upload-resume");
      assert.equal(init?.method, "POST");
      const headers = new Headers(init?.headers);
      assert.equal(headers.get("X-Happy-Session"), stamp);
      const request = JSON.parse(
        Buffer.from(
          headers.get("X-Happy-Folder-Resume")!,
          "base64url",
        ).toString(),
      );
      if (request.action !== "start") assert.equal(request.id, id);
      seen.push(request.action);
      const reply = (status: number, extra = {}) =>
        new Response(
          JSON.stringify({ id, size: file.size, offset, ...extra }),
          { status, headers: { "Content-Type": "application/json" } },
        );
      switch (request.action) {
        case "start":
          return reply(201);
        case "chunk":
          attempts++;
          assert.equal(request.offset, 0);
          assert.deepEqual(
            new Uint8Array(await (init!.body as Blob).arrayBuffer()),
            original,
          );
          if (scenario === "cancel") {
            signal.abort();
            throw new TypeError("lost upload");
          }
          if (
            (scenario === "missing-chunk" ||
              scenario === "missing-status" ||
              scenario === "foreign-offset") &&
            attempts === 1
          )
            throw new TypeError("lost upload");
          offset = file.size;
          return reply(200);
        case "status":
          checks++;
          if (scenario === "missing-status" && checks === 1)
            throw new TypeError("still offline");
          if (scenario === "foreign-offset") return reply(200, { offset: 1 });
          return reply(200);
        case "finish":
          if (scenario === "lost-final")
            throw new TypeError("commit receipt went missing");
          return reply(201, { item });
        case "cancel":
          return reply(200);
        default:
          throw Error("unexpected action");
      }
    };
    const result = ownedFoldersUpload(folder, file, stamp, signal.signal);
    if (scenario === "missing-chunk") {
      assert.deepEqual(await result, item);
      assert.deepEqual(seen, ["start", "chunk", "status", "chunk", "finish"]);
    } else if (scenario === "missing-status") {
      assert.deepEqual(await result, item);
      assert.deepEqual(seen, [
        "start",
        "chunk",
        "status",
        "status",
        "chunk",
        "finish",
      ]);
    } else {
      await assert.rejects(result, /connection_unknown/);
      if (scenario === "cancel") assert.deepEqual(seen, ["start", "chunk"]);
      if (scenario === "foreign-offset")
        assert.deepEqual(seen, ["start", "chunk", "status", "cancel"]);
      if (scenario === "lost-final")
        assert.deepEqual(seen, ["start", "chunk", "finish"]);
    }
  });
}

for (const mode of [
  "stop",
  "lost",
  "foreign",
  "wrong-offset",
  "old",
  "finish",
  "expired",
] as const) {
  test("owner upload acknowledgements: " + mode, async (t) => {
    setExpectedSession(stamp);
    t.after(() => setExpectedSession(""));
    const stop = new AbortController();
    const run = new AbortController();
    const actions: string[] = [];
    const progress: number[] = [];
    const block = 512 * 1024;
    const large = new File([new Uint8Array(block + 1)], file.name);
    let released = false;
    let finishing = false;
    t.mock.method(
      globalThis,
      "fetch",
      async (_: string, options: RequestInit) => {
        const headers = new Headers(options.headers);
        const req = JSON.parse(
          Buffer.from(
            headers.get("X-Happy-Folder-Resume")!,
            "base64url",
          ).toString(),
        );
        const action = req.action;
        actions.push(action);
        assert.equal(headers.get("X-Happy-Session"), stamp);
        assert.equal(req.id, action === "start" ? "" : id);
        const reply = (offset: number, token = id) =>
          Response.json(
            { id: token, offset, size: large.size },
            { status: action === "start" ? 201 : 200 },
          );
        if (action === "start") return reply(0);
        if (action === "chunk") {
          if (mode === "finish")
            return reply(req.offset === 0 ? block : large.size);
          stop.abort();
          if (mode === "expired") run.abort();
          if (mode === "lost" || mode === "old")
            throw new TypeError("lost chunk receipt");
          return reply(block);
        }
        if (action === "status") return reply(mode === "old" ? 0 : block);
        if (action === "finish") {
          stop.abort();
          throw new TypeError("missing final receipt");
        }
        assert.equal(action, "cancel");
        assert.equal(req.offset, 0);
        return reply(
          mode === "old" ? 0 : mode === "wrong-offset" ? 1 : block,
          mode === "foreign" ? "f".repeat(32) : id,
        );
      },
    );
    await assert.rejects(
      ownedFoldersUpload(folder, large, stamp, run.signal, {
        stop: stop.signal,
        progress: (offset, final) => {
          if (final) finishing = true;
          else progress.push(offset);
        },
        released: () => {
          released = true;
        },
      }),
    );
    assert.deepEqual(actions, [
      "start",
      "chunk",
      ...(mode === "finish"
        ? ["chunk", "finish"]
        : mode === "expired"
          ? []
          : mode === "lost" || mode === "old"
            ? ["status", "cancel"]
            : ["cancel"]),
    ]);
    assert.deepEqual(
      progress,
      mode === "finish"
        ? [0, block, large.size]
        : mode === "expired" || mode === "old"
          ? [0]
          : [0, block],
    );
    assert.equal(finishing, mode === "finish");
    assert.equal(
      released,
      mode === "stop" || mode === "lost" || mode === "old",
    );
  });
}
