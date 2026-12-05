import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import {
  createFolderMoveController,
  folderMoveHTTPProof,
} from "../src/file-browser-folder-move-transport.ts";
import type { FolderMoveEvent } from "../src/file-browser-folder-move-model.ts";

const proposal = {
  folder: "d-" + "1".repeat(32),
  source: "d-" + "2".repeat(32),
  destination: "root",
  folderRevision: 1,
  sourceRevision: 2,
  destinationRevision: 3,
  generation: 12,
};
const actor = {
  scope: { session: "a".repeat(64), owner: "o", identityVersion: 1 },
  candidates: [proposal],
};
const now = Date.parse("2026-11-22T10:00:00Z");
const response = (letter: string) => ({
  ...proposal,
  planId: "p-" + letter.repeat(32),
  reviewDigest: letter.repeat(64),
  expiresAt: "2026-11-22T10:00:30.123456789Z",
});
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
const confirm = (ticket: symbol): FolderMoveEvent => ({
  type: "confirm",
  ticket,
  acknowledge: true,
  now,
});

test("only exact rendered approval sends one bounded canonical execute", async (t) => {
  t.after(() => setExpectedSession(""));
  setExpectedSession(actor.scope.session);
  const replies = [
    json(response("a")),
    json(response("b")),
    json({
      receiptId: "r-" + "c".repeat(32),
      status: "committed",
      generation: 14,
    }),
  ];
  const requests: [string, string][] = [];
  t.mock.method(
    globalThis,
    "fetch",
    async (path: string, init: RequestInit) => {
      requests.push([path, String(init.body)]);
      assert.equal(init.method, "POST");
      assert.equal(init.credentials, "same-origin");
      assert.equal(init.redirect, "error");
      assert.deepEqual(init.headers, {
        "X-Happy-Session": actor.scope.session,
        "X-Happy-File-Protocol": "3",
        "Content-Type": "application/json",
      });
      return replies.shift()!;
    },
  );
  const m = createFolderMoveController(folderMoveHTTPProof, () => now);
  m.setAuthority(actor);
  const intent = { type: "preview", proposal } as const;
  await m.intent(intent);
  if (m.state.status !== "review")
    throw new Error("expected first actual review");
  const a = m.state.ticket;
  await m.intent(intent);
  if (m.state.status !== "review")
    throw new Error("expected second actual review");
  const b = m.state.ticket;
  await m.intent(confirm(a));
  assert.equal(requests.length, 2);
  await Promise.all([m.intent(confirm(b)), m.intent(confirm(b))]);
  assert.equal(m.state.status, "committed");
  assert.deepEqual(requests, [
    ["/api/files/folders/move/preview", JSON.stringify(proposal)],
    ["/api/files/folders/move/preview", JSON.stringify(proposal)],
    [
      "/api/files/folders/move/execute",
      JSON.stringify({
        planId: response("b").planId,
        reviewDigest: response("b").reviewDigest,
        acknowledge: true,
      }),
    ],
  ]);
});

test("preview refusal hides; execute refusal, malformed response and post-dispatch revoke cannot replay", async (t) => {
  t.after(() => setExpectedSession(""));
  setExpectedSession(actor.scope.session);
  const records: string[] = [];
  let execute: () => Promise<Response> = async () =>
    json({ private: "private" }, 403);
  let preview: () => Promise<Response> = async () =>
    json({ private: "private" }, 403);
  t.mock.method(globalThis, "fetch", async (path: string) => {
    records.push(path);
    return path.endsWith("/execute") ? execute() : preview();
  });
  const denied = createFolderMoveController(folderMoveHTTPProof, () => now);
  denied.setAuthority(actor);
  await denied.intent({ type: "preview", proposal });
  assert.equal(denied.state.status, "hidden");
  denied.setAuthority(actor);
  await denied.intent({ type: "preview", proposal });
  assert.equal(records.length, 1);

  preview = async () => json(response("a"));
  for (const mode of ["403", "malformed", "revoked", "network"] as const) {
    const controller = createFolderMoveController(
      folderMoveHTTPProof,
      () => now,
    );
    controller.setAuthority(actor);
    await controller.intent({ type: "preview", proposal });
    if (controller.state.status !== "review")
      throw new Error("expected live review");
    const ticket = controller.state.ticket;
    let resolve: ((value: Response) => void) | undefined;
    execute = () =>
      mode === "revoked"
        ? new Promise((r) => {
            resolve = r;
          })
        : mode === "network"
          ? Promise.reject(new Error("private network failure"))
          : mode === "403"
            ? Promise.resolve(json({ private: "private" }, 403))
            : Promise.resolve(
                json({
                  receiptId: "r-" + "c".repeat(32),
                  status: "committed",
                  generation: 13,
                }),
              );
    const op = controller.intent(confirm(ticket));
    if (mode === "revoked") {
      await new Promise((r) => setImmediate(r));
      assert.ok(resolve);
      controller.setAuthority(null);
      resolve(
        json({
          receiptId: "r-" + "c".repeat(32),
          status: "committed",
          generation: 14,
        }),
      );
    }
    await op;
    controller.setAuthority(actor);
    assert.equal(controller.state.status, "unknown");
    const count = records.length;
    await controller.intent(confirm(ticket));
    await controller.intent({ type: "preview", proposal });
    assert.equal(records.length, count);
  }
});

test("isolated ApprovalReview wiring dispatches only its explicit native-proof intents", async (t) => {
  t.after(() => setExpectedSession(""));
  setExpectedSession(actor.scope.session);
  const [{ flush, harness }, { folderMoveCopy }, { validFileName }] =
    await Promise.all([
      import("./auth-static-harness.ts"),
      import("../src/file-browser-folder-move-locales.ts"),
      import("../src/file-browser-model.ts"),
    ]);
  const host = harness(
    async () => {
      throw new Error("no pane transport");
    },
    undefined,
    {
      imports: {
        "./file-browser-folder-move-locales.ts": { folderMoveCopy },
        "./file-browser-model.ts": { validFileName },
      },
    },
  );
  const paths: string[] = [];
  t.mock.method(globalThis, "fetch", async (path: string) => {
    paths.push(path);
    return path.endsWith("/preview")
      ? json(response("a"))
      : json({
          receiptId: "r-" + "c".repeat(32),
          status: "committed",
          generation: 14,
        });
  });
  const state = createFolderMoveController(
    folderMoveHTTPProof,
    () => now,
    (value) => {
      mounted.props.state = value;
    },
  );
  const mounted = host.mount("FileBrowserFolderMovePane.vue", {
    state: state.state,
    locale: "en",
    now: () => now,
    choices: [
      {
        proposal,
        folder: "Folder",
        source: "Source",
        destination: "Destination",
      },
    ],
    onIntent: state.intent,
  });
  t.after(() => mounted.app.unmount());
  state.setAuthority(actor);
  await flush();
  assert.deepEqual(paths, []);
  assert.equal(
    host.nodes().some((node) => node.type === "form"),
    false,
  );
  const click = (label: string) => {
    const button = host
      .nodes()
      .find((node) => node.type === "button" && node.text === label);
    assert.ok(button);
    button.props.onClick();
  };
  click(folderMoveCopy.en.choose);
  await flush();
  assert.deepEqual(paths, ["/api/files/folders/move/preview"]);
  click(folderMoveCopy.en.confirm);
  await flush();
  assert.deepEqual(paths, [
    "/api/files/folders/move/preview",
    "/api/files/folders/move/execute",
  ]);
  assert.equal(state.state.status, "committed");
});

test("the outer realm waits on the real shared auth lock and fails closed without Web Locks", async (t) => {
  const navigator = globalThis.navigator;
  const locks = navigator.locks;
  assert.equal(
    typeof locks?.request,
    "function",
    "pinned Node must supply native Web Locks",
  );
  const original = Object.getOwnPropertyDescriptor(navigator, "locks");
  const restore = () => {
    if (original) Object.defineProperty(navigator, "locks", original);
    else Reflect.deleteProperty(navigator, "locks");
  };
  t.after(() => {
    restore();
    setExpectedSession("");
  });
  setExpectedSession(actor.scope.session);
  const fetch = t.mock.method(globalThis, "fetch", async () =>
    json(response("a")),
  );

  const name = "happy-auth-transition-v1";
  const { promise: held, resolve: onHeld } = Promise.withResolvers<void>();
  const { promise: release, resolve: unlock } = Promise.withResolvers<void>();
  const holder = locks.request(name, async () => {
    onHeld();
    await release;
  });
  const m = createFolderMoveController(folderMoveHTTPProof, () => now);
  let queued: Promise<void> | undefined;
  try {
    await held;
    m.setAuthority(actor);
    queued = m.intent({ type: "preview", proposal });
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(
      (await locks.query()).pending?.some((entry) => entry.name === name),
      true,
    );
    assert.equal(m.state.status, "previewing");
    assert.equal(fetch.mock.callCount(), 0);
  } finally {
    unlock();
    await holder;
    await queued;
  }
  assert.equal(m.state.status, "review");
  assert.equal(fetch.mock.callCount(), 1);

  const offlineLock = createFolderMoveController(
    folderMoveHTTPProof,
    () => now,
  );
  offlineLock.setAuthority(actor);
  Object.defineProperty(navigator, "locks", {
    value: undefined,
    configurable: true,
  });
  try {
    await offlineLock.intent({ type: "preview", proposal });
    assert.equal(offlineLock.state.status, "invalid");
    assert.equal(fetch.mock.callCount(), 1);
  } finally {
    restore();
  }
  assert.equal(navigator.locks, locks);
});
