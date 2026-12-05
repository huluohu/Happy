import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import { createFolderReadController } from "../src/file-browser-folders-transport.ts";
import { folderReadCopy } from "../src/file-browser-folders-locales.ts";
import { flush, harness } from "./auth-static-harness.ts";

// Frozen private handler response shape on owned fixtures. No browser socket.
const fixture =
  '{"protocol":3,"generation":12,"folder":{"id":"d-22222222222222222222222222222222","name":"Moved folder","revision":2},"parent":"d-11111111111111111111111111111111","files":[{"id":"f-33333333333333333333333333333333","name":"owned.txt","revision":1,"bytes":7}]}';
const id = "d-22222222222222222222222222222222";
const scope = {
  protocol: 3,
  authorized: true,
  active: true,
  session: "a".repeat(64),
  owner: "owner",
  identityVersion: 1,
};
function reply(body: string, status = 200) {
  return new Response(body, {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}
test("the isolated pane reads only exact GET detail and clears on refusal/wrong scope", async (t) => {
  const host = harness(
    async () => {
      throw new Error("pane cannot request");
    },
    undefined,
    { imports: { "./file-browser-folders-locales.ts": { folderReadCopy } } },
  );
  const pane = host.mount("FileBrowserFolderReadPane.vue", {
    locale: "en",
    state: { status: "hidden" },
  });
  t.after(() => {
    pane.app.unmount();
    setExpectedSession("");
  });
  const body = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  const controller = createFolderReadController((state) => {
    pane.props.state = state;
  });
  const cases = [
    reply(fixture),
    reply('{"code":"files_storage_unavailable","name":"private-error"}', 503),
    reply(fixture.replace(id, "d-11111111111111111111111111111111")),
    reply('{"code":"files_forbidden","name":"private-error"}', 403),
  ];
  const fetch = t.mock.method(
    globalThis,
    "fetch",
    async (path: string, init: RequestInit) => {
      assert.equal(path, "/api/files/folders?parent=" + id);
      assert.equal(init.method, "GET");
      assert.equal(init.credentials, "same-origin");
      assert.equal(init.redirect, "error");
      assert.equal(init.body, undefined);
      assert.deepEqual(Object.entries(init.headers ?? {}).sort(), [
        ["X-Happy-File-Protocol", "3"],
        ["X-Happy-Session", scope.session],
      ]);
      return cases.shift()!;
    },
  );
  setExpectedSession(scope.session);
  controller.setScope({ ...scope, protocol: 1 });
  await controller.read(id);
  assert.equal(fetch.mock.callCount(), 0);
  controller.setScope(scope);
  await controller.read("root");
  assert.equal(fetch.mock.callCount(), 0);
  await controller.read(id);
  await flush();
  assert.match(body(), /owned.txt/);
  for (const want of ["error", "invalid", "hidden"] as const) {
    await controller.read(id);
    await flush();
    assert.equal(controller.state.status, want);
    assert.doesNotMatch(body(), /owned.txt|private-error/);
  }
  controller.setScope(scope);
  await controller.read(id);
  assert.equal(fetch.mock.callCount(), 4);
});
test("identical requests dedupe and an aborted previous session cannot return or revoke", async (t) => {
  t.after(() => setExpectedSession(""));
  setExpectedSession(scope.session);
  const pending: { signal: AbortSignal; resolve: (r: Response) => void }[] = [];
  const fetch = t.mock.method(
    globalThis,
    "fetch",
    (_url: string, opts: RequestInit) =>
      new Promise<Response>((resolve) => {
        pending.push({ resolve, signal: opts.signal! });
      }),
  );
  const controller = createFolderReadController();
  controller.setScope(scope);
  const first = controller.read(id);
  const duplicate = controller.read(id);
  await flush();
  assert.equal(fetch.mock.callCount(), 1);
  const b = {
    ...scope,
    session: "b".repeat(64),
    owner: "new-owner",
    identityVersion: 2,
  };
  controller.setScope(b);
  assert.equal(pending[0]!.signal.aborted, true);
  setExpectedSession(b.session);
  const current = controller.read(id);
  await flush();
  assert.equal(fetch.mock.callCount(), 2);
  pending[0]!.resolve(reply(fixture));
  await first;
  await duplicate;
  assert.equal(controller.state.status, "loading");
  pending[1]!.resolve(reply(fixture.replace("Moved folder", "Current folder")));
  await current;
  assert.equal(controller.state.status, "ready");
  if (controller.state.status === "ready")
    assert.equal(controller.state.view.folder.name, "Current folder");
});
