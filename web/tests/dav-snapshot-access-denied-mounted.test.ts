import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";

import { setExpectedSession } from "../src/api.ts";
import * as writeAPI from "../src/files-dav-write-api.ts";
import * as davAPI from "../src/files-dav-api.ts";

test("known WebDAV listing is withdrawn when folder ZIP credentials are refused", async (t) => {
  const source = "dav-" + "a".repeat(32);
  const session = "d".repeat(64);
  const name = "上次可见的报告.pdf";
  const json = JSON.stringify([{ name, directory: false, etag: '"v1"' }]);
  const network = t.mock.method(
    globalThis,
    "fetch",
    async (path: string, init: RequestInit) => {
      const headers = new Headers(init.headers);
      assert.equal(headers.get("X-Happy-Session"), session);
      if (path === "/api/files/dav-source") {
        assert.equal(init.method, "GET");
        return new Response(json, {
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(new TextEncoder().encode(json).length),
            "X-Happy-DAV-Source": source,
          },
        });
      }
      assert.equal(path, "/api/files/dav-source/snapshot");
      assert.equal(init.method, "POST");
      assert.equal(headers.get("X-Happy-DAV-Source"), source);
      assert.deepEqual(JSON.parse(String(init.body)), {});
      return new Response(
        JSON.stringify({ code: "dav_source_access_denied" }),
        { status: 424 },
      );
    },
  );
  setExpectedSession(session);
  let handoffs = 0;
  const host = harness(
    async () => {
      throw Error("unexpected transport");
    },
    undefined,
    {
      imports: { "./files-dav-api": davAPI },
      globals: {
        URL: {
          createObjectURL() {
            handoffs++;
            return "blob:unexpected";
          },
        },
      },
    },
  );
  const mounted = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    locale: "zh-Hans",
    authorized: true,
    session,
  });
  t.after(() => {
    mounted.app.unmount();
    setExpectedSession("");
  });
  const control = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  const refresh = control("dav-files-refresh");
  assert.ok(refresh);
  await refresh.props.onClick();
  await flush();
  assert.ok(host.nodes().some((n) => n.text?.includes(name)));
  const save = control("dav-folder-export");
  assert.ok(save);
  assert.ok(control("dav-tree-export"));
  await save.props.onClick();
  await flush();
  assert.ok(
    host
      .nodes()
      .some((n) => n.props.role === "alert" && n.text?.includes("核对凭据")),
  );
  assert.equal(
    host.nodes().some((n) => n.text?.includes(name)),
    false,
  );
  assert.equal(control("dav-folder-export"), undefined);
  assert.equal(control("dav-tree-export"), undefined);
  assert.equal(handoffs, 0);
  assert.equal(network.mock.callCount(), 2);

  // Updating the authorized source can recover on an explicit refresh.
  const refreshAfterDenial = control("dav-files-refresh");
  assert.ok(refreshAfterDenial && !refreshAfterDenial.props.disabled);
  await refreshAfterDenial.props.onClick();
  await flush();
  assert.ok(host.nodes().some((n) => n.text?.includes(name)));
  assert.ok(control("dav-folder-export"));
  assert.equal(handoffs, 0);
  assert.equal(network.mock.callCount(), 3);
});

test("WebDAV definitive denial withdraws the listing and unsubmitted write reviews", async (t) => {
  const session = "c".repeat(64);
  const owner = "d".repeat(64);
  const source = "dav-" + "a".repeat(32);
  const name = "previous.txt";
  const base = "/api/files/dav-source";
  const calls: string[] = [];
  let refusal = 422;
  let release: ((response: Response) => void) | undefined;
  const json = (body: unknown) => {
    const raw = JSON.stringify(body);
    return new Response(raw, {
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(new TextEncoder().encode(raw).length),
        "X-Happy-DAV-Source": source,
      },
    });
  };
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    const path = url.slice(base.length);
    calls.push(init.method + " " + (path || "/"));
    assert.equal(new Headers(init.headers).get("X-Happy-Session"), session);
    if (url === base) return json([{ name, directory: false, etag: '"v1"' }]);
    if (path === "/write") {
      assert.equal(new Headers(init.headers).get("X-Happy-Owner"), owner);
      return json({ sourceId: source });
    }
    if ((path === "/quota" || path === "/snapshot") && refusal === 0)
      return new Promise<Response>((resolve) => {
        release = resolve;
      });
    return new Response(null, { status: refusal });
  });
  setExpectedSession(session);
  const host = harness(
    async () => assert.fail("unexpected transport"),
    undefined,
    {
      imports: {
        "./files-dav-api": davAPI,
        "./files-dav-write-api": writeAPI,
      },
    },
  );
  const view = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    authorized: true,
    session,
    owner,
    locale: "en",
  });
  t.after(() => {
    view.app.unmount();
    setExpectedSession("");
  });
  const row = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "dav-" + id);
  const click = async (id: string) => {
    const item = row(id);
    assert.ok(item && !item.props.disabled, id);
    await item.props.onClick();
    await flush();
  };
  const visible = () => host.nodes().some((n) => n.text === name);
  for (const [action, status, endpoint] of [
    ["files-quota", 424, "/quota"],
    ["files-quota", 403, "/quota"],
    ["folder-export", 403, "/snapshot"],
    ["download", 424, "/download"],
    ["download", 403, "/download"],
  ] as const) {
    calls.length = 0;
    await click("files-refresh");
    assert.ok(visible());
    await click("mkdir-open");
    row("mkdir-name")!.props["onUpdate:modelValue"]("reviewed");
    await flush();
    const old = row("mkdir-confirm")!;
    assert.ok(!old.props.disabled);
    refusal = 422;
    await click("files-quota");
    assert.ok(
      visible() && row("mkdir-confirm"),
      "quota not reported is not denial",
    );
    refusal = status;
    if (action === "download") {
      const file = host
        .nodes()
        .find(
          (n) =>
            n.type === "button" && n.props["aria-label"]?.endsWith(": " + name),
        );
      assert.ok(file);
      await file.props.onClick();
      await flush();
    } else await click(action);
    assert.ok(!visible(), action + " must withdraw file names");
    assert.ok(!row("folder-export") && !row("tree-export"));
    assert.ok(!row("mkdir-confirm"));
    assert.ok(host.nodes().some((n) => n.props.role === "alert"));
    await old.props.onClick();
    await flush();
    assert.deepEqual(calls, [
      "GET /",
      "GET /write",
      "POST /quota",
      "POST " + endpoint,
    ]);
  }
  await click("files-refresh");
  refusal = 0;
  const late = row("files-quota")!.props.onClick();
  assert.ok(release);
  view.props.authorized = false;
  await flush();
  view.props.authorized = true;
  await flush();
  await click("files-refresh");
  await click("mkdir-open");
  release(new Response(null, { status: 403 }));
  await late;
  await flush();
  assert.ok(
    visible() && row("mkdir-confirm"),
    "a retired request cannot clear the new view",
  );

  // A previous session's late archive refusal must not close this
  // owner's newly reviewed draft, nor may an ineligible ZIP do so.
  const resolvedQuota = release;
  const delayed = row("tree-export")!.props.onClick();
  const resolveArchive = release!;
  assert.notEqual(resolveArchive, resolvedQuota);
  view.props.session = "e".repeat(64);
  await flush();
  view.props.session = session;
  await flush();
  await click("files-refresh");
  await click("mkdir-open");
  resolveArchive(new Response(null, { status: 412 }));
  await delayed;
  await flush();
  assert.ok(visible() && row("mkdir-confirm"));
  refusal = 422;
  await click("folder-export");
  assert.ok(visible() && row("mkdir-confirm"));

  // A dispatched write without a receipt must not be offered again.
  row("mkdir-name")!.props["onUpdate:modelValue"]("uncertain");
  await flush();
  refusal = 503;
  await click("mkdir-confirm");
  assert.ok(!row("mkdir-open"));
  refusal = 412;
  await click("tree-export");
  assert.ok(!visible() && row("mkdir-unconfirmed") && !row("mkdir-open"));
  assert.deepEqual(calls.slice(-2), ["POST /write/mkdir", "POST /snapshot"]);
  refusal = 424;
  await click("files-quota");
  assert.ok(!visible() && !row("mkdir-open"));
  assert.deepEqual(calls.slice(-3), [
    "POST /write/mkdir",
    "POST /snapshot",
    "POST /quota",
  ]);
});

for (const action of ["folder-export", "tree-export", "download"] as const) {
  test(
    action +
      " version change retires the listing and old review before manual refresh",
    async (t) => {
      const session = "a".repeat(64),
        owner = "b".repeat(64),
        source = "dav-" + "1".repeat(32);
      setExpectedSession(session);
      const base = "/api/files/dav-source";
      const calls: string[] = [];
      let version = 1;
      const name = () => "report-" + version + ".txt";
      const json = (value: unknown) => {
        const raw = JSON.stringify(value);
        return new Response(raw, {
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(raw.length),
            "X-Happy-DAV-Source": source,
          },
        });
      };
      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, init: RequestInit) => {
          const path = url.slice(base.length);
          const headers = new Headers(init.headers);
          calls.push(init.method + " " + (path || "/"));
          assert.equal(headers.get("X-Happy-Session"), session);
          if (url === base)
            return json([
              { name: name(), directory: false, etag: '"v' + version + '"' },
            ]);
          if (path === "/write") {
            assert.equal(headers.get("X-Happy-Owner"), owner);
            return json({ sourceId: source });
          }
          assert.equal(headers.get("X-Happy-DAV-Source"), source);
          assert.deepEqual(
            JSON.parse(String(init.body)),
            action === "download"
              ? { name: name(), ifMatch: '"v1"' }
              : action === "tree-export"
                ? { tree: true }
                : {},
          );
          return Response.json(
            { code: "dav_source_revision_changed" },
            { status: 412 },
          );
        },
      );
      const host = harness(
        async () => assert.fail("unexpected API"),
        undefined,
        {
          imports: {
            "./files-dav-api": davAPI,
            "./files-dav-write-api": writeAPI,
          },
        },
      );
      const panel = host.mount("FileBrowserDAVPane.vue", {
        active: true,
        authorized: true,
        locale: "en",
        session,
        owner,
      });
      t.after(() => {
        panel.app.unmount();
        setExpectedSession("");
      });
      const node = (id: string) =>
        host.nodes().find((n) => n.props["data-testid"] === "dav-" + id);
      const click = async (id: string) => {
        const n = node(id);
        assert.ok(n && !n.props.disabled, id);
        await n.props.onClick();
        await flush();
      };
      await click("files-refresh");
      await click("mkdir-open");
      node("mkdir-name")!.props["onUpdate:modelValue"]("draft");
      await flush();
      const old = node("mkdir-confirm")!,
        archive = node("tree-export")!;
      assert.ok(!old.props.disabled);
      if (action === "download") {
        const file = host
          .nodes()
          .find(
            (n) =>
              n.type === "button" &&
              n.props["aria-label"]?.endsWith(": " + name()),
          );
        assert.ok(file);
        await file.props.onClick();
        await flush();
      } else await click(action);
      assert.deepEqual(calls, [
        "GET /",
        "GET /write",
        action === "download" ? "POST /download" : "POST /snapshot",
      ]);
      assert.ok(host.nodes().some((n) => n.props.role === "alert"));
      assert.ok(!host.nodes().some((n) => n.text === name()));
      assert.ok(!node("folder-export") && !node("tree-export"));
      assert.ok(
        !node("mkdir-confirm"),
        "old approval must not remain actionable",
      );
      assert.ok(node("mkdir-open")?.props.disabled);
      await old.props.onClick();
      await archive.props.onClick();
      await flush();
      assert.equal(calls.length, 3);
      version++;
      await click("files-refresh");
      assert.ok(host.nodes().some((n) => n.text === name()));
      assert.ok(node("folder-export") && node("tree-export"));
      assert.ok(!node("mkdir-open")?.props.disabled);
      await old.props.onClick();
      await archive.props.onClick();
      await flush();
      assert.deepEqual(calls.slice(3), ["GET /"]);
    },
  );
}
