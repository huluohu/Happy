import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";

import { setExpectedSession } from "../src/api.ts";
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
