import * as catalogAPI from "../src/files-dav-catalog-api.ts";
import { createHash } from "node:crypto";
import { setExpectedSession } from "../src/api.ts";
import * as davAPI from "../src/files-dav-api.ts";
import * as writeAPI from "../src/files-dav-write-api.ts";
import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";

test("WebDAV delete requires confirmation of the reviewed file and shows its backup receipt", async () => {
  const id = "dav-" + "e".repeat(32);
  const file = { name: "需备份.bin", directory: false, etag: '"v3"' };
  const backup = "a".repeat(64);
  const events: string[] = [];
  const host = harness(
    async () => {
      throw Error("unexpected network");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          davFolderSegment: (s: string) => !!s,
          listFilesDAV: async () => {
            events.push("list");
            return [
              file,
              { name: "directory", directory: true, etag: '"dir"' },
            ];
          },
        },
        "./files-dav-write-api": {
          loadDAVDelete: async () => id,
          deleteDAVFile: async (
            _a: unknown,
            _s: unknown,
            input: { name: string; sourceId: string; ifMatch: string },
          ) => {
            assert.equal(input.name, file.name);
            assert.equal(input.sourceId, id);
            assert.equal(input.ifMatch, file.etag);
            events.push("delete");
            return backup;
          },
        },
      },
    },
  );
  const m = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    authorized: true,
    session: "a".repeat(64),
    owner: "b".repeat(64),
    locale: "zh-Hans",
  });
  const node = (id: string) =>
    host.nodes().find((x) => x.props["data-testid"] === id);
  try {
    await node("dav-files-refresh")?.props.onClick();
    await flush();
    assert.equal(
      host.nodes().filter((x) => x.props["data-testid"] === "dav-delete-open")
        .length,
      1,
    );
    await node("dav-delete-open")?.props.onClick();
    await flush();
    assert.equal(node("dav-delete-confirm")?.props.disabled, true);
    await node("dav-delete-confirm")?.props.onClick();
    assert.deepEqual(events, ["list"]);
    node("dav-delete-ack")?.props["onUpdate:modelValue"](true);
    await flush();
    await node("dav-delete-confirm")?.props.onClick();
    await flush();
    assert.deepEqual(events, ["list", "delete", "list"]);
    assert.ok(node("dav-delete-receipt"));
    assert.ok(host.nodes().some((n) => n.text === backup));
  } finally {
    m.app.unmount();
  }
});

test("WebDAV protects only dispatched deletes until the original folder is read", async (t) => {
  for (const mode of [
    "switch",
    "backup",
    "in flight",
    "before dispatch",
    "identity",
    "wrong source",
    "capacity",
    "expiry",
    "definite refusal",
  ]) {
    await t.test(mode, async (t) => {
      const a = "dav-" + "a".repeat(32),
        b = "dav-" + "b".repeat(32);
      const session = "d".repeat(64),
        owner = "c".repeat(64);
      const file = { name: "original.txt", directory: false, etag: '"v1"' };
      const bytes = Uint8Array.of(1, 2);
      const sha256 = createHash("sha256").update(bytes).digest("hex");
      const removals: string[] = [],
        lists: string[] = [];
      let active = a,
        wrong = false,
        now = Date.now();
      t.mock.method(Date, "now", () => now);
      setExpectedSession(session);
      t.after(() => setExpectedSession(""));
      const held = Promise.withResolvers<void>();
      const parked = Promise.withResolvers<void>();
      const reply = (payload: unknown, status = 200) => {
        const body = JSON.stringify(payload);
        return new Response(body, {
          status,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(Buffer.byteLength(body)),
            "X-Happy-DAV-Source": wrong ? b : active,
          },
        });
      };
      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, opts: RequestInit) => {
          const headers = new Headers(opts.headers);
          const path = url.slice("/api/files/dav-source".length);
          const body = opts.body ? JSON.parse(String(opts.body)) : null;
          if (path === "/registry/catalog")
            return reply({
              editable: true,
              active,
              revision: 4,
              sources: (mode === "capacity" ? [active] : [a, b]).map(
                (id, i) => ({
                  id,
                  collection: "https://localhost:1947" + i + "/files/",
                  privateLan: false,
                  caSha256: "e".repeat(64),
                }),
              ),
            });
          if (path === "" || path === "/browse") {
            const folder = body?.folder?.join("/") ?? "";
            lists.push(active + "/" + folder);
            if (lists.length > 1)
              assert.equal(headers.get("X-Happy-DAV-Source"), active);
            return reply(
              folder ? [file] : [file, { name: "archive", directory: true }],
            );
          }
          if (path === "/download") {
            assert.equal(headers.get("X-Happy-DAV-Source"), active);
            if (mode === "before dispatch") {
              parked.resolve();
              await held.promise;
            }
            return new Response(bytes, {
              headers: {
                "Content-Type": "application/octet-stream",
                ETag: file.etag,
                "Content-Length": "2",
                "X-Happy-DAV-Source": active,
              },
            });
          }
          assert.equal(path, "/write/delete");
          assert.equal(headers.get("X-Happy-Owner"), owner);
          if (opts.method === "GET") return reply({ sourceId: active });
          removals.push(body.sourceId);
          assert.equal(body.sha256, sha256);
          if (mode === "in flight") {
            parked.resolve();
            await held.promise;
            return reply({ deleted: true, backupId: "f".repeat(64), sha256 });
          }
          if (mode === "backup")
            return reply(
              {
                code: "dav_source_write_unconfirmed",
                backupId: "f".repeat(64),
              },
              503,
            );
          if (mode === "definite refusal")
            return new Response(null, { status: 412 });
          throw Error("reply lost");
        },
      );
      const host = harness(
        async () => assert.fail("unexpected transport"),
        undefined,
        {
          components: ["./FileBrowserDAVPane.vue", "./DAVCatalogPanel.vue"],
          imports: {
            "./files-dav-api": davAPI,
            "./files-dav-write-api": writeAPI,
            "./files-dav-catalog-api": catalogAPI,
          },
        },
      );
      const m = host.mount("FileBrowserView.vue", {
        active: true,
        canManage: true,
        initialized: false,
        externallyBlocked: false,
        sessionStamp: session,
        ownerStamp: owner,
        identityVersion: 1,
        locale: "en",
        transport: {},
        recovery: null,
        mainVersion: 1,
      });
      t.after(() => m.app.unmount());
      const node = (id: string) =>
        host.nodes().find((n) => n.props["data-testid"] === "dav-" + id);
      const tap = async (id: string) => {
        const n = node(id);
        assert.ok(n, id);
        assert.notEqual(n.props.disabled, true);
        await n.props.onClick();
        await flush();
      };

      const remove = async () => {
        await tap("delete-open");
        node("delete-ack")!.props["onUpdate:modelValue"](true);
        await flush();
        await tap("delete-confirm");
      };
      const warning = () => node("delete-unconfirmed");
      await tap("files-refresh");
      await tap("folder-open");
      const sent = remove();
      if (mode === "in flight" || mode === "before dispatch") {
        await parked.promise;
        if (mode === "before dispatch") {
          m.props.externallyBlocked = true;
          await flush();
          m.props.externallyBlocked = false;
          await flush();
        } else await tap("catalog-check");
        held.resolve();
      }
      await sent;
      assert.deepEqual(removals, mode === "before dispatch" ? [] : [a]);
      if (mode === "before dispatch" || mode === "definite refusal") {
        assert.ok(!warning());
        assert.ok(node("delete-open"));
        return;
      }
      assert.ok(warning());
      if (mode === "identity") m.props.identityVersion++;
      if (mode === "expiry") now += 601000;
      await flush();
      if (mode === "capacity") {
        for (let i = 1; i <= 16; i++) {
          active = "dav-" + i.toString(16).padStart(32, "0");
          await tap("catalog-check");
          await tap("files-refresh");
          if (i < 16) await remove();
        }
        assert.equal(removals.length, 16);
        assert.ok(!node("delete-open"));
        assert.match(node("delete-limit")!.text!, /original folder/);
      } else {
        active = b;
        await tap("catalog-check");
        assert.ok(!warning());
        await tap("files-refresh");
        assert.ok(node("delete-open"));
      }
      active = a;
      await tap("catalog-check");
      if (mode === "identity" || mode === "expiry") {
        assert.ok(!warning());
        return;
      }
      assert.ok(warning());
      await tap("files-refresh");
      assert.ok(warning());
      assert.ok(!node("delete-open"));
      if (mode === "wrong source") {
        wrong = true;
        await tap("folder-open");
        assert.ok(warning());
        wrong = false;
        await tap("files-refresh");
      } else await tap("folder-open");
      assert.equal(lists.at(-1), a + "/archive");
      assert.ok(!warning());
      assert.ok(node("delete-open"));
      if (mode === "backup") {
        assert.ok(node("delete-receipt"));
        assert.ok(host.nodes().some((n) => n.text === "f".repeat(64)));
        assert.ok(!host.nodes().some((n) => n.text?.includes("File deleted.")));
      } else assert.ok(!node("delete-receipt"));
      assert.equal(removals.length, mode === "capacity" ? 16 : 1);
    });
  }
});
