import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";
import { setExpectedSession } from "../src/api.ts";
import * as dav from "../src/files-dav-api.ts";
import * as writes from "../src/files-dav-write-api.ts";

test("WebDAV file upload requires a single local selection and explicit confirmation, then refreshes", async () => {
  const events: string[] = [];
  const id = "dav-" + "a".repeat(32);
  const chosen = new File(["payload"], "归档 A.bin");
  const host = harness(
    async () => {
      throw Error("unexpected fetch");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          davFolderSegment: (value: string) => Boolean(value),
          listFilesDAV: async () => {
            events.push("list");
            return [];
          },
        },
        "./files-dav-write-api": {
          loadDAVUpload: async () => ({ sourceId: id, maxBytes: 8 << 20 }),
          uploadDAVFile: async (
            _a: unknown,
            _s: unknown,
            source: string,
            folder: string[],
            file: File,
          ) => {
            assert.equal(source, id);
            assert.deepEqual([...folder], []);
            assert.equal(file, chosen);
            events.push("upload");
          },
        },
      },
    },
  );
  const mounted = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    authorized: true,
    session: "a".repeat(64),
    owner: "b".repeat(64),
    locale: "zh-Hans",
  });
  const node = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  try {
    assert.ok(node("dav-upload-open"));
    await node("dav-upload-open")?.props.onClick();
    await flush();
    assert.deepEqual(events, []);
    assert.equal(node("dav-upload-confirm")?.props.disabled, true);
    node("dav-upload-file")?.props.onChange({ target: { files: [chosen] } });
    await flush();
    assert.deepEqual(events, []);
    assert.equal(node("dav-upload-confirm")?.props.disabled, false);
    await node("dav-upload-confirm")?.props.onClick();
    await flush();
    assert.deepEqual(events, ["upload", "list"]);
    assert.ok(node("dav-upload-created"));
  } finally {
    mounted.app.unmount();
  }
});

test("an unconfirmed upload stays locked through refresh failure; success reconciles without retry", async () => {
  let calls = 0;
  let refreshes = 0;
  const host = harness(
    async () => {
      throw Error("unexpected fetch");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          davFolderSegment: (value: string) => !!value,
          listFilesDAV: async (
            _session: string,
            _signal: AbortSignal,
            _folder: string[],
            source: string,
            observe: (id: string) => void,
          ) => {
            assert.equal(source, "dav-" + "c".repeat(32));
            if (++refreshes === 1) throw Error("offline");
            observe(source);
            return [];
          },
        },
        "./files-dav-write-api": {
          loadDAVUpload: async () => ({
            sourceId: "dav-" + "c".repeat(32),
            maxBytes: 4,
          }),
          uploadDAVFile: async (
            ...args: Parameters<typeof writes.uploadDAVFile>
          ) => {
            args[6]?.();
            calls++;
            throw Error("dav_upload_unconfirmed");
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
    locale: "en",
  });
  const node = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  try {
    await node("dav-upload-open")?.props.onClick();
    await flush();
    node("dav-upload-file")?.props.onChange({
      target: { files: [new File(["oversize"], "too-big.bin")] },
    });
    await flush();
    assert.equal(node("dav-upload-confirm")?.props.disabled, true);
    assert.equal(calls, 0);
    node("dav-upload-file")?.props.onChange({
      target: { files: [new File(["ok"], "fixture.bin")] },
    });
    await flush();
    await node("dav-upload-confirm")?.props.onClick();
    await flush();
    assert.equal(calls, 1);
    assert.ok(node("dav-upload-unconfirmed"));
    assert.equal(node("dav-upload-open"), undefined);
    await node("dav-files-refresh")?.props.onClick();
    await flush();
    assert.ok(node("dav-upload-unconfirmed"));
    assert.equal(node("dav-upload-open"), undefined);
    await node("dav-files-refresh")?.props.onClick();
    await flush();
    assert.equal(node("dav-upload-unconfirmed"), undefined);
    assert.ok(node("dav-upload-open"));
    assert.equal(calls, 1);
  } finally {
    m.app.unmount();
  }
});

for (const action of ["mkdir", "upload"]) {
  test(
    "WebDAV " +
      action +
      " requires a new folder view after the active source changes",
    async (t) => {
      const a = "dav-" + "a".repeat(32),
        b = "dav-" + "b".repeat(32),
        session = "d".repeat(64);
      const h = harness(
        async () => {
          throw Error("unexpected");
        },
        undefined,
        {
          imports: { "./files-dav-api": dav, "./files-dav-write-api": writes },
        },
      );
      const m = h.mount("FileBrowserDAVPane.vue", {
        active: true,
        authorized: true,
        owner: "c".repeat(64),
        session,
        locale: "en",
      });
      const node = (id: string) =>
        h.nodes().find((n) => n.props["data-testid"] === id);
      const click = async (id: string) => {
        const control = node(id);
        assert.ok(control, id);
        await control.props.onClick();
        await flush();
      };
      const before = globalThis.fetch;
      t.after(() => {
        m.app.unmount();
        globalThis.fetch = before;
        setExpectedSession("");
      });
      setExpectedSession(session);
      let stamp = a,
        failed = false;
      const calls: string[] = [];
      const writesTo: string[] = [];
      const reply = (data: unknown, status = 200) => {
        const raw = JSON.stringify(data);
        return new Response(raw, {
          status,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(Buffer.byteLength(raw)),
            "X-Happy-DAV-Source": stamp,
          },
        });
      };
      globalThis.fetch = async (url, init) => {
        const endpoint = String(url).replace("/api/files/dav-source", "");
        calls.push(init?.method + " " + endpoint);
        if (!endpoint) return reply([{ directory: true, name: "same" }]);
        if (endpoint === "/browse") return failed ? reply({}, 503) : reply([]);
        if (init?.method === "GET")
          return reply(
            action === "mkdir"
              ? { sourceId: b }
              : { sourceId: b, maxBytes: 32 },
          );
        const metadata =
          action === "mkdir"
            ? JSON.parse(String(init?.body))
            : JSON.parse(
                Buffer.from(
                  new Headers(init?.headers).get("X-Happy-DAV-Create")!,
                  "base64url",
                ).toString(),
              );
        writesTo.push(
          [
            metadata.sourceId,
            ...metadata.folder,
            metadata.name,
            metadata.confirm,
          ].join("/"),
        );
        return reply({ created: true, sha256: metadata.sha256 }, 201);
      };
      await click("dav-files-refresh");
      await click("dav-folder-open");
      const open = "dav-" + action + "-open",
        confirm = "dav-" + action + "-confirm";
      const old = node(open)!;
      await click(open);
      assert.equal(!!node(confirm), false, "do not offer B inside A's folder");
      assert.equal(writesTo.length, 0);
      assert.deepEqual(calls, [
        "GET ",
        "POST /browse",
        action === "mkdir" ? "GET /write" : "GET /write/create",
      ]);
      for (const mode of ["failed", "missing"]) {
        failed = mode === "failed";
        stamp = "";
        await click("dav-files-refresh");
        const n = calls.length;
        await old.props.onClick();
        await flush();
        assert.equal(calls.length, n);
        assert.equal(!!node(confirm), false);
      }
      stamp = b;
      await click("dav-files-refresh");
      assert.equal(node(open)?.props.disabled, true);
      assert.equal(writesTo.length, 0);
      await click("dav-folder-root");
      await click("dav-folder-open");
      await click(open);
      assert.equal(node(confirm)?.props.disabled, true);
      if (action === "mkdir")
        node("dav-mkdir-name")!.props["onUpdate:modelValue"]("new");
      else
        node("dav-upload-file")!.props.onChange({
          target: { files: [new File(["fixture"], "new")] },
        });
      await flush();
      assert.equal(writesTo.length, 0);
      await click(confirm);
      assert.deepEqual(writesTo, [b + "/same/new/true"]);
      assert.ok(node("dav-" + action + "-created"));
    },
  );
}

for (const action of ["mkdir", "upload"]) {
  for (const outcome of [
    "lost",
    "ack",
    "success",
    ...(action === "upload" ? ["waiting"] : []),
    "before dispatch",
    "blocked",
    "owner",
  ]) {
    test(`first root ${action} stays on the dispatched source: ${outcome}`, async (t) => {
      const a = "dav-" + "a".repeat(32),
        b = "dav-" + "b".repeat(32),
        session = "c".repeat(64);
      const host = harness(
        async () => assert.fail("unexpected fetch"),
        undefined,
        {
          imports: { "./files-dav-api": dav, "./files-dav-write-api": writes },
        },
      );
      const view = host.mount("FileBrowserDAVPane.vue", {
        active: true,
        authorized: true,
        session,
        owner: "d".repeat(64),
        locale: "en",
      });
      const node = (id: string) =>
        host.nodes().find((n) => n.props["data-testid"] === id);
      const click = async (id: string) => {
        const n = node(id);
        assert.ok(n, id);
        await n.props.onClick();
        await flush();
      };
      const saved = globalThis.fetch;
      t.after(() => {
        view.app.unmount();
        setExpectedSession("");
        globalThis.fetch = saved;
      });
      setExpectedSession(session);
      let stamp = a,
        attempts = 0;
      const reads: (string | null)[] = [],
        ids: string[] = [];
      const delayed = Promise.withResolvers<Response>();
      const sent = Promise.withResolvers<void>();
      const reply = (value: unknown, status = 200) => {
        const text = JSON.stringify(value);
        return new Response(text, {
          status,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(text.length),
            ...(stamp ? { "X-Happy-DAV-Source": stamp } : {}),
          },
        });
      };
      globalThis.fetch = (url, init) => {
        const endpoint = String(url).replace("/api/files/dav-source", "");
        if (!endpoint) {
          reads.push(new Headers(init?.headers).get("X-Happy-DAV-Source"));
          return Promise.resolve(reply([{ directory: true, name: "same" }]));
        }
        if (init?.method === "GET")
          return Promise.resolve(
            reply(
              endpoint === "/write"
                ? { sourceId: stamp }
                : { sourceId: stamp, maxBytes: 32 },
            ),
          );
        attempts++;
        if (outcome === "before dispatch") throw new TypeError("not sent");
        const meta =
          action === "mkdir"
            ? JSON.parse(String(init?.body))
            : JSON.parse(
                Buffer.from(
                  new Headers(init?.headers).get("X-Happy-DAV-Create")!,
                  "base64url",
                ).toString(),
              );
        ids.push(meta.sourceId);
        sent.resolve();
        if (outcome !== "success") stamp = b;
        if (outcome === "owner" || outcome === "blocked")
          return delayed.promise;
        return Promise.resolve(
          outcome === "lost"
            ? reply({}, 503)
            : reply({ created: true, sha256: meta.sha256 }, 201),
        );
      };
      const prefix = "dav-" + action + "-";
      await click(prefix + "open");
      const local = Promise.withResolvers<ArrayBuffer>();
      const file = new File(["data"], "same");
      if (outcome === "waiting") file.arrayBuffer = () => local.promise;
      if (action === "mkdir")
        node("dav-mkdir-name")!.props["onUpdate:modelValue"]("same");
      else
        node("dav-upload-file")!.props.onChange({
          target: { files: [file] },
        });
      await flush();
      const submit = click(prefix + "confirm");
      if (outcome === "waiting") {
        await flush();
        view.props.blocked = true;
        await flush();
        view.props.blocked = false;
        local.resolve(new ArrayBuffer(4));
        await submit;
        assert.equal(attempts, 0);
        assert.ok(!node(prefix + "unconfirmed"));
        stamp = b;
        await click("dav-files-refresh");
        assert.deepEqual(reads, [null]);
        assert.ok(node("dav-folder-open"));
        return;
      }
      if (outcome === "blocked" || outcome === "owner") {
        let deadline: ReturnType<typeof setTimeout> | undefined;
        try {
          await Promise.race([
            sent.promise,
            new Promise<never>((_, reject) => {
              deadline = setTimeout(
                () => reject(Error("write not dispatched")),
                3000,
              );
            }),
          ]);
        } finally {
          clearTimeout(deadline);
        }
        assert.deepEqual(ids, [a]);
        if (outcome === "blocked") view.props.blocked = true;
        else view.props.owner = "e".repeat(64);
        await flush();
        view.props.blocked = false;
        delayed.resolve(reply({}, 503));
      }
      await submit;
      assert.equal(attempts, 1);
      if (outcome === "owner" || outcome === "before dispatch") {
        assert.ok(!node(prefix + "unconfirmed"));
        stamp = b;
        await click("dav-files-refresh");
        assert.deepEqual(reads, [null]);
        assert.ok(node("dav-folder-open"));
        return;
      }
      assert.deepEqual(ids, [a]);
      if (outcome === "ack" || outcome === "success") {
        assert.deepEqual(reads, [a]);
        assert.ok(node(prefix + "created"));
        assert.equal(!!node("dav-folder-open"), outcome === "success");
        return;
      }
      assert.deepEqual(reads, []);
      assert.ok(node(prefix + "unconfirmed"));
      const other = action === "upload" ? "mkdir" : "upload";
      await click("dav-" + other + "-open");
      assert.ok(!node("dav-" + other + "-confirm"));
      for (const foreign of [b, ""]) {
        stamp = foreign;
        await click("dav-files-refresh");
        assert.ok(!node("dav-folder-open"));
        assert.ok(node(prefix + "unconfirmed"));
        assert.ok(!node(prefix + "open"));
      }
      stamp = a;
      await click("dav-files-refresh");
      assert.deepEqual(reads, [a, a, a]);
      assert.ok(node("dav-folder-open"));
      assert.ok(!node(prefix + "unconfirmed"));
      assert.ok(!node(prefix + "created"));
      await click(prefix + "open");
      assert.ok(node(prefix + "confirm")?.props.disabled);
      assert.equal(attempts, 1);
    });
  }
}
