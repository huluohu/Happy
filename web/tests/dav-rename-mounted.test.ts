import * as catalogAPI from "../src/files-dav-catalog-api.ts";
import { createHash } from "node:crypto";
import { setExpectedSession } from "../src/api.ts";
import * as davAPI from "../src/files-dav-api.ts";
import * as writeAPI from "../src/files-dav-write-api.ts";
import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";

test("WebDAV confirms one reviewed file rename before sending a mutation", async () => {
  const events: string[] = [];
  const id = "dav-" + "c".repeat(32);
  const nodeFile = { name: "旧名称.bin", directory: false, etag: '"v3"' };
  const host = harness(
    async () => {
      throw Error("unexpected transport");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          davFolderSegment: (s: string) => s.length > 0,
          listFilesDAV: async () => {
            events.push("list");
            return [nodeFile];
          },
        },
        "./files-dav-write-api": {
          loadDAVRename: async () => id,
          renameDAVFile: async (
            _a: unknown,
            _s: unknown,
            input: {
              sourceId: string;
              from: string;
              to: string;
              ifMatch: string;
            },
          ) => {
            assert.equal(input.sourceId, id);
            assert.equal(input.from, nodeFile.name);
            assert.equal(input.ifMatch, nodeFile.etag);
            events.push("rename:" + input.to);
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
    await node("dav-files-refresh")?.props.onClick();
    await flush();
    assert.ok(node("dav-rename-open"));
    await node("dav-rename-open")?.props.onClick();
    await flush();
    assert.deepEqual(events, ["list"]);
    assert.equal(node("dav-rename-confirm")?.props.disabled, true);
    node("dav-rename-name")?.props["onUpdate:modelValue"]("新名称.bin");
    await flush();
    await node("dav-rename-confirm")?.props.onClick();
    await flush();
    assert.deepEqual(events, ["list", "rename:新名称.bin", "list"]);
    assert.ok(node("dav-rename-done"));
  } finally {
    mounted.app.unmount();
  }
});

for (const confirmed of [true, false]) {
  test(
    confirmed
      ? "WebDAV moves into the explicitly displayed directory"
      : "An uncertain cross-folder move requires refreshing both folders without replay",
    async () => {
      const events: string[] = [];
      const id = "dav-" + "c".repeat(32);
      const nodeFile = { name: "旧名称.bin", directory: false, etag: '"v3"' };
      const host = harness(
        async () => {
          throw Error("unexpected transport");
        },
        undefined,
        {
          imports: {
            "./files-dav-api": {
              davFolderSegment: (s: string) => s.length > 0,
              listFilesDAV: async (
                _session: string,
                _signal: AbortSignal,
                _path: string[],
                _pin: string | undefined,
                observe: (id: string) => void,
              ) => {
                observe(id);
                events.push("list");
                return [nodeFile];
              },
            },
            "./files-dav-write-api": {
              loadDAVRename: async () => id,
              renameDAVFile: async (
                _a: unknown,
                _s: unknown,
                input: {
                  sourceId: string;
                  from: string;
                  destinationFolder: string[];
                  to: string;
                  ifMatch: string;
                },
                onDispatch?: () => void,
              ) => {
                onDispatch?.();
                assert.equal(input.sourceId, id);
                assert.equal(input.from, nodeFile.name);
                assert.deepEqual(Array.from(input.destinationFolder), [
                  "归档",
                  "季度",
                ]);
                assert.equal(input.ifMatch, nodeFile.etag);
                events.push("rename:" + input.to);
                if (!confirmed) throw Error("dav_rename_unconfirmed");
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
        await node("dav-files-refresh")?.props.onClick();
        await flush();
        assert.ok(node("dav-rename-open"));
        await node("dav-rename-open")?.props.onClick();
        await flush();
        assert.deepEqual(events, ["list"]);
        assert.equal(node("dav-rename-confirm")?.props.disabled, true);
        node("dav-rename-name")?.props["onUpdate:modelValue"](nodeFile.name);
        await flush();
        assert.equal(node("dav-rename-confirm")?.props.disabled, true);
        assert.ok(node("dav-rename-destination"));
        node("dav-rename-destination")?.props["onUpdate:modelValue"](
          "/归档/季度",
        );
        await flush();
        assert.ok(node("dav-rename-preview"));
        assert.equal(node("dav-rename-confirm")?.props.disabled, false);
        await flush();
        await node("dav-rename-confirm")?.props.onClick();
        await flush();
        if (confirmed) {
          assert.deepEqual(events, ["list", "rename:旧名称.bin", "list"]);
          assert.ok(node("dav-rename-done"));
          assert.ok(node("dav-move-open-destination"));
        } else {
          assert.deepEqual(events, ["list", "rename:旧名称.bin"]);
          assert.equal(node("dav-rename-done"), undefined);
          assert.equal(node("dav-rename-open"), undefined);
          assert.ok(node("dav-rename-unconfirmed"));
          await node("dav-files-refresh")?.props.onClick();
          await flush();
          const warning = node("dav-rename-unconfirmed");
          assert.ok(warning);
          assert.equal(node("dav-rename-open"), undefined);
          const destination = warning.children.find(
            (entry) => entry.type === "button",
          );
          assert.ok(destination);
          await destination.props.onClick();
          await flush();
          assert.equal(node("dav-rename-unconfirmed"), undefined);
          assert.deepEqual(events, [
            "list",
            "rename:旧名称.bin",
            "list",
            "list",
          ]);
        }
      } finally {
        mounted.app.unmount();
      }
    },
  );
}

test("WebDAV offers exact listed child folders without leaving the file or dispatching a move", async (t) => {
  const sourceId = "dav-" + "c".repeat(32),
    owner = "b".repeat(64),
    session = "a".repeat(64);
  const from = "报告.txt",
    ifMatch = '"v1"',
    child = "年度 资料",
    parent = "档案";
  let writer = sourceId,
    listing = sourceId,
    stale = false;
  const calls: string[] = [];
  const mutations: unknown[] = [];
  const raw = Uint8Array.of(7, 8, 9);
  const sha256 = createHash("sha256").update(raw).digest("hex");
  function reply(v: unknown) {
    const body = JSON.stringify(v);
    return new Response(body, {
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(Buffer.byteLength(body)),
        ...(listing ? { "X-Happy-DAV-Source": listing } : {}),
      },
    });
  }
  t.mock.method(globalThis, "fetch", async (url: string, opts: RequestInit) => {
    const headers = new Headers(opts.headers);
    assert.equal(headers.get("X-Happy-Session"), session);
    calls.push(opts.method + " " + url);
    if (url === "/api/files/dav-source")
      return reply([{ name: parent, directory: true }]);
    if (url === "/api/files/dav-source/browse") {
      assert.deepEqual(JSON.parse(String(opts.body)), { folder: [parent] });
      return reply([
        { name: from, directory: false, etag: ifMatch },
        { name: child, directory: true },
        { name: "应略过.", directory: true },
      ]);
    }
    if (url === "/api/files/dav-source/download") {
      assert.equal(headers.get("X-Happy-DAV-Source"), sourceId);
      assert.deepEqual(JSON.parse(String(opts.body)), {
        folder: [parent],
        name: from,
        ifMatch,
      });
      return new Response(raw, {
        headers: {
          "Content-Type": "application/octet-stream",
          "Content-Length": "3",
          ETag: stale ? '"v2"' : ifMatch,
          "X-Happy-DAV-Source": sourceId,
        },
      });
    }
    assert.equal(url, "/api/files/dav-source/write/rename");
    assert.equal(headers.get("X-Happy-Owner"), owner);
    if (opts.method === "GET") return reply({ sourceId: writer });
    mutations.push(JSON.parse(String(opts.body)));
    return reply({ renamed: true, sha256 });
  });
  setExpectedSession(session);
  t.after(() => setExpectedSession(""));
  const h = harness(
    async () => {
      throw Error("unexpected transport");
    },
    undefined,
    {
      imports: { "./files-dav-api": davAPI, "./files-dav-write-api": writeAPI },
    },
  );
  const v = h.mount("FileBrowserDAVPane.vue", {
    active: true,
    authorized: true,
    session,
    owner,
    locale: "zh-Hans",
  });
  t.after(() => v.app.unmount());
  const node = (id: string) =>
    h.nodes().find((n) => n.props["data-testid"] === "dav-" + id);
  const press = async (id: string) => {
    assert.ok(node(id));
    await node(id)!.props.onClick();
    await flush();
  };
  const choose = async () => {
    const picker = node("rename-child");
    assert.ok(picker);
    assert.equal(
      picker.props["aria-describedby"],
      "dav-rename-destination-help",
    );
    assert.ok(
      h
        .nodes()
        .some(
          (n) =>
            n.type === "label" &&
            n.children.some((c) => c.text?.includes("选取已列出的子目录")),
        ),
    );
    assert.deepEqual(
      picker.children
        .filter((n) => n.type === "option" && n.props.value)
        .map((n) => n.props.value),
      ["/" + parent + "/" + child],
    );
    const n = calls.length;
    picker.props.onChange({ target: { value: "/" + parent + "/" + child } });
    await flush();
    assert.equal(calls.length, n);
    assert.equal(node("rename-destination")!.value, "/" + parent + "/" + child);
    assert.equal(
      node("rename-preview")!.children.find((n) => n.type === "bdi")?.text,
      "/" + parent + "/" + child + "/" + from,
    );
    return picker.props.onChange;
  };
  await press("files-refresh");
  await press("folder-open");
  await press("rename-open");
  const late = await choose();
  assert.equal(mutations.length, 0);
  await press("rename-confirm");
  assert.deepEqual(mutations, [
    {
      sourceId,
      folder: [parent],
      from,
      to: from,
      destinationFolder: [parent, child],
      ifMatch,
      sha256,
      confirm: true,
    },
  ]);
  assert.ok(node("rename-done"));
  await press("rename-open");
  late({ target: { value: "/" + parent + "/" + child } });
  await flush();
  assert.equal(node("rename-destination")!.value, "");
  await choose();
  stale = true;
  await press("rename-confirm");
  assert.equal(calls.at(-1), "POST /api/files/dav-source/download");
  assert.equal(mutations.length, 1);
  writer = "dav-" + "e".repeat(32);
  await press("files-refresh");
  await press("rename-open");
  assert.ok(!node("rename-child"));
  assert.ok(!node("rename-confirm"));
  const oldRename = node("rename-open")!.props.onClick;
  listing = "";
  await press("files-refresh");
  assert.ok(!node("rename-open"));
  assert.ok(!node("rename-child"));
  listing = writer;
  await press("files-refresh");
  assert.ok(!node("rename-open"));
  await press("folder-root");
  await press("folder-open");
  const beforeOldClick = calls.length;
  await oldRename();
  await flush();
  assert.equal(calls.length, beforeOldClick);
  assert.ok(!node("rename-child"));
  await press("rename-open");
  assert.ok(node("rename-child"));
  v.props.owner = "f".repeat(64);
  await flush();
  assert.ok(!node("rename-child"));
  assert.equal(mutations.length, 1);
});

test("WebDAV browses a sibling tree separately, then moves only the original reviewed file version", async (t) => {
  const sourceId = "dav-" + "b".repeat(32),
    session = "c".repeat(64),
    owner = "d".repeat(64);
  const file = { name: "原文.txt", directory: false, etag: '"rev3"' };
  const raw = Uint8Array.of(5, 6, 7);
  const sha256 = createHash("sha256").update(raw).digest("hex");
  const moves: unknown[] = [];
  const browsed: string[][] = [];
  let mode: "normal" | "changed" | "wait" | "denied" | "deep" = "normal";
  let release!: () => void;
  function reply(payload: unknown, stamp = sourceId) {
    const body = JSON.stringify(payload);
    return new Response(body, {
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(Buffer.byteLength(body)),
        "X-Happy-DAV-Source": stamp,
      },
    });
  }
  const dir = (name: string) => ({ name, directory: true });
  t.mock.method(globalThis, "fetch", async (url: string, opts: RequestInit) => {
    const headers = new Headers(opts.headers);
    assert.equal(headers.get("X-Happy-Session"), session);
    const route = url.slice("/api/files/dav-source".length);
    const body = opts.body ? JSON.parse(String(opts.body)) : null;
    if (route === "" || route === "/browse") {
      const path: string[] = body?.folder ?? [];
      if (path.join("/") === "草稿") {
        assert.equal(headers.get("X-Happy-DAV-Source"), sourceId);
        assert.equal(opts.method, "POST");
        return reply([file]);
      }
      if (headers.has("X-Happy-DAV-Source")) {
        assert.equal(headers.get("X-Happy-DAV-Source"), sourceId);
        browsed.push(path);
        assert.equal(opts.method, path.length ? "POST" : "GET");
        if (mode === "deep")
          return reply([dir("层"), dir("在%20下"), dir("尾空格 ")]);
        if (mode === "wait")
          await new Promise<void>((resolve) => {
            release = resolve;
          });
        if (mode === "denied") return new Response(null, { status: 424 });
        if (mode === "changed")
          return reply([dir("其他来源")], "dav-" + "e".repeat(32));
        if (!path.length) return reply([dir("年度"), dir("不可选."), file]);
        if (path.join("/") === "年度") return reply([dir("二季度")]);
        assert.equal(path.join("/"), "年度/二季度");
        return reply([]);
      }
      assert.deepEqual(path, []);
      return reply([dir("草稿")]);
    }
    if (route === "/download") {
      assert.equal(headers.get("X-Happy-DAV-Source"), sourceId);
      assert.deepEqual(body, {
        folder: ["草稿"],
        name: file.name,
        ifMatch: file.etag,
      });
      return new Response(raw, {
        headers: {
          "Content-Type": "application/octet-stream",
          "Content-Length": "3",
          ETag: file.etag,
          "X-Happy-DAV-Source": sourceId,
        },
      });
    }
    assert.equal(route, "/write/rename");
    assert.equal(headers.get("X-Happy-Owner"), owner);
    if (opts.method === "GET") return reply({ sourceId });
    moves.push(body);
    return reply({ renamed: true, sha256 });
  });
  setExpectedSession(session);
  t.after(() => setExpectedSession(""));
  const host = harness(
    async () => {
      throw Error("unexpected transport");
    },
    undefined,
    {
      imports: { "./files-dav-api": davAPI, "./files-dav-write-api": writeAPI },
    },
  );
  const mounted = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    authorized: true,
    owner,
    session,
    locale: "zh-Hans",
  });
  t.after(() => mounted.app.unmount());
  const nodes = (id: string) =>
    host.nodes().filter((n) => n.props["data-testid"] === "dav-" + id);
  const node = (id: string) => nodes(id)[0];
  async function click(id: string) {
    const button = node(id);
    assert.ok(button, id);
    assert.notEqual(button.props.disabled, true);
    await button.props.onClick();
    await flush();
  }
  async function open() {
    await click("files-refresh");
    await click("folder-open");
    await click("rename-open");
  }
  await open();
  node("rename-name")!.props["onUpdate:modelValue"]("终稿.txt");
  node("rename-destination")!.props["onUpdate:modelValue"]("/手写");
  await flush();
  assert.deepEqual(browsed, []);
  await click("move-browse");
  assert.equal(nodes("move-enter").length, 1);
  assert.equal(node("rename-confirm")!.props.disabled, true);
  await node("rename-confirm")!.props.onClick();
  assert.equal(moves.length, 0);
  await click("move-enter");
  const stale = node("move-select")!.props.onClick;
  await click("move-up");
  await stale();
  await flush();
  assert.equal(node("rename-destination")!.value, "/手写");
  await click("move-dismiss");
  assert.equal(node("rename-destination")!.value, "/手写");
  await click("move-browse");
  await click("move-enter");
  await click("move-enter");
  await click("move-select");
  assert.deepEqual(browsed, [
    [],
    ["年度"],
    [],
    [],
    ["年度"],
    ["年度", "二季度"],
  ]);
  assert.equal(
    node("rename-preview")!.children.find((n) => n.type === "bdi")?.text,
    "/年度/二季度/终稿.txt",
  );
  assert.equal(moves.length, 0);
  await click("rename-confirm");
  assert.deepEqual(moves, [
    {
      sourceId,
      folder: ["草稿"],
      from: file.name,
      to: "终稿.txt",
      destinationFolder: ["年度", "二季度"],
      ifMatch: file.etag,
      sha256,
      confirm: true,
    },
  ]);
  assert.ok(node("rename-done"));
  await click("rename-open");
  mode = "deep";
  await click("move-browse");
  for (let i = 0; i < 8; i++) {
    assert.equal(nodes("move-enter").length, 1);
    await click("move-enter");
  }
  assert.equal(nodes("move-enter").length, 0);
  await click("move-select");
  assert.equal(node("rename-destination")!.value, "/层".repeat(8));
  assert.equal(moves.length, 1);
  mode = "denied";
  await click("move-browse");
  assert.ok(!node("rename-confirm"));
  assert.ok(!node("move-select"));
  mode = "normal";
  await click("files-refresh");
  await click("rename-open");
  mode = "wait";
  const late = click("move-browse");
  await flush();
  mounted.props.blocked = true;
  await flush();
  release();
  await late;
  assert.ok(!node("move-select"));
  assert.ok(!node("rename-confirm"));
  mounted.props.blocked = false;
  await flush();
  await click("rename-open");
  mode = "normal";
  await click("move-browse");
  const oldEnter = node("move-enter")!.props.onClick;
  const previousReads = browsed.length;
  mounted.props.owner = "f".repeat(64);
  await flush();
  await oldEnter();
  assert.equal(browsed.length, previousReads);
  assert.ok(!node("move-select"));
  mounted.props.owner = owner;
  await flush();
  await open();
  mode = "changed";
  await click("move-browse");
  assert.ok(!node("move-select"));
  assert.ok(!node("rename-confirm"));
  assert.equal(moves.length, 1);
});

test("WebDAV retains dispatched moves only within the original source and owner", async (t) => {
  for (const mode of [
    "same",
    "return",
    "in flight",
    "before dispatch",
    "identity",
    "owner",
    "session",
    "expires",
    "wrong source",
    "two moves",
    "capacity",
  ]) {
    await t.test(mode, async (t) => {
      const a = "dav-" + "a".repeat(32),
        b = "dav-" + "b".repeat(32);
      const session = "d".repeat(64),
        owner = "c".repeat(64);
      const file = { name: "original.txt", directory: false, etag: '"v1"' };
      const bytes = Uint8Array.of(1, 2);
      const sha256 = createHash("sha256").update(bytes).digest("hex");
      const moves: string[] = [],
        lists: string[] = [];
      let active = a,
        wrong = false,
        now = Date.now();
      t.mock.method(Date, "now", () => now);
      setExpectedSession(session);
      t.after(() => setExpectedSession(""));
      const held = Promise.withResolvers<void>();
      const parked = Promise.withResolvers<void>();
      const reply = (payload: unknown) => {
        const body = JSON.stringify(payload);
        return new Response(body, {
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
            return reply([file]);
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
          assert.equal(path, "/write/rename");
          assert.equal(headers.get("X-Happy-Owner"), owner);
          if (opts.method === "GET") return reply({ sourceId: active });
          moves.push(body.sourceId);
          assert.equal(body.sha256, sha256);
          if (mode === "in flight") {
            parked.resolve();
            await held.promise;
            return reply({ renamed: true, sha256 });
          }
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
      const move = async () => {
        await tap("rename-open");
        node("rename-destination")!.props["onUpdate:modelValue"]("/archive");
        await flush();
        await tap("rename-confirm");
      };
      await tap("files-refresh");
      if (mode === "identity" || mode === "expires") {
        await tap("catalog-check");
        await tap("files-refresh");
      }
      const send = move();
      if (mode === "before dispatch" || mode === "in flight") {
        await parked.promise;
        await tap("catalog-check");
        held.resolve();
      } else {
        await send;
        assert.ok(node("rename-unconfirmed"));
        if (mode === "identity") m.props.identityVersion++;
        if (mode === "owner") m.props.ownerStamp = "e".repeat(64);
        if (mode === "session") m.props.sessionStamp = "e".repeat(64);
        if (mode === "expires") now += 601_000;
        m.props.mainVersion++;
        await flush();
        await tap("catalog-check");
      }
      await send;
      const pending = () => node("rename-unconfirmed");
      assert.equal(
        lists.length,
        mode === "identity" || mode === "expires" ? 2 : 1,
      );
      assert.deepEqual(moves, mode === "before dispatch" ? [] : [a]);
      if (
        ["before dispatch", "identity", "owner", "session", "expires"].includes(
          mode,
        )
      ) {
        assert.equal(Boolean(pending()), false);
        return;
      }
      assert.ok(pending(), "catalog refresh must not clear a move");
      const destination = () =>
        pending()!.children.find((n) => n.type === "button")!;
      if (mode === "capacity") {
        // Earlier catalog entries can be replaced while their writes
        // remain uncertain. Never evict the first warning to allow a 17th.
        for (let i = 1; i <= 16; i++) {
          active = "dav-" + i.toString(16).padStart(32, "0");
          await tap("catalog-check");
          await tap("files-refresh");
          if (i < 16) await move();
        }
        assert.equal(moves.length, 16);
        assert.equal(Boolean(node("rename-open")), false);
        const hint = node("move-limit")!.text!;
        assert.match(hint, /refresh both folders/);
        assert.doesNotMatch(hint, /dav-|original.txt|archive|localhost/);
        active = a;
        await tap("catalog-check");
        assert.ok(pending());
        await tap("files-refresh");
        assert.ok(pending());
        await destination().props.onClick();
        await flush();
        assert.equal(Boolean(pending()), false);
        assert.ok(node("rename-open"));
        assert.equal(Boolean(node("move-limit")), false);
        assert.equal(moves.length, 16);
        return;
      }
      if (mode === "return" || mode === "two moves") {
        const stale = destination().props.onClick;
        active = b;
        await tap("catalog-check");
        assert.equal(Boolean(pending()), false);
        await tap("files-refresh");
        assert.ok(node("rename-open"));
        if (mode === "two moves") await move();
        await stale();
        assert.equal(lists.length, 2);
        active = a;
        await tap("catalog-check");
        assert.ok(pending());
        await stale();
        assert.equal(lists.length, 2);
      }
      await tap("files-refresh");
      assert.ok(pending());
      assert.equal(Boolean(node("rename-open")), false);
      if (mode === "wrong source") {
        wrong = true;
        await destination().props.onClick();
        await flush();
        assert.ok(pending());
        wrong = false;
      }
      await destination().props.onClick();
      await flush();
      assert.equal(lists.at(-1), a + "/archive");
      assert.equal(Boolean(pending()), false);
      assert.ok(node("rename-open"));
      assert.equal(Boolean(node("rename-done")), false);
      if (mode === "two moves") {
        active = b;
        await tap("catalog-check");
        assert.ok(pending());
      }
      assert.deepEqual(moves, mode === "two moves" ? [a, b] : [a]);
    });
  }
});
