import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";
import { setExpectedSession } from "../src/api.ts";
import * as dav from "../src/files-dav-api.ts";
import * as writes from "../src/files-dav-write-api.ts";

test("the WebDAV owner confirms one directory name and refreshes its original folder", async () => {
  const events: string[] = [];
  const source = "dav-" + "a".repeat(32);
  const host = harness(
    async () => {
      throw Error("unexpected network");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          davFolderSegment: (name: string) => !!name && !name.includes("/"),
          listFilesDAV: async (
            _s: string,
            _signal: AbortSignal,
            folder: string[],
          ) => {
            events.push("list:" + folder.join("/"));
            return folder.length ? [] : [{ name: "年度", directory: true }];
          },
        },
        "./files-dav-write-api": {
          loadDAVMkdir: async () => {
            events.push("capability");
            return source;
          },
          createDAVDirectory: async (
            _authority: unknown,
            _signal: AbortSignal,
            selected: string,
            folder: string[],
            name: string,
          ) => {
            assert.equal(selected, source);
            events.push("create:" + [...folder, name].join("/"));
          },
        },
      },
    },
  );
  const mounted = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    authorized: true,
    session: "c".repeat(64),
    owner: "e".repeat(64),
    locale: "zh-Hans",
  });
  const find = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  try {
    assert.deepEqual(events, []);
    await find("dav-files-refresh")?.props.onClick();
    await flush();
    await find("dav-folder-open")?.props.onClick();
    await flush();
    assert.deepEqual(events, ["list:", "list:年度"]);
    const open = find("dav-mkdir-open");
    assert.ok(open);
    await open.props.onClick();
    await flush();
    assert.deepEqual(events, ["list:", "list:年度", "capability"]);
    const input = find("dav-mkdir-name");
    assert.ok(input);
    input.props["onUpdate:modelValue"]("项目 A");
    await flush();
    await find("dav-mkdir-confirm")?.props.onClick();
    await flush();
    assert.deepEqual(events, [
      "list:",
      "list:年度",
      "capability",
      "create:年度/项目 A",
      "list:年度",
    ]);
    assert.ok(find("dav-mkdir-created"));
  } finally {
    mounted.app.unmount();
  }
});

test("an old session cannot leave a WebDAV write prompt after its capability read finishes", async () => {
  let release: (value: string) => void = () => {};
  let signal: AbortSignal | undefined;
  const host = harness(
    async () => {
      throw Error("unexpected transport");
    },
    undefined,
    {
      imports: {
        "./files-dav-write-api": {
          loadDAVMkdir: (_authority: unknown, pending: AbortSignal) => {
            signal = pending;
            return new Promise<string>((resolve) => {
              release = resolve;
            });
          },
        },
      },
    },
  );
  const m = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    authorized: true,
    session: "c".repeat(64),
    owner: "e".repeat(64),
    locale: "en",
  });
  const find = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  try {
    const pending = find("dav-mkdir-open")?.props.onClick();
    assert.ok(signal);
    m.props.session = "a".repeat(64);
    await flush();
    assert.equal(signal.aborted, true);
    release("dav-" + "b".repeat(32));
    await pending;
    await flush();
    assert.equal(find("dav-mkdir-name"), undefined);
  } finally {
    m.app.unmount();
  }
});

for (const scenario of ["lost", "blocked", "owner", "switched"]) {
  test(
    "WebDAV mkdir keeps the original review boundary: " + scenario,
    async (t) => {
      const source = "dav-" + "a".repeat(32),
        session = "c".repeat(64),
        owner = "e".repeat(64);
      const host = harness(
        async () => {
          throw Error("unexpected");
        },
        undefined,
        {
          imports: { "./files-dav-api": dav, "./files-dav-write-api": writes },
        },
      );
      const m = host.mount("FileBrowserDAVPane.vue", {
        active: true,
        authorized: true,
        session,
        owner,
        blocked: false,
        locale: "en",
      });
      const node = (id: string) =>
        host.nodes().find((n) => n.props["data-testid"] === id);
      const click = async (id: string) => {
        const button = node(id);
        assert.ok(button, id);
        await button.props.onClick();
        await flush();
      };
      const before = globalThis.fetch;
      t.after(() => {
        m.app.unmount();
        globalThis.fetch = before;
        setExpectedSession("");
      });
      setExpectedSession(session);
      let observed = source,
        unavailable = false;
      let release = () => {};
      const hold = new Promise<void>((resolve) => {
        release = resolve;
      });
      const calls: string[] = [];
      const reply = (data: unknown, status = 200) => {
        const raw = JSON.stringify(data);
        return new Response(raw, {
          status,
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(Buffer.byteLength(raw)),
            "X-Happy-DAV-Source": observed,
          },
        });
      };
      globalThis.fetch = async (url, init) => {
        const route = String(url).replace("/api/files/dav-source", "");
        calls.push(route);
        if (route === "/write") return reply({ sourceId: source });
        if (route === "/write/mkdir") {
          const body = JSON.parse(String(init?.body));
          calls.push(JSON.stringify(body));
          if (scenario === "blocked" || scenario === "owner") await hold;
          return scenario === "lost" || scenario === "switched"
            ? reply({}, 503)
            : reply({ created: true }, 201);
        }
        if (route === "") return reply([{ name: "parent", directory: true }]);
        if (route === "/browse")
          return unavailable
            ? reply({}, 503)
            : reply([{ name: "new", directory: true }]);
        throw Error("unexpected");
      };
      await click("dav-files-refresh");
      await click("dav-folder-open");
      const staleOpen = node("dav-mkdir-open")!;
      await click("dav-mkdir-open");
      node("dav-mkdir-name")!.props["onUpdate:modelValue"]("new");
      await flush();
      const pending = click("dav-mkdir-confirm");
      await flush();
      assert.deepEqual(calls, [
        "",
        "/browse",
        "/write",
        "/write/mkdir",
        JSON.stringify({
          sourceId: source,
          folder: ["parent"],
          name: "new",
          confirm: true,
        }),
      ]);
      if (scenario === "owner") {
        m.props.owner = "d".repeat(64);
        await flush();
        release();
        await pending;
        assert.equal(
          !!node("dav-mkdir-unconfirmed"),
          false,
          "dav-mkdir-unconfirmed",
        );
        assert.equal(!!node("dav-mkdir-created"), false, "dav-mkdir-created");
        assert.ok(node("dav-mkdir-open"));
        assert.equal(calls.length, 5);
        return;
      }
      if (scenario === "blocked") {
        m.props.blocked = true;
        await flush();
        m.props.blocked = false;
        await flush();
        release();
      }
      await pending;
      if (scenario === "switched") {
        assert.ok(node("dav-mkdir-unconfirmed"));
        m.props.owner = "d".repeat(64);
        await flush();
        assert.equal(!!node("dav-mkdir-unconfirmed"), false);
        assert.ok(node("dav-mkdir-open"));
        assert.equal(calls.length, 5);
        return;
      }
      unavailable = true;
      await click("dav-files-refresh");
      assert.equal(!!node("dav-mkdir-open"), false, "dav-mkdir-open");
      assert.ok(node("dav-mkdir-unconfirmed"));
      m.props.blocked = true;
      await flush();
      m.props.blocked = false;
      await flush();
      await staleOpen.props.onClick();
      await flush();
      assert.equal(calls.length, 6);
      unavailable = false;
      await click("dav-folder-parent");
      assert.ok(node("dav-mkdir-unconfirmed"));
      observed = "dav-" + "b".repeat(32);
      await click("dav-folder-open");
      assert.equal(!!node("dav-mkdir-open"), false, "dav-mkdir-open");
      observed = "";
      await click("dav-files-refresh");
      assert.ok(node("dav-mkdir-unconfirmed"));
      observed = source;
      await click("dav-files-refresh");
      assert.equal(
        !!node("dav-mkdir-unconfirmed"),
        false,
        "dav-mkdir-unconfirmed",
      );
      assert.equal(!!node("dav-mkdir-created"), false, "dav-mkdir-created");
      assert.equal(!!node("dav-mkdir-confirm"), false, "dav-mkdir-confirm");
      await click("dav-mkdir-open");
      assert.equal(node("dav-mkdir-confirm")?.props.disabled, true);
      assert.deepEqual(calls.slice(5), [
        "/browse",
        "",
        "/browse",
        "/browse",
        "/browse",
        "/write",
      ]);
    },
  );
}
