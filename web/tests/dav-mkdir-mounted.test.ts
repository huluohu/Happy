import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";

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
