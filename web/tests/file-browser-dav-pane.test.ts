import * as davAPI from "../src/files-dav-api.ts";
import { setExpectedSession } from "../src/api.ts";
import assert from "node:assert/strict";
import test from "node:test";
import { davFolderSegment } from "../src/files-dav-api.ts";
import { flush, harness } from "./auth-static-harness.ts";

test("DAV pane loads only on request, distinguishes failure from empty, and forgets old session results", async () => {
  let use = 0;
  let settle: (
    value: { name: string; directory: boolean }[],
  ) => void = () => {};
  let seenSignal: AbortSignal | undefined;
  const list = async (_session: string, signal: AbortSignal) => {
    use++;
    seenSignal = signal;
    if (use === 1) throw new Error("dav_source_unavailable");
    if (use === 2) return [];
    return new Promise<{ name: string; directory: boolean }[]>((r) => {
      settle = r;
    });
  };
  const host = harness(
    async () => {
      throw new Error("no default network");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          listFilesDAV: list,
          downloadFilesDAV: () => {
            throw new Error("no download expected");
          },
        },
      },
    },
  );
  const mounted = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    locale: "zh-Hans",
    session: "old",
    authorized: true,
  });
  const click = () =>
    host
      .nodes()
      .find((node) => node.props["data-testid"] === "dav-files-refresh")
      ?.props.onClick();
  const written = () =>
    host
      .nodes()
      .map((node) => node.text ?? "")
      .join(" ");
  try {
    assert.equal(use, 0);
    await click();
    await flush();
    assert.match(written(), /不可用/);
    assert.doesNotMatch(written(), /目录为空/);
    await click();
    await flush();
    assert.match(written(), /目录为空/);
    const pending = click();
    assert.equal(use, 3);
    mounted.props.session = "new";
    await flush();
    assert.equal(seenSignal?.aborted, true);
    settle([{ name: "旧会话 Q4.txt", directory: false }]);
    await pending;
    await flush();
    assert.doesNotMatch(written(), /旧会话/);
  } finally {
    mounted.app.unmount();
  }
});

test("DAV pane hands the exact selected Chinese filename and blob to the browser", async () => {
  const name = "审计 Q4.txt";
  const bytes = new Uint8Array([77, 0, 255]);
  let handed: { name: string; url: string } | null = null;
  let received: Blob | undefined;
  const released: string[] = [];
  const anchor = {
    download: "",
    href: "",
    rel: "",
    click() {
      handed = { name: this.download, url: this.href };
    },
  };
  const host = harness(
    async () => {
      throw new Error("no ambient requests");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          davFolderSegment,
          listFilesDAV: async () => [
            { name, directory: false },
            { name: "copies", directory: true },
          ],
          downloadFilesDAV: async (file: string, session: string) => {
            assert.equal(file, name);
            assert.equal(session, "active-session");
            return new Blob([bytes]);
          },
        },
      },
      globals: {
        URL: {
          createObjectURL(blob: Blob) {
            received = blob;
            return "blob:happy-dav-test";
          },
          revokeObjectURL(url: string) {
            released.push(url);
          },
        },
        document: { createElement: () => anchor },
      },
    },
  );
  const mounted = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    locale: "en",
    session: "active-session",
    authorized: true,
  });
  try {
    const refresh = host
      .nodes()
      .find((n) => n.props["data-testid"] === "dav-files-refresh");
    assert.ok(refresh);
    await refresh.props.onClick();
    await flush();
    const download = host
      .nodes()
      .find((n) => n.props["aria-label"] === "Download original: " + name);
    assert.ok(download);
    await download.props.onClick();
    await flush();
    assert.deepEqual(handed, { name, url: "blob:happy-dav-test" });
    assert.ok(received);
    assert.deepEqual(new Uint8Array(await received.arrayBuffer()), bytes);
    assert.ok(
      host.nodes().some((n) => n.text?.includes("saving is not verified")),
    );
  } finally {
    mounted.app.unmount();
  }
  assert.deepEqual(released, ["blob:happy-dav-test"]);
});

test("DAV pane clears the stale listing and explains denied upstream access", async () => {
  const name = "之前可见的报告.pdf";
  const host = harness(
    async () => {
      throw new Error("no ambient requests");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          listFilesDAV: async () => [{ name, directory: false }],
          downloadFilesDAV: async () => {
            throw new Error("dav_source_access_denied");
          },
        },
      },
    },
  );
  const mounted = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    locale: "zh-Hans",
    session: "active-session",
    authorized: true,
  });
  try {
    await host
      .nodes()
      .find((n) => n.props["data-testid"] === "dav-files-refresh")
      ?.props.onClick();
    await flush();
    const download = host
      .nodes()
      .find((n) => String(n.props["aria-label"]).endsWith(name));
    assert.ok(download);
    await download.props.onClick();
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
  } finally {
    mounted.app.unmount();
  }
});

test("DAV pane opens nested folders, downloads within them, and returns one level", async () => {
  const seen: string[][] = [];
  const host = harness(
    async () => {
      throw Error("unexpected network");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          davFolderSegment,
          listFilesDAV: async (_s: string, _a: AbortSignal, path: string[]) => {
            seen.push(Array.from(path));
            return path.length === 0
              ? [{ name: "年度", directory: true }]
              : path.length === 1
                ? [
                    { name: "Q4", directory: true },
                    { name: "%252f", directory: true },
                  ]
                : [{ name: "报告.txt", directory: false }];
          },
          downloadFilesDAV: async (
            name: string,
            _s: string,
            _a: AbortSignal,
            path: string[],
          ) => {
            assert.equal(name, "报告.txt");
            assert.deepEqual(Array.from(path), ["年度", "Q4"]);
            throw Error("dav_source_unavailable");
          },
        },
      },
    },
  );
  const mounted = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    authorized: true,
    locale: "zh-Hans",
    session: "current",
  });
  const button = (key: string) =>
    host.nodes().find((n) => n.props["data-testid"] === key);
  try {
    await button("dav-files-refresh")?.props.onClick();
    await flush();
    await button("dav-folder-open")?.props.onClick();
    await flush();
    assert.equal(
      host.nodes().filter((n) => n.props["data-testid"] === "dav-folder-open")
        .length,
      1,
    );
    await button("dav-folder-open")?.props.onClick();
    await flush();
    const download = host
      .nodes()
      .find((n) => String(n.props["aria-label"]).endsWith("报告.txt"));
    assert.ok(download);
    await download.props.onClick();
    await flush();
    assert.ok(host.nodes().some((n) => n.props.role === "alert"));
    await button("dav-folder-parent")?.props.onClick();
    await flush();
    assert.deepEqual(seen, [[], ["年度"], ["年度", "Q4"], ["年度"]]);
  } finally {
    mounted.app.unmount();
  }
});

test("a registered WebDAV file download stays bound to the source seen in its directory listing", async () => {
  const source = "dav-" + "a".repeat(32);
  const name = "Quarterly.txt";
  const requested: unknown[][] = [];
  const host = harness(
    async () => {
      throw Error("unexpected management request");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          davFolderSegment,
          listFilesDAV: async (
            _session: string,
            _signal: AbortSignal,
            _folder: string[],
            pinned: string | undefined,
            observe: (id: string) => void,
          ) => {
            assert.equal(
              pinned,
              undefined,
              "this view did not manually select a catalog source",
            );
            observe(source);
            return [{ name, directory: false, etag: '"v1"' }];
          },
          downloadFilesDAV: async (
            file: string,
            _session: string,
            _signal: AbortSignal,
            folder: string[],
            pinned: string | undefined,
            validator: string,
          ) => {
            requested.push([file, [...folder], pinned, validator]);
            throw Error("dav_source_changed");
          },
        },
      },
    },
  );
  const view = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    authorized: true,
    locale: "en",
    session: "current",
  });
  try {
    const byTestId = (id: string) =>
      host.nodes().find((n) => n.props["data-testid"] === id);
    const refresh = byTestId("dav-files-refresh");
    assert.ok(refresh);
    await refresh.props.onClick();
    await flush();
    const download = host
      .nodes()
      .find((n) => String(n.props["aria-label"]).endsWith(name));
    assert.ok(download);
    await download.props.onClick();
    await flush();
    assert.deepEqual(JSON.parse(JSON.stringify(requested)), [
      [name, [], source, '"v1"'],
    ]);
    assert.equal(
      host.nodes().some((n) => String(n.props["aria-label"]).endsWith(name)),
      false,
    );
    assert.equal(byTestId("dav-files-refresh")?.props.disabled, true);
  } finally {
    view.app.unmount();
  }
});

test("DAV quota is requested explicitly, shows provider state and discards expired session results", async () => {
  let calls = 0;
  let pending: AbortSignal | undefined;
  let resolve: (value: {
    usedBytes: string;
    availableBytes: string;
  }) => void = () => {};
  const host = harness(
    async () => {
      throw new Error("unexpected ambient request");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          davFolderSegment,
          listFilesDAV: async () => [],
          quotaFilesDAV: async (_session: string, signal: AbortSignal) => {
            calls++;
            if (calls === 1) return { usedBytes: "7", availableBytes: "0" };
            if (calls === 2)
              return { usedBytes: "7", availableState: "unlimited" };
            pending = signal;
            return new Promise((done) => {
              resolve = done;
            });
          },
        },
      },
    },
  );
  const mounted = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    authorized: true,
    session: "old",
    locale: "en",
  });
  const click = () =>
    host
      .nodes()
      .find((node) => node.props["data-testid"] === "dav-files-quota")
      ?.props.onClick();
  const content = () =>
    host
      .nodes()
      .map((node) => node.text ?? "")
      .join(" ");
  try {
    assert.equal(calls, 0);
    await click();
    await flush();
    assert.equal(calls, 1);
    assert.match(content(), /0 B/);
    mounted.props.locale = "zh-Hans";
    await flush();
    assert.equal(calls, 1);
    await click();
    await flush();
    assert.match(content(), /不限额/);
    assert.doesNotMatch(content(), /0 B/);
    const read = click();
    assert.equal(calls, 3);
    mounted.props.session = "new";
    await flush();
    assert.equal(pending?.aborted, true);
    resolve({ usedBytes: "666", availableBytes: "9" });
    await read;
    await flush();
    assert.doesNotMatch(content(), /666 B|不限额/);
  } finally {
    mounted.app.unmount();
  }
});

test("DAV pane downloads the visible version only and refreshes after it changes", async () => {
  const name = "季度报告.txt";
  let status = 1;
  const tags: string[] = [];
  const host = harness(
    async () => {
      throw new Error("no ambient requests");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          listFilesDAV: async () => [
            { name, directory: false, etag: `"v${status}"` },
          ],
          downloadFilesDAV: async (
            _name: string,
            _session: string,
            _signal: AbortSignal,
            _folder: string[],
            _source: string | undefined,
            tag: string,
          ) => {
            tags.push(tag);
            throw new Error("dav_source_revision_changed");
          },
        },
      },
    },
  );
  const mounted = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    locale: "zh-Hans",
    session: "active-session",
    authorized: true,
  });
  const refresh = () =>
    host.nodes().find((n) => n.props["data-testid"] === "dav-files-refresh");
  const download = () =>
    host.nodes().find((n) => String(n.props["aria-label"]).endsWith(name));
  try {
    await refresh()?.props.onClick();
    await flush();
    assert.ok(download());
    await download()?.props.onClick();
    await flush();
    assert.deepEqual(tags, ['"v1"']);
    assert.ok(
      host
        .nodes()
        .some(
          (n) => n.props.role === "alert" && n.text?.includes("请刷新目录"),
        ),
    );
    assert.equal(download(), undefined);
    status = 2;
    await refresh()?.props.onClick();
    await flush();
    assert.ok(download());
    await download()?.props.onClick();
    assert.deepEqual(tags, ['"v1"', '"v2"']);
  } finally {
    mounted.app.unmount();
  }
});

test("DAV pane saves a registered folder ZIP and never hands off a retired session response", async () => {
  const source = "dav-" + "f".repeat(32);
  const archive = new Blob(["verified archive fixture"], {
    type: "application/zip",
  });
  let requestSignal: AbortSignal | undefined;
  let complete: (blob: Blob) => void = () => {};
  let downloads = 0;
  let created = 0;
  const revoked: string[] = [];
  const saved: string[] = [];
  const anchor = {
    download: "",
    click() {
      saved.push(this.download);
    },
  };
  const host = harness(
    async () => {
      throw Error("no ambient requests");
    },
    undefined,
    {
      imports: {
        "./files-dav-api": {
          listFilesDAV: async (
            _session: string,
            _signal: AbortSignal,
            _folder: readonly string[],
            _source: string | undefined,
            observe: (id: string) => void,
          ) => {
            observe(source);
            return [{ name: "审计.bin", directory: false, etag: '"v1"' }];
          },
          downloadDAVSnapshot: async (
            session: string,
            signal: AbortSignal,
            folder: readonly string[],
            id: string,
            tree: boolean,
          ) => {
            assert.equal(session, "first");
            assert.equal(id, source);
            assert.deepEqual(Array.from(folder), []);
            requestSignal = signal;
            downloads++;
            assert.equal(tree, downloads !== 1);
            if (downloads <= 2) return archive;
            return new Promise<Blob>((resolve) => {
              complete = resolve;
            });
          },
        },
      },
      globals: {
        URL: {
          createObjectURL(blob: Blob) {
            assert.equal(blob, archive);
            return "blob:export-" + ++created;
          },
          revokeObjectURL(url: string) {
            revoked.push(url);
          },
        },
        document: { createElement: () => anchor },
      },
    },
  );
  const mounted = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    locale: "zh-Hans",
    authorized: true,
    session: "first",
  });
  const control = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  try {
    assert.equal(control("dav-folder-export"), undefined);
    await control("dav-files-refresh")?.props.onClick();
    await flush();
    const button = control("dav-folder-export");
    assert.ok(button);
    await button.props.onClick();
    assert.deepEqual(saved, ["happy-webdav.zip"]);
    const tree = control("dav-tree-export");
    assert.ok(tree);
    await tree.props.onClick();
    assert.deepEqual(saved, ["happy-webdav.zip", "happy-webdav-tree.zip"]);
    const pending = tree.props.onClick();
    mounted.props.session = "next";
    await flush();
    assert.equal(requestSignal?.aborted, true);
    assert.deepEqual(revoked, ["blob:export-1", "blob:export-2"]);
    complete(archive);
    await pending;
    await flush();
    assert.deepEqual(saved, ["happy-webdav.zip", "happy-webdav-tree.zip"]);
    assert.equal(control("dav-folder-export"), undefined);
    assert.equal(control("dav-tree-export"), undefined);
  } finally {
    mounted.app.unmount();
  }
});

for (const step of [
  "open",
  "parent",
  "quota",
  "retry",
  "switched response",
  "same source",
]) {
  test(
    "WebDAV folder navigation keeps the observed source: " + step,
    async (t) => {
      const a = "dav-" + "a".repeat(32),
        b = "dav-" + "b".repeat(32);
      const session = "c".repeat(64);
      let current = a,
        offline = false;
      const requests: [string, string | null, string[]][] = [];
      const saves: string[] = [];
      const host = harness(
        async () => {
          throw Error("unexpected transport");
        },
        undefined,
        {
          imports: { "./files-dav-api": davAPI },
          globals: {
            URL: {
              createObjectURL: () => "blob:archive",
              revokeObjectURL() {},
            },
            document: {
              createElement: () => ({
                download: "",
                click() {
                  saves.push(this.download);
                },
              }),
            },
          },
        },
      );
      const view = host.mount("FileBrowserDAVPane.vue", {
        active: true,
        authorized: true,
        session,
        locale: "en",
      });
      setExpectedSession(session);
      t.after(() => {
        view.app.unmount();
        setExpectedSession("");
      });
      t.mock.method(
        globalThis,
        "fetch",
        async (url: string, init: RequestInit) => {
          const headers = new Headers(init.headers);
          const stamp = headers.get("X-Happy-DAV-Source");
          const path = url.replace("/api/files/dav-source", "");
          const body = JSON.parse(String(init.body ?? "{}"));
          requests.push([path, stamp, body.folder ?? []]);
          assert.equal(headers.get("X-Happy-Session"), session);
          if (offline) return new Response(null, { status: 503 });
          if (stamp && stamp !== current && step !== "switched response")
            return new Response(null, { status: 409 });
          const zip = path === "/snapshot";
          const bytes = zip
            ? new Uint8Array([80, 75, 5, 6, ...new Array(18).fill(0)])
            : new TextEncoder().encode(
                JSON.stringify(
                  path === "/quota"
                    ? { usedBytes: "444", availableBytes: "555" }
                    : !path
                      ? [{ name: "reports", directory: true }]
                      : [
                          {
                            name: current === a ? "first" : "other",
                            directory: false,
                          },
                        ],
                ),
              );
          return new Response(bytes, {
            headers: {
              "X-Happy-DAV-Source": current,
              "Content-Type": zip ? "application/zip" : "application/json",
              "Content-Length": String(bytes.length),
            },
          });
        },
      );
      const get = (id: string) =>
        host.nodes().find((n) => n.props["data-testid"] === "dav-" + id);
      const run = async (id: string) => {
        const n = get(id);
        assert.ok(n, id);
        assert.notEqual(n.props.disabled, true, id);
        await n.props.onClick();
        await flush();
      };
      await run("files-refresh");
      const oldArchive = get("tree-export")!.props.onClick;
      const oldEntry = get("folder-open")!.props.onClick;
      if (step !== "open" && step !== "switched response")
        await run("folder-open");
      if (step === "same source") {
        await run("files-quota");
        await run("folder-export");
        await run("folder-parent");
        assert.deepEqual(requests, [
          ["", null, []],
          ["/browse", a, ["reports"]],
          ["/quota", a, ["reports"]],
          ["/snapshot", a, ["reports"]],
          ["", a, []],
        ]);
        assert.deepEqual(saves, ["happy-webdav.zip"]);
        return;
      }
      if (step === "retry") {
        offline = true;
        await run("files-refresh");
        offline = false;
      }
      current = b;
      await run(
        step === "parent"
          ? "folder-parent"
          : step === "quota"
            ? "files-quota"
            : step === "retry"
              ? "files-refresh"
              : "folder-open",
      );
      assert.ok(requests.slice(1).every(([, stamp]) => stamp === a));
      assert.equal(get("folder-export"), undefined);
      assert.equal(get("tree-export"), undefined);
      assert.ok(
        !host
          .nodes()
          .some((n) => n.text?.includes("other") || n.text?.includes("444 B")),
      );
      const before = requests.length;
      await run(step === "parent" ? "files-refresh" : "folder-root");
      assert.deepEqual(requests.slice(before), [["", null, []]]);
      await oldArchive();
      await oldEntry();
      await flush();
      assert.equal(requests.length, before + 1);
      await run("folder-open");
      assert.deepEqual(requests.at(-1), ["/browse", b, ["reports"]]);
      assert.ok(get("tree-export"));
      assert.deepEqual(saves, []);
    },
  );
}
