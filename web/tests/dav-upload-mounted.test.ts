import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";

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
          listFilesDAV: async () => {
            if (++refreshes === 1) throw Error("offline");
            return [];
          },
        },
        "./files-dav-write-api": {
          loadDAVUpload: async () => ({
            sourceId: "dav-" + "c".repeat(32),
            maxBytes: 4,
          }),
          uploadDAVFile: async () => {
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
