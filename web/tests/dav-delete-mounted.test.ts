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
