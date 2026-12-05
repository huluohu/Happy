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
                  destinationFolder: string[];
                  to: string;
                  ifMatch: string;
                },
              ) => {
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
