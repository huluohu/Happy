import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";

test("owner switches one reviewed WebDAV source, drops an in-flight old list and polls only on request", async () => {
  const one = {
    id: "dav-" + "a".repeat(32),
    collection: "https://localhost:19474/same/",
    caSha256: "a".repeat(64),
    privateLan: false,
  };
  const two = {
    id: "dav-" + "b".repeat(32),
    collection: "https://localhost:19475/same/",
    caSha256: "b".repeat(64),
    privateLan: false,
  };
  const before = {
    active: one.id,
    sources: [one, two],
    revision: 4,
    editable: true,
  };
  const after = { ...before, active: two.id, revision: 5 };
  const events: string[] = [];
  const sources: (string | undefined)[] = [];
  let old: AbortSignal | undefined;
  let settle: (
    value: { name: string; directory: boolean }[],
  ) => void = () => {};
  const host = harness(
    async () => {
      throw Error("unexpected transport");
    },
    undefined,
    {
      components: ["./DAVCatalogPanel.vue"],
      imports: {
        "./files-dav-catalog-api": {
          loadDAVCatalog: async () => {
            events.push("status");
            return before;
          },
          previewDAVCatalog: async (draft: {
            operation: string;
            sourceId: string;
          }) => {
            assert.equal(draft.operation, "select");
            assert.equal(draft.sourceId, two.id);
            events.push("preview");
            return {
              id: "d".repeat(48),
              operation: "select",
              source: two,
              revision: 4,
              expires: "2030-01-01T00:00:00Z",
            };
          },
          commitDAVCatalog: async () => {
            events.push("commit");
            return after;
          },
          matchesDAVCatalogResult: () => true,
        },
        "./files-dav-api": {
          listFilesDAV: (
            _session: string,
            signal: AbortSignal,
            _folder: string[],
            source?: string,
          ) => {
            sources.push(source);
            if (source === one.id) {
              old = signal;
              return new Promise((ok) => {
                settle = ok;
              });
            }
            return Promise.resolve([
              { name: "Source B audit", directory: false },
            ]);
          },
        },
      },
    },
  );
  const mounted = host.mount("FileBrowserDAVPane.vue", {
    active: true,
    authorized: true,
    locale: "en",
    session: "c".repeat(64),
    owner: "e".repeat(64),
  });
  const button = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  try {
    assert.deepEqual(events, []);
    await button("dav-catalog-check")?.props.onClick();
    await flush();
    assert.deepEqual(events, ["status"]);
    const oldRead = button("dav-files-refresh")?.props.onClick();
    assert.deepEqual(sources, [one.id]);
    const select = host
      .nodes()
      .find(
        (n) => n.props["aria-label"] === "Use this source: " + two.collection,
      );
    assert.ok(select);
    await select.props.onClick();
    await flush();
    assert.deepEqual(events, ["status", "preview"]);
    const approve = host
      .nodes()
      .find(
        (n) =>
          n.type === "button" &&
          n.props.class === "primary" &&
          n.text === "Use this source",
      );
    assert.ok(approve);
    await approve.props.onClick();
    await flush();
    assert.equal(old?.aborted, true);
    settle([{ name: "stale source A", directory: false }]);
    await oldRead;
    await button("dav-files-refresh")?.props.onClick();
    await flush();
    const text = host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
    assert.match(text, /Source B audit/);
    assert.doesNotMatch(text, /stale source A/);
    assert.deepEqual(sources, [one.id, two.id]);
    assert.deepEqual(events, ["status", "preview", "commit"]);
  } finally {
    mounted.app.unmount();
  }
});
