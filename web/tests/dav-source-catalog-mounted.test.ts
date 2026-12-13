import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness, set } from "./auth-static-harness.ts";
import { setExpectedSession } from "../src/api.ts";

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
            observe?: (id: string | undefined) => void,
          ) => {
            sources.push(source);
            if (source === one.id) {
              old = signal;
              return new Promise((ok) => {
                settle = ok;
              });
            }
            observe?.(source);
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
    await flush();
    for (const action of ["dav-upload-open", "dav-mkdir-open"])
      assert.equal(button(action)?.props.disabled, true);
    await button("dav-files-refresh")?.props.onClick();
    await flush();
    for (const action of ["dav-upload-open", "dav-mkdir-open"])
      assert.equal(button(action)?.props.disabled, false);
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

for (const outcome of [
  "add",
  "select",
  "forget",
  "revision",
  "trust",
  "pin",
  "retry",
  "forbidden",
  "readonly",
  "blocked",
  "owner",
])
  test(
    "catalog rechecks a lost response locally without replay: " + outcome,
    async () => {
      const operation =
        outcome === "add" || outcome === "forget" ? outcome : "select";
      const owner = "a".repeat(64),
        session = "b".repeat(64),
        id = "c".repeat(48);
      const one = {
        id: "dav-" + "1".repeat(32),
        collection: "https://localhost:19474/one/",
        privateLan: false,
        caSha256: "1".repeat(64),
      };
      const two = {
        id: "dav-" + "2".repeat(32),
        collection: "https://localhost:19475/two/",
        privateLan: false,
        caSha256: "2".repeat(64),
      };
      const pinned = {
        id: "dav-" + "3".repeat(32),
        collection: "https://nas.example.test:443/test/",
        privateLan: true,
        privateIP: "192.168.10.11",
        caSha256: "3".repeat(64),
      };
      const before = {
        active: one.id,
        revision: 4,
        editable: true,
        sources: operation === "add" ? [one, pinned] : [one, two, pinned],
      };
      const after = {
        active: operation === "select" ? two.id : one.id,
        revision: outcome === "revision" ? 6 : 5,
        editable: outcome !== "readonly",
        sources:
          operation === "forget"
            ? [one, pinned]
            : [
                one,
                two,
                {
                  ...pinned,
                  ...(outcome === "trust" ? { caSha256: "4".repeat(64) } : {}),
                  ...(outcome === "pin" ? { privateIP: "192.168.10.12" } : {}),
                },
              ],
      };
      const host = harness(async () => {
        throw Error("unexpected transport");
      });
      const mounted = host.mount("DAVCatalogPanel.vue", {
        active: true,
        owner,
        session,
        locale: "en",
      });
      const original = globalThis.fetch;
      const calls: string[] = [];
      let release!: () => void;
      const path = "/api/files/dav-source/registry/catalog";
      const reply = (data: unknown) => {
        const raw = JSON.stringify(data);
        return new Response(raw, {
          headers: {
            "Content-Type": "application/json",
            "Content-Length": String(new TextEncoder().encode(raw).length),
          },
        });
      };
      setExpectedSession(session);
      globalThis.fetch = async (url, init) => {
        calls.push(init?.method + " " + url);
        const headers = new Headers(init?.headers);
        if (
          headers.get("X-Happy-Session") !== session ||
          headers.get("X-Happy-Owner") !== owner
        )
          throw Error("unexpected authority");
        if (url === path && init?.method === "GET") {
          if (calls.length === 1) return reply(before);
          if (calls.length === 4 && outcome === "owner")
            await new Promise<void>((resolve) => {
              release = resolve;
            });
          if (calls.length === 4 && ["retry", "forbidden"].includes(outcome))
            return new Response(null, {
              status: outcome === "retry" ? 503 : 403,
            });
          return reply(after);
        }
        if (url === path + "/preview")
          return reply({
            id,
            revision: 4,
            operation,
            source: two,
            expires: "2030-01-01T00:00:00Z",
          });
        if (
          url === path + "/commit" &&
          init?.body === JSON.stringify({ planId: id, confirm: true })
        )
          throw Error("lost fixture response");
        throw Error("unexpected operation");
      };
      const check = () =>
        host
          .nodes()
          .find((n) => n.props["data-testid"] === "dav-catalog-check")!;
      const notice = () =>
        host
          .nodes()
          .find((n) => n.props["data-testid"] === "dav-catalog-readback");
      const visible = () =>
        host
          .nodes()
          .map((n) => n.text ?? "")
          .join(" ");
      try {
        await check().props.onClick();
        await flush();
        if (operation === "add") {
          await set(
            host.nodes().find((n) => n.props.type === "url")!,
            two.collection,
          );
          await set(
            host.nodes().find((n) => n.type === "textarea")!,
            "fixture-only-ca",
          );
          await host
            .nodes()
            .find((n) => n.type === "form")!
            .props.onSubmit({ preventDefault() {} });
        } else {
          const label =
            operation === "select"
              ? "Use this source"
              : "Forget this registration";
          await host
            .nodes()
            .find(
              (n) => n.props["aria-label"] === label + ": " + two.collection,
            )!
            .props.onClick();
        }
        await flush();
        const execute = host
          .nodes()
          .find(
            (n) =>
              n.type === "button" &&
              n.props.class === (operation === "forget" ? "danger" : "primary"),
          );
        assert.ok(execute);
        await execute.props.onClick();
        await flush();
        assert.match(visible(), /unconfirmed/);
        assert.deepEqual(calls, [
          "GET " + path,
          "POST " + path + "/preview",
          "POST " + path + "/commit",
        ]);
        if (outcome === "blocked") {
          mounted.props.blocked = true;
          await flush();
          mounted.props.blocked = false;
          await flush();
        }
        const pending = check().props.onClick();
        if (outcome === "owner") {
          mounted.props.owner = "f".repeat(64);
          await flush();
          release();
        }
        await pending;
        await flush();
        if (outcome === "forbidden" || outcome === "retry") {
          assert.ok(!notice());
          if (outcome === "retry") assert.match(visible(), /unconfirmed/);
          await check().props.onClick();
          await flush();
        }
        if (outcome === "add")
          assert.ok(!host.nodes().find((n) => n.type === "textarea")?.value);
        if (["forbidden", "owner", "readonly", "blocked"].includes(outcome)) {
          assert.ok(!notice());
          if (outcome === "owner")
            assert.ok(!visible().includes(two.collection));
        } else {
          const match = !["revision", "trust", "pin"].includes(outcome);
          assert.equal(
            notice()?.props["data-result"],
            match ? "matches" : "different",
          );
          assert.match(visible(), /original request is still unconfirmed/);
          assert.ok(visible().includes(two.collection));
          assert.ok(!visible().includes("fixture-only-ca"));
        }
        assert.deepEqual(
          calls.slice(3),
          Array(outcome === "forbidden" || outcome === "retry" ? 2 : 1).fill(
            "GET " + path,
          ),
        );
      } finally {
        globalThis.fetch = original;
        setExpectedSession("");
        mounted.app.unmount();
      }
    },
  );
