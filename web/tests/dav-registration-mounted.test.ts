import assert from "node:assert/strict";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import { flush, harness } from "./auth-static-harness.ts";

for (const named of [false, true]) {
  test(`DAV ${named ? "named" : "literal"} registration reads status, reviews the exact scope and only commits on confirmation`, async () => {
    const seen: string[] = [];
    const collection = named
      ? "https://nas.private.test:443/archives/"
      : "https://127.0.0.1:18443/archives/";
    const privateIP = "192.168.12.36";
    const scoped = named
      ? { privateLan: true, privateIP }
      : { privateLan: false };
    const caSha256 = "a".repeat(64);
    const id = "b".repeat(48);
    const host = harness(
      async () => {
        throw new Error("unexpected ambient call");
      },
      undefined,
      {
        components: ["./ApprovalReview.vue"],
        imports: {
          "./files-dav-registry-api": {
            davRegistryStatus: async () => {
              seen.push("status");
              return { configured: false, privateLan: false };
            },
            previewDAVRegistry: async (draft: {
              collection: string;
              caPEM: string;
              privateLan: boolean;
              privateIP?: string;
            }) => {
              seen.push("preview");
              assert.equal(draft.collection, collection);
              assert.equal(draft.caPEM, "known-ca-content");
              assert.equal(draft.privateIP, named ? privateIP : undefined);
              assert.equal(draft.privateLan, named);
              return {
                id,
                configured: false,
                collection,
                caSha256,
                ...scoped,
                expires: new Date(Date.now() + 120000).toISOString(),
              };
            },
            commitDAVRegistry: async (plan: string) => {
              assert.equal(plan, id);
              seen.push("commit");
              return {
                configured: true,
                collection,
                caSha256,
                ...scoped,
              };
            },
          },
        },
      },
    );
    const mounted = host.mount("DAVRegistrationPanel.vue", {
      active: true,
      session: "owned-session",
      locale: "zh-Hans",
    });
    const pick = (id: string) =>
      host.nodes().find((n) => n.props["data-testid"] === id);
    const body = () =>
      host
        .nodes()
        .map((n) => n.text ?? "")
        .join(" ");
    try {
      assert.deepEqual(seen, []);
      await pick("dav-registry-open")?.props.onClick();
      await flush();
      pick("dav-registry-collection")?.props["onUpdate:modelValue"](collection);
      pick("dav-registry-ca")?.props["onUpdate:modelValue"]("known-ca-content");
      if (named) {
        assert.equal(pick("dav-registry-pinned-ip"), undefined);
        pick("dav-registry-lan")?.props["onUpdate:modelValue"](true);
        await flush();
        const ipField = pick("dav-registry-pinned-ip");
        assert.ok(ipField);
        ipField.props["onUpdate:modelValue"](privateIP);
      }
      await pick("dav-registry-form")?.props.onSubmit({ preventDefault() {} });
      await flush();
      assert.deepEqual(seen, ["status", "preview"]);
      assert.match(body(), new RegExp(caSha256));
      if (named)
        assert.ok(
          body().includes(privateIP),
          "confirmation lost the pinned IP",
        );
      const approve = host
        .nodes()
        .find((n) => n.type === "button" && n.text?.includes("确认登记"));
      assert.ok(approve);
      await approve.props.onClick();
      await flush();
      assert.deepEqual(seen, ["status", "preview", "commit"]);
      assert.match(body(), /已登记/);
      if (named)
        assert.ok(body().includes(privateIP), "saved source hid its pinned IP");
    } finally {
      mounted.app.unmount();
    }
  });
}

test("an unconfirmed DAV write offers only a status read and never resends the approval", async () => {
  const seen: string[] = [];
  const collection = "https://127.0.0.1:18443/private/";
  const caSha256 = "f".repeat(64);
  const saved = { configured: true, collection, caSha256, privateLan: false };
  const host = harness(
    async () => {
      throw new Error("ambient request");
    },
    undefined,
    {
      components: ["./ApprovalReview.vue"],
      imports: {
        "./files-dav-registry-api": {
          davRegistryStatus: async () => {
            seen.push("status");
            return seen.length === 1
              ? { configured: false, privateLan: false }
              : saved;
          },
          previewDAVRegistry: async () => {
            seen.push("preview");
            return {
              ...saved,
              configured: false,
              id: "c".repeat(48),
              expires: new Date(Date.now() + 120000).toISOString(),
            };
          },
          commitDAVRegistry: async () => {
            seen.push("commit");
            throw Error("request-ended-before-receipt");
          },
        },
      },
    },
  );
  const mounted = host.mount("DAVRegistrationPanel.vue", {
    active: true,
    session: "owned-session",
    locale: "zh-Hans",
  });
  const pick = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  const body = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  try {
    await pick("dav-registry-open")?.props.onClick();
    await flush();
    pick("dav-registry-collection")?.props["onUpdate:modelValue"](collection);
    pick("dav-registry-ca")?.props["onUpdate:modelValue"]("approved CA");
    await pick("dav-registry-form")?.props.onSubmit({ preventDefault() {} });
    await flush();
    const found = host
      .nodes()
      .find((n) => n.type === "button" && n.text?.includes("确认登记"));
    assert.ok(found);
    await found.props.onClick();
    await flush();
    assert.match(body(), /不要直接重试/);
    assert.equal(pick("dav-registry-form"), undefined);
    assert.deepEqual(seen, ["status", "preview", "commit"]);
    await pick("dav-registry-reload")?.props.onClick();
    await flush();
    assert.deepEqual(seen, ["status", "preview", "commit", "status"]);
    assert.match(body(), /已登记来源/);
  } finally {
    mounted.app.unmount();
  }
});

test("WebDAV registry reload retires old approval, recovers unsent fields, and only reads back an unknown commit", async (t) => {
  const session = "1".repeat(64);
  const old = globalThis.fetch;
  const seen: string[] = [];
  const collection = "https://127.0.0.1:18443/private/";
  const caSha256 = "b".repeat(64);
  const saved = { configured: true, privateLan: false, collection, caSha256 };
  const blank = { configured: false, privateLan: false };
  let status = 200,
    configured = false;
  let plan = 0;
  const host = harness(async () => {
    throw Error("unexpected ambient call");
  });
  const mounted = host.mount("DAVRegistrationPanel.vue", {
    active: true,
    session,
    locale: "zh-Hans",
  });
  setExpectedSession(session);
  t.after(() => {
    mounted.app.unmount();
    globalThis.fetch = old;
    setExpectedSession("");
  });
  globalThis.fetch = async (url, init) => {
    const route = String(url).slice("/api/files/dav-source/registry".length);
    seen.push(init?.method + route);
    assert.equal(new Headers(init?.headers).get("X-Happy-Session"), session);
    function json(value: unknown, code = 200) {
      const body = JSON.stringify(value);
      return new Response(body, {
        status: code,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(body)),
        },
      });
    }
    if (!route) return json(configured ? saved : blank, status);
    if (route === "/preview") {
      assert.deepEqual(JSON.parse(String(init?.body)), {
        collection,
        caPEM: "owned CA",
        privateLan: false,
      });
      return json({
        ...saved,
        configured: false,
        id: String(++plan).repeat(48),
        expires: new Date(Date.now() + 120000).toISOString(),
      });
    }
    assert.equal(route, "/commit");
    assert.deepEqual(JSON.parse(String(init?.body)), {
      planId: "2".repeat(48),
      confirm: true,
    });
    return json({}, 503);
  };
  const node = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "dav-registry-" + id);
  const text = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  const confirm = () =>
    host
      .nodes()
      .find((n) => n.type === "button" && n.text?.includes("确认登记"));
  async function read(code: number) {
    status = code;
    await (node("reload") ?? node("open"))!.props.onClick();
    await flush();
  }
  async function preview() {
    await node("form")!.props.onSubmit({ preventDefault() {} });
    await flush();
    assert.ok(confirm());
  }
  await read(200);
  node("collection")!.props["onUpdate:modelValue"](collection);
  node("ca")!.props["onUpdate:modelValue"]("owned CA");
  await preview();
  const prior = confirm()!;
  await read(503);
  assert.ok(!confirm(), "stale approval should be retired");
  assert.ok(!node("form"));
  assert.ok(!text().includes(caSha256));
  await prior.props.onClick();
  assert.deepEqual(seen, ["GET", "POST/preview", "GET"]);
  await read(200);
  assert.equal(node("collection")!.value, collection);
  assert.equal(node("ca")!.value, "owned CA");
  await preview();
  await confirm()!.props.onClick();
  await flush();
  assert.match(text(), /不要直接重试/);
  await read(503);
  assert.match(text(), /不要直接重试/);
  assert.ok(!node("form"));
  configured = true;
  await read(200);
  assert.ok(text().includes(caSha256));
  assert.ok(text().includes(collection));
  await read(403);
  assert.ok(!text().includes(collection));
  assert.ok(!text().includes(caSha256));
  configured = false;
  await read(200);
  node("collection")!.props["onUpdate:modelValue"](collection);
  node("ca")!.props["onUpdate:modelValue"]("owned CA");
  await read(403);
  await read(200);
  assert.equal(node("collection")!.value, "");
  assert.equal(node("ca")!.value, "");
  assert.deepEqual(
    seen.filter((s) => s.startsWith("POST")),
    ["POST/preview", "POST/preview", "POST/commit"],
  );
});
