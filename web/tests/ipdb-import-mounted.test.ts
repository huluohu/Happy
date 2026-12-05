import test from "node:test";
import assert from "node:assert/strict";
import { messages } from "../src/locales.ts";
import { locales } from "../src/preferences.ts";
import { click, flush, harness, set, type N } from "./auth-static-harness.ts";

async function setup(t: test.TestContext) {
  const calls: { path: string; body: unknown }[] = [];
  let finishRead: (() => void) | null = null;
  class Reader {
    result = "";
    onload?: () => void;
    onabort?: () => void;
    readAsDataURL() {
      finishRead = () => {
        this.result = "data:application/octet-stream;base64,YQ==";
        this.onload?.();
      };
    }
    abort() {
      this.onabort?.();
    }
  }
  const h = harness(
    async (path, body) => {
      calls.push({ path, body: structuredClone(body) });
      return {
        id: "mock-ipdb-plan",
        operation: "ipdb.configure",
        version: 7,
        expires: new Date(Date.now() + 60_000).toISOString(),
        after: { kind: "ipdb", name: "example-fixture", enabled: true },
      };
    },
    undefined,
    { globals: { FileReader: Reader } },
  );
  const v = h.mount("IPDatabaseView.vue", {
    active: true,
    state: {
      version: 7,
      identityVersion: 3,
      sessionStamp: "a".repeat(64),
      ownerStamp: "c".repeat(64),
      canWrite: true,
      services: [],
      jobs: [],
      snapshots: [],
      runtime: {},
    },
    locale: "en",
    blocked: false,
  });
  t.after(() => v.app.unmount());
  await flush();
  await set(h.id("ipdb-name"), "example-fixture");
  await set(h.id("ipdb-source"), "Owned example");
  await set(h.id("ipdb-license"), "Fixture");
  const input = h.id("ipdb-file");
  input.props.onChange({ target: { files: [{ size: 524544 }] } });
  await flush();
  const form = h.nodes().find((n) => n.type === "form" && n.contains(input))!;
  return {
    calls,
    h,
    v,
    start() {
      return form.props.onSubmit({ preventDefault() {} });
    },
    finish() {
      assert.ok(finishRead, "file read started");
      finishRead();
    },
  };
}

test("IPDB import previews the explicitly selected current local file once", async (t) => {
  const x = await setup(t);
  const done = x.start();
  assert.deepEqual(x.calls, []);
  // App mirrors this view's pending operation into its aggregate blocked prop.
  x.v.props.blocked = true;
  await flush();
  x.finish();
  await done;
  await flush();
  assert.ok(x.h.id("ipdb-review"), "existing approval view is still offered");
  assert.deepEqual(x.calls, [
    {
      path: "ipdb/preview",
      body: {
        name: "example-fixture",
        source: "Owned example",
        license: "Fixture",
        priority: 0,
        data: "YQ==",
      },
    },
  ]);
});

test("delayed IPDB read cannot preview after original authority or view is invalidated", async (t) => {
  for (const trigger of ["route", "authority", "selection"] as const) {
    await t.test(trigger, async (st) => {
      const x = await setup(st);
      const done = x.start();
      if (trigger === "route") x.v.props.active = false;
      else if (trigger === "authority")
        x.v.props.state = { ...x.v.props.state, ownerStamp: "d".repeat(64) };
      else await set(x.h.id("ipdb-source"), "Different local source");
      await flush();
      if (trigger === "route") x.v.props.active = true;
      await flush();
      x.finish();
      await done;
      assert.deepEqual(x.calls, []);
    });
  }
});

const nodeText = (n: N): string =>
  (n.text ?? "") + n.children.map(nodeText).join("");

test("cancelling a local IPDB import returns keyboard focus without clearing its draft", async (t) => {
  const x = await setup(t);
  const done = x.start();
  x.finish();
  await done;
  await flush();
  const cancel = () =>
    x.h
      .nodes()
      .find(
        (node) =>
          node.type === "button" &&
          x.h.id("ipdb-review").contains(node) &&
          nodeText(node).trim() ===
            messages[x.v.props.locale as keyof typeof messages].cancel,
      );
  for (const locale of locales) {
    x.v.props.locale = locale;
    await flush();
    assert.ok(cancel());
  }
  const button = cancel();
  assert.ok(button);
  button.focus();
  await click(button);
  assert.equal(x.h.focused, "ipdb-import-preview");
  assert.equal(x.h.id("ipdb-name").value, "example-fixture");
  assert.deepEqual(x.calls.at(-1), {
    path: "cancel",
    body: { planId: "mock-ipdb-plan" },
  });
});
