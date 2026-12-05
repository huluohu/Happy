import test from "node:test";
import assert from "node:assert/strict";
import { click, flush, harness, set } from "./auth-static-harness.ts";

const db = {
  family: 4,
  sha256: "a".repeat(64),
  bytes: 50,
  source: "owned synthetic",
  license: "synthetic fixture",
};
const state = {
  version: 7,
  identityVersion: 3,
  sessionStamp: "a".repeat(64),
  services: [
    {
      kind: "ipdb",
      name: "fixture",
      enabled: true,
      database: db,
      ipdbPriority: 1,
    },
  ],
  jobs: [],
  snapshots: [],
  runtime: {},
};
function setup(t: test.TestContext, response?: (address: string) => unknown) {
  const calls: { path: string; body: unknown }[] = [];
  const h = harness(async (path, body) => {
    calls.push({ path, body });
    const address = (body as { address: string }).address;
    if (response) return response(address);
    return {
      name: "fixture",
      address,
      region: address.endsWith(".8") ? "Region one" : "Region two",
      version: 7,
      database: db,
    };
  });
  const v = h.mount("IPDatabaseView.vue", {
    active: true,
    state: structuredClone(state),
    locale: "en",
    blocked: false,
  });
  t.after(() => v.app.unmount());
  return { h, v, calls };
}
test("private comparison reuses only local query for independently typed literals in order", async (t) => {
  const { h, calls } = setup(t);
  await flush();
  await set(h.id("ipdb-query-name"), "fixture");
  await click(h.id("ipdb-compare-toggle"));
  await set(h.id("ipdb-compare-addresses"), "192.0.2.8\n192.0.2.9");
  await h
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.deepEqual(
    calls.map((c) => c.path),
    ["ipdb/query", "ipdb/query"],
  );
  assert.deepEqual(
    calls.map((c) => (c.body as { address: string }).address),
    ["192.0.2.8", "192.0.2.9"],
  );
  assert.deepEqual(
    h
      .nodes()
      .filter((n) => n.type === "strong" && n.text?.startsWith("Region"))
      .map((n) => n.text),
    ["Region one", "Region two"],
  );
});

test("comparison refuses a host before any query and retains the default single input", async (t) => {
  const { h, calls } = setup(t);
  const form = () => h.nodes().find((n) => n.type === "form")!;
  await flush();
  await set(h.id("ipdb-query-name"), "fixture");
  await set(h.id("ipdb-address"), "192.0.2.8");
  await click(h.id("ipdb-compare-toggle"));
  await set(h.id("ipdb-compare-addresses"), "192.0.2.8\nexample.test");
  await form().props.onSubmit({ preventDefault() {} });
  await flush();
  assert.deepEqual(calls, []);
  assert.equal(h.focused, "ipdb-compare-addresses");
  await click(h.id("ipdb-compare-toggle"));
  await form().props.onSubmit({ preventDefault() {} });
  await flush();
  assert.deepEqual(
    calls.map((c) => (c.body as { address: string }).address),
    ["192.0.2.8"],
  );
});

test("comparison does not publish partial results across configuration versions", async (t) => {
  const { h } = setup(t, (address) => ({
    address,
    name: "fixture",
    region: "Do not publish this partial region",
    version: address.endsWith(".8") ? 7 : 8,
    database: db,
  }));
  await flush();
  await set(h.id("ipdb-query-name"), "fixture");
  await click(h.id("ipdb-compare-toggle"));
  await set(h.id("ipdb-compare-addresses"), "192.0.2.8\n192.0.2.9");
  await h
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
  const error = h.id("ipdb-error");
  assert.ok(
    h
      .nodes()
      .some(
        (n) => error.contains(n) && n.text?.includes("current configuration"),
      ),
  );
  assert.ok(!h.nodes().some((n) => n.text?.includes("partial region")));
});

test("leaving the authorized view stops the remaining manual lookups", async (t) => {
  let release!: (v: unknown) => void;
  const wait = new Promise<unknown>((resolve) => {
    release = resolve;
  });
  const { h, v, calls } = setup(t, () => wait);
  await flush();
  await set(h.id("ipdb-query-name"), "fixture");
  await click(h.id("ipdb-compare-toggle"));
  await set(h.id("ipdb-compare-addresses"), "192.0.2.8\n192.0.2.9");
  const pending = h
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(calls.length, 1);
  v.props.active = false;
  await flush();
  release({
    address: "192.0.2.8",
    name: "fixture",
    region: "Inactive result",
    version: 7,
    database: db,
  });
  await pending;
  await flush();
  assert.equal(calls.length, 1);
  assert.ok(!h.nodes().some((n) => n.text?.includes("Inactive result")));
});
