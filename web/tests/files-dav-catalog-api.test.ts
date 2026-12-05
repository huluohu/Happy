import assert from "node:assert/strict";
import test from "node:test";
import {
  type DAVCatalogReview,
  type DAVCatalogSource,
  loadDAVCatalog,
  previewDAVCatalog,
  commitDAVCatalog,
  matchesDAVCatalogResult,
} from "../src/files-dav-catalog-api.ts";
import { setExpectedSession } from "../src/api.ts";

test("WebDAV source receipt binds exact mutation, trusted identity and revision", () => {
  const a: DAVCatalogSource = {
    id: "dav-" + "a".repeat(32),
    collection: "https://localhost:19411/archive/",
    caSha256: "a".repeat(64),
    privateLan: false,
  };
  const b: DAVCatalogSource = {
    id: "dav-" + "b".repeat(32),
    collection: "https://localhost:19412/archive/",
    caSha256: "b".repeat(64),
    privateLan: false,
  };
  const today = { active: a.id, revision: 2, editable: true, sources: [a, b] };
  const plan: DAVCatalogReview = {
    source: b,
    revision: 2,
    operation: "select",
    id: "c".repeat(48),
    expires: "2030-01-01T00:00:00Z",
  };
  const expected = { ...today, revision: 3, active: b.id };
  assert.equal(matchesDAVCatalogResult(plan, today, expected), true);
  for (const invalid of [
    { ...expected, active: a.id },
    { ...expected, revision: 2 },
    { ...expected, sources: [a, { ...b, caSha256: a.caSha256 }] },
    { ...expected, sources: [a, { ...b, collection: a.collection }] },
    { ...expected, sources: [a] },
  ])
    assert.equal(matchesDAVCatalogResult(plan, today, invalid), false);
});

test("WebDAV named source receipt cannot silently change the pinned dial address", () => {
  const source = {
    id: "dav-" + "9".repeat(32),
    collection: "https://nas.private.test:443/archive/",
    caSha256: "b".repeat(64),
    privateLan: true,
    privateIP: "192.168.12.36",
  };
  const before = {
    active: source.id,
    revision: 4,
    editable: true,
    sources: [source],
  };
  const plan: DAVCatalogReview = {
    id: "a".repeat(48),
    operation: "select",
    source,
    revision: 4,
    expires: "2030-01-01T00:00:00Z",
  };
  const confirmed = { ...before, revision: 5 };
  assert.equal(matchesDAVCatalogResult(plan, before, confirmed), true);
  assert.equal(
    matchesDAVCatalogResult(plan, before, {
      ...confirmed,
      sources: [{ ...source, privateIP: "192.168.12.37" }],
    }),
    false,
  );
});

test("WebDAV catalog reads the exact server wire shape with optional pinned addresses", async () => {
  const owner = "e".repeat(64);
  const session = "f".repeat(64);
  const id = "a".repeat(48);
  const first = {
    id: "dav-" + "1".repeat(32),
    collection: "https://localhost:19411/archive/",
    caSha256: "b".repeat(64),
    privateLan: false,
  };
  const second = {
    id: "dav-" + "2".repeat(32),
    collection: "https://192.168.10.10:443/archive/",
    caSha256: "c".repeat(64),
    privateLan: true,
  };
  const pinned = {
    id: "dav-" + "3".repeat(32),
    collection: "https://nas.example.test:443/archive/",
    caSha256: "d".repeat(64),
    privateLan: true,
    privateIP: "192.168.10.11",
  };
  const before = {
    active: first.id,
    revision: 1,
    editable: true,
    sources: [first, second, pinned],
  };
  const after = { ...before, revision: 2, active: second.id };
  const signal = new AbortController().signal;
  const auth = { owner, session };
  const original = globalThis.fetch;
  setExpectedSession(session);
  let received = 0;
  let current: unknown = before;
  globalThis.fetch = async (path, init) => {
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("X-Happy-Session"), session);
    assert.equal(headers.get("X-Happy-Owner"), owner);
    assert.equal(init?.redirect, "error");
    received++;
    let response: unknown;
    switch (path) {
      case "/api/files/dav-source/registry/catalog":
        assert.equal(init?.method, "GET");
        response = current;
        break;
      case "/api/files/dav-source/registry/catalog/preview":
        assert.deepEqual(JSON.parse(String(init?.body)), {
          operation: "select",
          sourceId: second.id,
        });
        response = {
          operation: "select",
          source: second,
          revision: 1,
          id,
          expires: "2030-01-01T00:00:00Z",
        };
        break;
      case "/api/files/dav-source/registry/catalog/commit":
        assert.deepEqual(JSON.parse(String(init?.body)), {
          planId: id,
          confirm: true,
        });
        response = after;
        break;
      default:
        throw Error("unexpected request " + path);
    }
    const raw = JSON.stringify(response);
    return new Response(raw, {
      headers: {
        "Content-Type": "application/json",
        "Content-Length": String(new TextEncoder().encode(raw).length),
      },
    });
  };
  try {
    const status = await loadDAVCatalog(auth, signal);
    assert.deepEqual(status, before);
    const plan = await previewDAVCatalog(
      { operation: "select", sourceId: second.id },
      status,
      auth,
      signal,
    );
    assert.deepEqual(plan.source, second);
    assert.equal(
      matchesDAVCatalogResult(
        plan,
        status,
        await commitDAVCatalog(id, auth, signal),
      ),
      true,
    );
    for (const invalid of [
      { ...first, privateIP: null },
      { ...first, privateIP: "" },
      { ...first, privateIP: "192.168.10.11" },
      { ...first, unknown: "never ignore" },
      { ...first, caSha256: undefined },
      { ...pinned, privateIP: "8.8.8.8" },
    ]) {
      current = { ...before, active: invalid.id, sources: [invalid] };
      await assert.rejects(
        loadDAVCatalog(auth, signal),
        /dav_catalog_unconfirmed/,
      );
    }
    assert.equal(received, 9);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});
