/* eslint-disable @typescript-eslint/no-explicit-any -- Actual App/Vue host renderer with controlled read-only transport. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set, type N } from "./auth-static-harness.ts";
import { APIError } from "../src/api.ts";
import { locales, themes } from "../src/preferences.ts";
import { storageCapacityMessages } from "../src/storage-capacity-locales.ts";
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
const sample = (totalBytes = "1099511627776") => ({
  schema: 1,
  target: "management_data",
  status: "observed",
  sampledAt: "2026-11-17T12:00:00Z",
  capacity: {
    totalBytes,
    freeBytes: "1024",
    availableBytes: "512",
    readOnly: true,
  },
  securityAssessment: "not_performed",
});
function deferred() {
  let resolve!: (v: any) => void, reject!: (e: unknown) => void;
  const promise = new Promise<any>((a, b) => {
    resolve = a;
    reject = b;
  });
  return { promise, resolve, reject };
}
function setup(t: test.TestContext, patch: any = {}) {
  const current: any = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    identityVersion: 3,
    schema: 20,
    version: 2,
    appliedVersion: 2,
    writeBlocked: false,
    canWrite: true,
    canManageAccounts: true,
    canReadStorageCapacity: true,
    services: [],
    snapshots: [],
    jobs: [],
    audit: [],
    runtime: {},
    ...patch,
  };
  const calls: string[] = [];
  let read = () => Promise.resolve<any>(sample());
  const h = harness(
    async (path) => {
      calls.push(path);
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") return structuredClone(current);
      if (path === "storage/capacity") return read();
      throw Error("unexpected endpoint: " + path);
    },
    undefined,
    {
      components: ["./StorageCapacityView.vue"],
      routes: ["storage"],
      api: { APIError },
      expose: [
        "refresh",
        "publishState",
        "state",
        "authenticated",
        "tab",
        "readStorageCapacity",
        "storageCapacityAuthFailure",
        "storageCapacityContext",
        "storageCapacityReads",
      ],
    },
  );
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  return {
    h,
    v,
    current,
    calls,
    root: () => v.exposed.value.testState,
    read: (f: () => Promise<any>) => {
      read = f;
    },
    enter: async () => {
      await flush();
      await click(h.id("nav-storage"));
    },
    has: (id: string) => h.nodes().some((n) => n.props.id === id),
    status: () => text(h.id("storage-status")),
    refresh: async () => click(h.id("storage-refresh")),
  };
}
test("actual App entry and manual Refresh only; historical sample, bounded display and stable keyboard target", async (t) => {
  const x = setup(t);
  await x.enter();
  assert.equal(x.calls.filter((p) => p === "storage/capacity").length, 1);
  assert.equal(text(x.h.id("storage-total")), "1 TiB");
  assert.equal(x.h.id("storage-status").props.role, "status");
  const button = x.h.id("storage-refresh");
  button.focus();
  const pending = deferred();
  x.read(() => pending.promise);
  const done = x.refresh();
  await flush();
  assert.equal(x.h.id("storage-refresh"), button);
  assert.ok(button.props.disabled);
  assert.ok(x.has("storage-historical"));
  assert.ok(!x.has("storage-current"));
  assert.equal(text(x.h.id("storage-total")), "1 TiB");
  await button.props.onClick();
  await flush();
  assert.equal(x.calls.filter((p) => p === "storage/capacity").length, 2);
  pending.resolve(sample("2199023255552"));
  await done;
  await flush();
  assert.equal(text(x.h.id("storage-total")), "2 TiB");
  assert.ok(x.has("storage-current"));
  assert.equal(x.h.focused, "storage-refresh");
  assert.equal(x.h.id("storage-refresh"), button);
  const before = x.calls.length;
  await new Promise((r) => setTimeout(r, 1100));
  await flush();
  assert.equal(x.calls.length, before);
  assert.ok(
    x.calls.every((p) =>
      ["auth/mode", "state", "storage/capacity"].includes(p),
    ),
  );
});
test("strict read capability, not mutation permission/enrollment/write fence", async (t) => {
  for (const capability of [false, undefined, "true", 1, null]) {
    const x = setup(t, {
      canReadStorageCapacity: capability,
      canWrite: true,
      canManageAccounts: true,
    });
    await x.enter();
    assert.ok(x.has("storage-denied"));
    assert.ok(!x.has("storage-total"));
    assert.ok(!x.calls.includes("storage/capacity"));
  }
  for (const patch of [
    { identityVersion: 0, canManageAccounts: false },
    { writeBlocked: true, canWrite: false },
  ]) {
    const x = setup(t, patch);
    await x.enter();
    assert.ok(x.has("storage-total"));
    assert.equal(x.calls.filter((p) => p === "storage/capacity").length, 1);
  }
});
test("busy, transport error, unsupported and unavailable remain distinct; malformed data cannot stay current", async (t) => {
  const x = setup(t);
  await x.enter();
  const states = new Set<string>();
  const base: Record<string, unknown> = sample();
  delete base.capacity;
  for (const read of [
    () => Promise.reject(new APIError("storage_capacity_busy")),
    () => Promise.reject(Error("/private/device raw error")),
    () =>
      Promise.resolve({
        ...base,
        status: "unsupported",
        reason: "platform_unsupported",
      }),
    () =>
      Promise.resolve({
        ...base,
        status: "unavailable",
        reason: "observation_failed",
      }),
    () =>
      Promise.resolve({
        ...sample(),
        capacity: { ...sample().capacity, totalBytes: 9007199254740992 },
      }),
  ]) {
    x.read(read);
    await x.refresh();
    await flush();
    states.add(x.status());
    assert.ok(!x.has("storage-total"));
    assert.ok(!x.has("storage-current"));
    assert.ok(!text(x.h.id("storage-capacity")).includes("/private"));
  }
  assert.equal(states.size, 4);
});
test("identity/permission replacement immediately removes old evidence and late success cannot revive it", async (t) => {
  const x = setup(t);
  await x.enter();
  const old = deferred();
  x.read(() => old.promise);
  const done = x.refresh();
  await flush();
  x.current.identityVersion++;
  x.current.canReadStorageCapacity = false;
  await x.root().refresh();
  await flush();
  assert.ok(x.has("storage-denied"));
  assert.ok(!x.has("storage-total"));
  old.resolve(sample());
  await done;
  await flush();
  assert.ok(!x.has("storage-total"));
});
test("old-owner success/401 never publish or sign out a replacement owner, including same-tick settlement", async (t) => {
  for (const failure of [false, true]) {
    const x = setup(t);
    await x.enter();
    const old = deferred();
    x.read(() => old.promise);
    const done = x.refresh();
    await flush();
    x.current.sessionStamp = "c".repeat(64);
    x.current.ownerStamp = "d".repeat(64);
    x.current.identityVersion++;
    x.read(() => Promise.resolve(sample("3298534883328")));
    x.root().publishState(structuredClone(x.current));
    if (failure) old.reject(new APIError("unauthorized"));
    else old.resolve(sample());
    await done;
    await flush();
    await flush();
    assert.equal(x.root().authenticated.value, true);
    assert.equal(text(x.h.id("storage-total")), "3 TiB");
  }
});
test("route removal/remount makes a fresh read and rejects out-of-order old result and 401", async (t) => {
  for (const failure of [false, true]) {
    const x = setup(t);
    const old = deferred();
    x.read(() => old.promise);
    await x.enter();
    await click(x.h.id("nav-overview"));
    assert.ok(!x.has("storage-capacity"));
    x.read(() => Promise.resolve(sample("4398046511104")));
    await click(x.h.id("nav-storage"));
    if (failure) old.reject(new APIError("unauthorized"));
    else old.resolve(sample());
    await flush();
    assert.equal(text(x.h.id("storage-total")), "4 TiB");
    assert.equal(x.root().authenticated.value, true);
    assert.equal(x.calls.filter((p) => p === "storage/capacity").length, 2);
  }
});
test("unmount/canceled ownership suppresses failure; current unauthorized ends only current session", async (t) => {
  const x = setup(t);
  const old = deferred();
  x.read(() => old.promise);
  await x.enter();
  const oldRoot = x.root();
  x.v.app.unmount();
  old.reject(new APIError("unauthorized"));
  await flush();
  assert.equal(oldRoot.authenticated.value, true);
  const y = setup(t);
  await y.enter();
  y.read(() => Promise.reject(new APIError("unauthorized")));
  await y.refresh();
  await flush();
  assert.equal(y.root().authenticated.value, false);
  assert.ok(!y.has("storage-total"));
});
test("six locales/four themes relabel the same RAM sample without reads or persistence", async (t) => {
  const x = setup(t);
  await x.enter();
  const count = x.calls.length,
    labels = new Set<string>();
  for (const locale of locales)
    for (const theme of themes) {
      await set(x.h.id("top-locale"), locale);
      await set(x.h.id("top-theme"), theme);
      labels.add(text(x.h.id("storage-target")));
      assert.equal(text(x.h.id("storage-total")), "1 TiB");
      assert.ok(text(x.h.id("storage-scope")).length > 40);
    }
  assert.equal(labels.size, 6);
  assert.equal(x.calls.length, count);
  assert.ok(!JSON.stringify(x.h.storage).includes("totalBytes"));
});

test("live App callback checks origin tuple before child prop delivery and suppresses old auth event", async (t) => {
  const x = setup(t);
  await x.enter();
  const context = x.root().storageCapacityContext();
  const old = deferred();
  x.read(() => old.promise);
  const done = x.root().readStorageCapacity();
  x.root().state.value = {
    ...x.root().state.value,
    ownerStamp: "f".repeat(64),
    identityVersion: 4,
  };
  // No tick/flush: child props still belong to the old originating context.
  x.root().storageCapacityAuthFailure(context);
  assert.equal(x.root().authenticated.value, true);
  old.resolve(sample());
  await assert.rejects(done, /stale_storage_read/);
});

test("transient route departure invalidates the originating App read even before render/remount", async (t) => {
  const x = setup(t);
  await x.enter();
  const old = deferred();
  x.read(() => old.promise);
  const done = x.root().readStorageCapacity();
  x.root().tab.value = "overview";
  x.root().tab.value = "storage";
  // Same live tuple again is not permission to revive a canceled read.
  old.resolve(sample());
  await assert.rejects(done, /stale_storage_read/);
});

test("actual mounted App unmount synchronously revokes the storage read epoch", async (t) => {
  const x = setup(t);
  await x.enter();
  const root = x.root();
  const gate = root.storageCapacityReads;
  const ticket = gate.begin();
  assert.equal(gate.accepts(ticket), true);
  x.v.app.unmount();
  assert.equal(
    gate.accepts(ticket),
    false,
    "real Vue teardown must invalidate the dedicated capacity epoch",
  );
});

for (const departure of ["route", "permission"] as const) {
  test(`displayed sample is revoked across same-tick ${departure} ABA; allowed reentry reads once`, async (t) => {
    const x = setup(t);
    await x.enter();
    assert.ok(x.has("storage-current"));
    assert.equal(text(x.h.id("storage-total")), "1 TiB");
    assert.equal(
      x.calls.filter((path) => path === "storage/capacity").length,
      1,
    );
    const replacement = deferred();
    x.read(() => replacement.promise);
    const root = x.root();
    if (departure === "route") {
      root.tab.value = "overview";
      root.tab.value = "storage";
    } else {
      root.state.value.canReadStorageCapacity = false;
      root.state.value.canReadStorageCapacity = true;
    }
    // Both transitions occur before Vue renders; final props match the old tuple.
    await flush();
    assert.ok(
      !x.has("storage-current"),
      "revoked sample cannot remain current",
    );
    assert.ok(
      !x.has("storage-total"),
      "old report must not survive as historical evidence either",
    );
    assert.ok(!x.has("storage-historical"));
    assert.ok(x.h.id("storage-refresh").props.disabled);
    assert.equal(
      x.calls.filter((path) => path === "storage/capacity").length,
      2,
      "one fresh allowed-entry read, not one read per transient state",
    );
    await flush();
    assert.equal(
      x.calls.filter((path) => path === "storage/capacity").length,
      2,
    );
    replacement.resolve(sample("2199023255552"));
    await flush();
    assert.ok(x.has("storage-current"));
    assert.equal(text(x.h.id("storage-total")), "2 TiB");
    assert.equal(
      x.calls.filter((path) => path === "storage/capacity").length,
      2,
    );
  });
}

test("manual capacity baseline compares exact observed bytes without extra requests or following a replacement scope", async (t) => {
  const x = setup(t);
  const before = sample("18446744073709551615");
  before.sampledAt = "2026-11-17T12:00:00.000000314Z";
  before.capacity.freeBytes = "9223372036854775810";
  before.capacity.availableBytes = "500";
  x.read(() => Promise.resolve(before));
  await x.enter();
  const count = () => x.calls.filter((p) => p === "storage/capacity").length;
  await click(x.h.id("storage-pin-baseline"));
  assert.equal(count(), 1);
  assert.ok(x.has("storage-baseline-time"));
  assert.ok(!x.has("storage-capacity-deltas"));
  const next = sample("18446744073709551612");
  next.sampledAt = "2026-11-17T12:00:00.000000315Z";
  next.capacity.freeBytes = "9223372036854775809";
  next.capacity.availableBytes = "506";
  x.read(() => Promise.resolve(next));
  await x.refresh();
  assert.equal(count(), 2);
  assert.equal(text(x.h.id("storage-delta-total")), "−3");
  assert.equal(text(x.h.id("storage-delta-free")), "−1");
  assert.equal(text(x.h.id("storage-delta-available")), "+6");
  await click(x.h.id("storage-clear-baseline"));
  assert.equal(count(), 2);
  assert.ok(!x.has("storage-baseline-time"));
  await click(x.h.id("storage-pin-baseline"));
  x.read(() =>
    Promise.resolve({
      schema: next.schema,
      target: next.target,
      securityAssessment: next.securityAssessment,
      status: "unavailable",
      reason: "observation_failed",
      sampledAt: next.sampledAt,
    }),
  );
  await x.refresh();
  assert.ok(!x.has("storage-baseline-time"));
  assert.ok(!x.has("storage-capacity-deltas"));
  x.read(() => Promise.resolve(before));
  await x.refresh();
  await click(x.h.id("storage-pin-baseline"));
  x.root().publishState({ ...x.current, ownerStamp: "c".repeat(64) });
  await flush();
  assert.ok(!x.has("storage-baseline-time"));
  assert.ok(!x.has("storage-capacity-deltas"));
});

test("local file preflight reads only size and clears on refreshed or unauthorized observations", async (t) => {
  const x = setup(t);
  x.read(async () => ({
    ...sample(),
    capacity: { ...sample().capacity, readOnly: false },
  }));
  await x.enter();
  const name = "storage-preflight-file";
  const pick = (size: number) => {
    const synthetic = {
      size,
      get name() {
        return assert.fail("capacity estimate never inspects the file name");
      },
      get arrayBuffer() {
        return assert.fail("capacity estimate never reads file content");
      },
    };
    const input = { files: [synthetic], value: "ignored selection" };
    x.h.id(name).props.onChange({ currentTarget: input });
    assert.equal(input.value, "", "native file selection is not retained");
  };
  const result = () => text(x.h.id("storage-preflight-result"));
  const copy = storageCapacityMessages["zh-Hans"];
  const requests = x.calls.length;
  pick(512);
  await flush();
  assert.ok(result().includes(copy.preflightFits));
  assert.match(result(), /512/);
  pick(513);
  await flush();
  assert.ok(result().includes(copy.preflightTooLarge));
  assert.equal(x.calls.length, requests);
  const response = deferred();
  x.read(() => response.promise);
  const refreshing = x.refresh();
  await flush();
  assert.equal(x.has("storage-preflight-result"), false);
  response.resolve(sample());
  await refreshing;
  pick(1);
  await flush();
  assert.ok(result().includes(copy.preflightReadOnly));
  x.current.canReadStorageCapacity = false;
  await x.root().refresh();
  await flush();
  assert.equal(x.has(name), false);
  assert.equal(x.has("storage-preflight-result"), false);
});

test("capacity batch totals exact bytes without sending, retaining, or partially counting selections", async (t) => {
  const x = setup(t);
  const writable = sample("18446744073709551615");
  writable.capacity = {
    totalBytes: "18446744073709551615",
    freeBytes: "9007199254741000",
    availableBytes: "9007199254740992",
    readOnly: false,
  };
  x.read(async () => writable);
  await x.enter();
  const calls = x.calls.length;
  const id = "storage-preflight-result";
  const pick = async (...sizes: number[]) => {
    const chooser = x.h.id("storage-preflight-file");
    assert.ok("multiple" in chooser.props && chooser.props.multiple !== false);
    const input = {
      files: sizes.map((size) => ({
        size,
        get name() {
          return assert.fail("no file names");
        },
        get arrayBuffer() {
          return assert.fail("no file contents");
        },
      })),
      value: "original",
    };
    chooser.props.onChange({ currentTarget: input });
    assert.equal(input.value, "");
    await flush();
  };
  const copy = storageCapacityMessages["zh-Hans"];
  await pick(Number.MAX_SAFE_INTEGER, 0, 1);
  assert.ok(text(x.h.id(id)).includes(copy.preflightFits));
  assert.equal(text(x.h.id("storage-selection-count")), "3");
  assert.ok(!x.has("storage-capacity-shortfall"));
  await pick(Number.MAX_SAFE_INTEGER, 2);
  assert.ok(text(x.h.id(id)).includes(copy.preflightTooLarge));
  assert.match(text(x.h.id(id)), /9,007,199,254,740,993/);
  assert.equal(text(x.h.id("storage-capacity-shortfall")), "1 B");
  for (const invalid of [-1, Number.NaN, 1.5, 2 ** 53]) {
    await pick(2, invalid, 3);
    assert.ok(!x.has(id));
  }
  await pick(0, 0);
  assert.ok(text(x.h.id(id)).includes(copy.preflightFits));
  await pick();
  assert.ok(!x.has(id));
  assert.equal(x.calls.length, calls);
  await pick(1, 2);
  x.root().publishState({ ...x.current, ownerStamp: "c".repeat(64) });
  await flush();
  assert.ok(!x.has(id));
  x.read(async () => sample());
  await x.refresh();
  await pick(512, 1);
  assert.ok(text(x.h.id(id)).includes(copy.preflightReadOnly));
  assert.ok(!x.has("storage-capacity-shortfall"));
});
