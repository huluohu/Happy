import test from "node:test";
import assert from "node:assert/strict";
import {
  IconLibraryController,
  filterIcons,
  validIconDraft,
  iconURL,
} from "../src/icon-library-model.ts";
const id = "i-" + "a".repeat(32),
  pid = "p-" + "b".repeat(32);
const after = {
  id,
  name: "Home",
  tags: [],
  hash: "c".repeat(64),
  mediaType: "image/svg+xml",
  revision: 1,
  deleted: false,
  builtin: false,
};
const plan = {
  id: pid,
  operation: "import",
  version: 0,
  before: null,
  after,
  expires: new Date(Date.now() + 60000).toISOString(),
  digest: "d".repeat(64),
};
const receipt = {
  id: "r-" + "e".repeat(32),
  planId: pid,
  itemId: id,
  status: "succeeded",
  version: 1,
};
function fixture(lost = false) {
  const calls: string[] = [];
  const c = new IconLibraryController(
    async <T>(p: string) => {
      calls.push(p);
      if (p === "icons") return { items: [], version: 0, blocked: false } as T;
      if (p === "icons/preview") return plan as T;
      if (p === "icons/execute" && lost) throw Error("lost");
      return receipt as T;
    },
    () => {},
    () => "0123456789012345",
  );
  c.configure(true, false);
  return { c, calls };
}
test("preview is detached, execute one time, then reconcile unknown without replay", async () => {
  const { c, calls } = fixture(true);
  await c.load();
  await c.preview({ operation: "import", name: "Home" });
  await c.execute();
  const saved = structuredClone(c.recovery);
  assert.ok(c.uncertain);
  await c.execute();
  c.suspend();
  assert.deepEqual(c.recovery, saved);
  c.reset(saved);
  await c.check();
  assert.equal(c.recovery, null);
  assert.equal(calls.filter((x) => x === "icons/execute").length, 1);
});
test("expired, cancelled and lesser authority plans cannot execute", async () => {
  const { c, calls } = fixture();
  await c.load();
  await c.preview({ operation: "import", name: "Home" });
  c.plan!.expires = new Date(0).toISOString();
  assert.equal(await c.execute(), false);
  await c.cancel();
  assert.equal(c.plan, null);
  c.configure(false, true);
  await c.preview({ operation: "import", name: "Home" });
  assert.equal(calls.filter((x) => x === "icons/execute").length, 0);
});
test("icon search matches canonically equivalent names and tags within the chosen filter", () => {
  const custom = { ...after, name: "Cafe\u0301", tags: ["deux mots"] };
  const builtin = {
    ...after,
    id: "builtin-coffee",
    tags: ["CAFÉ"],
    builtin: true,
  };
  const deleted = {
    ...after,
    id: "i-" + "b".repeat(32),
    name: "Café ☕",
    deleted: true,
  };
  const items = [custom, builtin, deleted];

  assert.deepEqual(filterIcons(items, "  CAFÉ  ", "all"), [custom, builtin]);
  assert.deepEqual(filterIcons(items, "cafe\u0301", "builtin"), [builtin]);
  assert.deepEqual(filterIcons(items, "Café ☕", "trash"), [deleted]);
  assert.deepEqual(filterIcons(items, "cafe", "all"), []);
  assert.deepEqual(filterIcons(items, "deuxmots", "all"), []);
  assert.deepEqual(filterIcons(items, "builtin-coffee", "all"), [builtin]);
  assert.equal(custom.name, "Cafe\u0301");
});

test("input and image locations are bounded", () => {
  assert.equal(validIconDraft("Home", ["a", "A"]), "tags");
  assert.equal(
    iconURL({ ...after, mediaType: "image/svg+xml", id: "https://evil" }),
    "",
  );
});
test("discard invalidates only local approval and preserves unknown evidence", async () => {
  const { c } = fixture(true);
  await c.load();
  await c.preview({ operation: "import", name: "Home" });
  await c.execute();
  const saved = c.recovery;
  c.discardDraft();
  assert.equal(c.plan, null);
  assert.deepEqual(c.recovery, saved);
  assert.ok(c.uncertain);
});

test("in-flight duplicate execution is suppressed and a suspended response cannot settle", async () => {
  let finish!: (value: unknown) => void;
  let writes = 0;
  const c = new IconLibraryController(
    async <T>(path: string) => {
      if (path === "icons")
        return { items: [], version: 0, blocked: false } as T;
      if (path === "icons/preview") return plan as T;
      writes++;
      return (await new Promise<unknown>((r) => {
        finish = r;
      })) as T;
    },
    () => {},
    () => "0123456789012345",
  );
  c.configure(true, false);
  await c.load();
  await c.preview({ operation: "import", name: "Home" });
  const first = c.execute();
  assert.equal(await c.execute(), false);
  assert.equal(writes, 1);
  c.suspend();
  finish(receipt);
  assert.equal(await first, false);
  assert.ok(c.uncertain);
  assert.ok(c.recovery);
});

test("canonical session workspace retains pending receipt across signout only for its owner and never replays", async () => {
  const { SessionWorkspace } = await import("../src/login-model.ts");
  let complete!: (v: unknown) => void;
  let writes = 0,
    reads = 0;
  const c = new IconLibraryController(
    async <T>(path: string) => {
      if (path === "icons")
        return { items: [], version: 0, blocked: false } as T;
      if (path === "icons/preview") return plan as T;
      if (path === "icons/execute") {
        writes++;
        return (await new Promise((r) => {
          complete = r;
        })) as T;
      }
      if (path === "icons/receipt") {
        reads++;
        return receipt as T;
      }
      throw Error(path);
    },
    () => {},
    () => "0123456789012345",
  );
  const workspace = new SessionWorkspace(
    () => {
      c.suspend();
      return structuredClone(c.recovery);
    },
    (saved) => c.reset(saved),
    () => null as typeof c.recovery,
  );
  const adopt = (owner: string, session: string) => {
    workspace.adopt({
      ownerStamp: owner.repeat(64),
      sessionStamp: session.repeat(64),
    });
    c.configure(true, false);
  };
  adopt("a", "1");
  await c.load();
  await c.preview({ operation: "import", name: "Home" });
  const pending = c.execute();
  const saved = structuredClone(c.recovery);
  assert.ok(saved);
  workspace.clear();
  assert.equal(c.recovery, null);
  complete(receipt);
  assert.equal(await pending, false);
  adopt("b", "2");
  assert.equal(c.recovery, null);
  assert.equal(await c.check(), false);
  assert.equal(reads, 0);
  workspace.clear();
  adopt("a", "3");
  assert.deepEqual(c.recovery, saved);
  assert.ok(c.uncertain);
  assert.equal(await c.check(), true);
  assert.equal(reads, 1);
  assert.equal(writes, 1);
  assert.equal(c.recovery, null);
  workspace.clear();
  adopt("a", "4");
  assert.equal(c.recovery, null);
});

test("icon human review rejects altered metadata, before state and unrequested asset replacement", async () => {
  const original = { ...after, revision: 1, tags: ["Hall", "West"] };
  let answer: unknown;
  let executions = 0;
  const c = new IconLibraryController(
    async <T>(path: string) => {
      if (path === "icons")
        return { items: [original], version: 1, blocked: false } as T;
      if (path === "icons/preview") return answer as T;
      executions++;
      return { ...receipt, version: 2 } as T;
    },
    () => {},
    () => "0123456789012345",
  );
  c.configure(true, false);
  await c.load();
  const update = {
    operation: "update",
    id,
    name: "Owned renamed",
    tags: ["West", "Hall"],
  } as const;
  const submitted = { ...update, tags: [...update.tags] };
  const legitimate = {
    ...plan,
    operation: "update",
    version: 1,
    before: original,
    after: {
      ...original,
      name: submitted.name,
      tags: submitted.tags,
      revision: 2,
    },
  };
  for (const altered of [
    { ...legitimate, before: { ...original, revision: 0, name: "Different" } },
    { ...legitimate, before: { ...original, name: "Different but valid" } },
    { ...legitimate, after: { ...legitimate.after, hash: "f".repeat(64) } },
    { ...legitimate, after: { ...legitimate.after, tags: ["Hall", "West"] } },
    { ...legitimate, after: { ...legitimate.after, deleted: true } },
  ]) {
    answer = altered;
    await c.preview(submitted);
    assert.equal(c.plan, null);
    assert.equal(await c.execute(), false);
  }
  for (const invalidTrash of [
    { ...legitimate.after, deleted: true },
    { ...original, revision: 2, deleted: false },
  ]) {
    answer = { ...legitimate, operation: "delete", after: invalidTrash };
    await c.preview({ operation: "delete", id });
    assert.equal(c.plan, null);
    assert.equal(await c.execute(), false);
  }
  assert.equal(executions, 0);
  answer = legitimate;
  await c.preview(submitted);
  assert.equal(c.plan?.after.name, submitted.name);
  assert.equal(await c.execute(), true);
  assert.equal(executions, 1);
});
