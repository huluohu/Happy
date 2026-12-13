import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness } from "./auth-static-harness.ts";
import {
  parseDAVSyncFolder,
  previewDAVSync,
  applyDAVSync,
} from "../src/files-dav-sync-api.ts";
import { setExpectedSession } from "../src/api.ts";

test("a registered WebDAV copy requires a shown preview and never calls a partial receipt complete", async () => {
  const from = "dav-" + "a".repeat(32),
    to = "dav-" + "b".repeat(32);
  const expected = {
    id: "c".repeat(48),
    missing: ["财报 Q4.bin", "另一份.txt"],
    occupied: ["保留.txt"],
    subdirectories: 1,
  };
  let applied = 0;
  const host = harness(
    async () => {
      throw Error("unexpected ambient request");
    },
    undefined,
    {
      imports: {
        "./files-dav-catalog-api": {
          loadDAVCatalog: async () => ({
            active: from,
            sources: [
              { id: from, collection: "https://source.example/" },
              { id: to, collection: "https://target.example/" },
            ],
          }),
        },
        "./files-dav-sync-api": {
          probeDAVSync: async () => {},
          parseDAVSyncFolder,
          previewDAVSync: async (selection: {
            from: string;
            to: string;
            sourceFolder: string[];
            targetFolder: string[];
          }) => {
            assert.equal(selection.from, from);
            assert.equal(selection.to, to);
            assert.deepEqual(Array.from(selection.sourceFolder), []);
            assert.deepEqual(Array.from(selection.targetFolder), []);
            return expected;
          },
          applyDAVSync: async (plan: unknown) => {
            assert.deepEqual(JSON.parse(JSON.stringify(plan)), expected);
            applied++;
            return {
              state: "unconfirmed",
              copied: [{ name: "财报 Q4.bin", sha256: "d".repeat(64) }],
              failed: "另一份.txt",
            };
          },
        },
      },
    },
  );
  const mounted = host.mount("DAVSyncPanel.vue", {
    locale: "zh-Hans",
    owner: "owner",
    session: "one",
    active: true,
  });
  const n = (id: string) =>
    host.nodes().find((item) => item.props["data-testid"] === id);
  const text = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  try {
    assert.equal(n("dav-sync-apply"), undefined);
    await n("dav-sync-open")?.props.onClick();
    await flush();
    assert.equal(n("dav-sync-apply"), undefined);
    assert.ok(n("dav-sync-preview"));
    await n("dav-sync-preview")?.props.onClick();
    await flush();
    assert.match(text(), /财报 Q4.bin|待复制/);
    assert.match(text(), /已有同名项/);
    assert.equal(applied, 0);
    assert.ok(n("dav-sync-apply"));
    await n("dav-sync-apply")?.props.onClick();
    await flush();
    assert.equal(applied, 1);
    assert.match(text(), /结果未完全确认/);
    assert.doesNotMatch(text(), /已验证复制完成/);
    const approval = n("dav-sync-apply");
    assert.equal(approval, undefined);
    mounted.props.session = "replacement";
    await flush();
    assert.doesNotMatch(text(), /结果未完全确认/);
  } finally {
    mounted.app.unmount();
  }
});

test("copy paths use literal decoded folders and reject ambiguity", () => {
  assert.deepEqual(parseDAVSyncFolder("/"), []);
  assert.deepEqual(parseDAVSyncFolder("项目/Q4"), ["项目", "Q4"]);
  for (const input of ["../Q4", "项目//Q4", "%2F", "https://source.example/"])
    assert.equal(parseDAVSyncFolder(input), null);
});

test("two-way review includes both destinations before approval and renders the verified result", async () => {
  const a = "dav-" + "a".repeat(32),
    b = "dav-" + "b".repeat(32);
  const plan = {
    id: "c".repeat(48),
    missing: ["仅甲.txt"],
    reverseMissing: ["仅乙.txt"],
    occupied: ["不覆盖.txt"],
    subdirectories: 0,
  };
  let applied = false;
  const host = harness(
    async () => {
      throw Error("ambient request");
    },
    undefined,
    {
      imports: {
        "./files-dav-catalog-api": {
          loadDAVCatalog: async () => ({
            active: a,
            sources: [
              { id: a, collection: "https://a.example/" },
              { id: b, collection: "https://b.example/" },
            ],
          }),
        },
        "./files-dav-sync-api": {
          parseDAVSyncFolder,
          probeDAVSync: async () => {},
          previewDAVSync: async (value: { bidirectional?: boolean }) => {
            assert.equal(value.bidirectional, true);
            return plan;
          },
          applyDAVSync: async (value: typeof plan) => {
            assert.deepEqual(value, plan);
            applied = true;
            return {
              state: "completed",
              copied: [
                { name: "仅甲.txt", sha256: "a".repeat(64) },
                { name: "仅乙.txt", sha256: "b".repeat(64), toSource: true },
              ],
            };
          },
        },
      },
    },
  );
  const mounted = host.mount("DAVSyncPanel.vue", {
    locale: "zh-Hans",
    owner: "owner",
    session: "one",
    active: true,
  });
  const node = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  const visible = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  try {
    await node("dav-sync-open")?.props.onClick();
    await flush();
    node("dav-sync-both")?.props["onUpdate:modelValue"](true);
    await flush();
    assert.equal(node("dav-sync-apply"), undefined);
    await node("dav-sync-preview")?.props.onClick();
    await flush();
    assert.match(visible(), /仅甲\.txt/);
    assert.match(visible(), /仅乙\.txt/);
    assert.equal(applied, false);
    await node("dav-sync-apply")?.props.onClick();
    await flush();
    assert.equal(applied, true);
    assert.match(visible(), /已验证复制完成/);
  } finally {
    mounted.app.unmount();
  }
});

test("two-way receipt can neither omit its direction nor claim a file from the wrong destination", async () => {
  const actor = { session: "a".repeat(64), owner: "0".repeat(64) };
  const scope = {
    from: "dav-" + "1".repeat(32),
    to: "dav-" + "2".repeat(32),
    sourceFolder: [],
    targetFolder: [],
    bidirectional: true as const,
  };
  const id = "3".repeat(48);
  const digest = "4".repeat(64);
  let step = 0;
  const original = globalThis.fetch;
  setExpectedSession(actor.session);
  globalThis.fetch = async (_input, init) => {
    const request = JSON.parse(String(init?.body));
    const forward = { name: "a.txt", sha256: digest };
    const reverse = { name: "b.txt", sha256: digest };
    let value: object;
    if (step++ === 0) {
      assert.equal(request.bidirectional, true);
      value = {
        id,
        plan: {
          digest,
          bidirectional: true,
          subdirectories: 0,
          occupied: [],
          missing: [{ name: "a.txt", directory: false, etag: '"v1"' }],
          reverseMissing: [{ name: "b.txt", directory: false, etag: '"v2"' }],
        },
      };
    } else {
      assert.equal(request.planId, id);
      value = {
        state: "completed",
        copied: [
          forward,
          { ...reverse, ...(step === 3 ? { toSource: true } : {}) },
        ],
      };
    }
    const body = JSON.stringify(value);
    return new Response(body, {
      headers: {
        "Content-Length": String(Buffer.byteLength(body)),
        "Content-Type": "application/json",
      },
    });
  };
  try {
    const signal = new AbortController().signal;
    const plan = await previewDAVSync(scope, actor, signal);
    await assert.rejects(
      applyDAVSync(plan, actor, signal),
      /dav_sync_unverified/,
    );
    assert.equal(
      (await applyDAVSync(plan, actor, signal)).copied[1].toSource,
      true,
    );
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("folder-only recursive plan can be approved and never shows the single-level hint", async () => {
  const a = "dav-" + "a".repeat(32),
    b = "dav-" + "b".repeat(32);
  const expected = {
    id: "c".repeat(48),
    occupied: [],
    missing: [],
    subdirectories: 0,
    createDirectories: ["项目", "项目/空目录"],
  };
  const host = harness(
    async () => {
      throw Error("unexpected ambient request");
    },
    undefined,
    {
      imports: {
        "./files-dav-catalog-api": {
          loadDAVCatalog: async () => ({
            active: a,
            sources: [
              { id: a, collection: "https://a.example/" },
              { id: b, collection: "https://b.example/" },
            ],
          }),
        },
        "./files-dav-sync-api": {
          parseDAVSyncFolder,
          probeDAVSync: async () => {},
          previewDAVSync: async (choice: {
            recursive?: boolean;
            bidirectional?: boolean;
          }) => {
            assert.equal(choice.recursive, true);
            assert.equal(choice.bidirectional, undefined);
            return expected;
          },
          applyDAVSync: async (value: typeof expected) => {
            assert.deepEqual(value, expected);
            return {
              state: "completed",
              copied: [],
              createdDirectories: expected.createDirectories,
            };
          },
        },
      },
    },
  );
  const mounted = host.mount("DAVSyncPanel.vue", {
    locale: "zh-Hans",
    owner: "owner",
    session: "one",
    active: true,
  });
  const node = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  const visible = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  try {
    await node("dav-sync-open")?.props.onClick();
    await flush();
    node("dav-sync-recursive")?.props["onUpdate:modelValue"](true);
    await flush();
    assert.equal(node("dav-sync-both")?.props.disabled, false);
    assert.match(visible(), /补齐缺失文件和空目录/);
    await node("dav-sync-preview")?.props.onClick();
    await flush();
    assert.match(visible(), /项目\/空目录/);
    assert.ok(node("dav-sync-apply"));
    await node("dav-sync-apply")?.props.onClick();
    await flush();
    assert.match(visible(), /已验证复制完成/);
    assert.match(visible(), /项目\/空目录/);
  } finally {
    mounted.app.unmount();
  }
});

test("recursive receipts pin exact created directories in order and report partial effects", async () => {
  const actor = { session: "a".repeat(64), owner: "0".repeat(64) };
  const id = "c".repeat(48);
  const scope = {
    from: "dav-" + "1".repeat(32),
    to: "dav-" + "2".repeat(32),
    sourceFolder: [],
    targetFolder: [],
    recursive: true as const,
  };
  const digest = "4".repeat(64);
  const plan = {
    recursive: true,
    subdirectories: 0,
    occupied: [],
    missing: [{ name: "目录/文件.bin", directory: false, etag: '"file"' }],
    createDirectories: ["目录", "目录/空目录"],
    digest,
  };
  let status = 200;
  let reply: object = {
    id,
    plan: { ...plan, createDirectories: ["目录", "目录/../outside"] },
  };
  const original = globalThis.fetch;
  setExpectedSession(actor.session);
  globalThis.fetch = async () => {
    const body = JSON.stringify(reply);
    return new Response(body, {
      status,
      headers: {
        "Content-Length": String(Buffer.byteLength(body)),
        "Content-Type": "application/json",
      },
    });
  };
  try {
    const signal = new AbortController().signal;
    await assert.rejects(
      previewDAVSync(scope, actor, signal),
      /dav_sync_unverified/,
    );
    reply = { id, plan };
    const approved = await previewDAVSync(scope, actor, signal);
    assert.deepEqual(approved.createDirectories, plan.createDirectories);
    status = 409;
    reply = {
      state: "stopped",
      copied: [],
      failed: "目录/空目录",
      failedDirectory: true,
      createdDirectories: ["目录"],
    };
    assert.equal(
      (await applyDAVSync(approved, actor, signal)).failedDirectory,
      true,
    );
    reply = {
      state: "stopped",
      copied: [],
      failed: "目录/空目录",
      failedDirectory: true,
      createdDirectories: ["目录/空目录"],
    };
    await assert.rejects(
      applyDAVSync(approved, actor, signal),
      /dav_sync_unverified/,
    );
    status = 200;
    reply = {
      state: "completed",
      copied: [{ name: "目录/文件.bin", sha256: digest }],
      createdDirectories: ["目录"],
    };
    await assert.rejects(
      applyDAVSync(approved, actor, signal),
      /dav_sync_unverified/,
    );
    reply = { ...reply, createdDirectories: plan.createDirectories };
    assert.deepEqual(
      (await applyDAVSync(approved, actor, signal)).createdDirectories,
      plan.createDirectories,
    );
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("nested two-way directory results cannot move a verified folder to the wrong side", async () => {
  const actor = { session: "a".repeat(64), owner: "0".repeat(64) };
  const scope = {
    from: "dav-" + "1".repeat(32),
    to: "dav-" + "2".repeat(32),
    sourceFolder: [],
    targetFolder: [],
    recursive: true as const,
    bidirectional: true as const,
  };
  const digest = "4".repeat(64);
  const id = "c".repeat(48);
  const plan = {
    digest,
    recursive: true,
    bidirectional: true,
    missing: [],
    occupied: [],
    subdirectories: 0,
    createDirectories: ["左方"],
    reverseDirectories: ["右方", "右方/空"],
  };
  let status = 200;
  let reply: object = { id, plan };
  const original = globalThis.fetch;
  setExpectedSession(actor.session);
  globalThis.fetch = async (_input, opts) => {
    const request = JSON.parse(String(opts?.body));
    if (request.from) {
      assert.equal(request.recursive, true);
      assert.equal(request.bidirectional, true);
    }
    const body = JSON.stringify(reply);
    return new Response(body, {
      status,
      headers: {
        "Content-Length": String(Buffer.byteLength(body)),
        "Content-Type": "application/json",
      },
    });
  };
  try {
    const signal = new AbortController().signal;
    const review = await previewDAVSync(scope, actor, signal);
    assert.deepEqual(review.reverseDirectories, ["右方", "右方/空"]);
    status = 409;
    const partial = {
      state: "stopped",
      copied: [],
      failed: "右方/空",
      failedDirectory: true,
      createdDirectories: ["左方"],
      createdToSource: ["右方"],
    };
    reply = partial;
    await assert.rejects(
      applyDAVSync(review, actor, signal),
      /dav_sync_unverified/,
    );
    reply = { ...partial, failedToSource: true };
    assert.deepEqual(
      (await applyDAVSync(review, actor, signal)).createdToSource,
      ["右方"],
    );
    status = 200;
    reply = {
      state: "completed",
      copied: [],
      createdDirectories: ["左方"],
      createdToSource: ["右方", "右方/空"],
    };
    assert.deepEqual(
      (await applyDAVSync(review, actor, signal)).createdToSource,
      plan.reverseDirectories,
    );
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("the Files panel reviews nested changes in both directions before sending approval", async () => {
  const one = "dav-" + "a".repeat(32),
    two = "dav-" + "b".repeat(32);
  const plan = {
    id: "c".repeat(48),
    occupied: [],
    missing: ["左/甲"],
    reverseMissing: [],
    createDirectories: ["左"],
    reverseDirectories: ["右/空"],
    subdirectories: 0,
  };
  let applied = false;
  const host = harness(
    async () => {
      throw Error("ambient request");
    },
    undefined,
    {
      imports: {
        "./files-dav-catalog-api": {
          loadDAVCatalog: async () => ({
            active: one,
            sources: [
              { id: one, collection: "https://a.example/" },
              { id: two, collection: "https://b.example/" },
            ],
          }),
        },
        "./files-dav-sync-api": {
          parseDAVSyncFolder,
          probeDAVSync: async () => {},
          previewDAVSync: async (value: {
            recursive?: boolean;
            bidirectional?: boolean;
          }) => {
            assert.equal(value.recursive, true);
            assert.equal(value.bidirectional, true);
            return plan;
          },
          applyDAVSync: async (value: typeof plan) => {
            assert.deepEqual(value, plan);
            applied = true;
            return {
              state: "completed",
              copied: [{ name: "左/甲", sha256: "d".repeat(64) }],
              createdDirectories: ["左"],
              createdToSource: ["右/空"],
            };
          },
        },
      },
    },
  );
  const mounted = host.mount("DAVSyncPanel.vue", {
    locale: "zh-Hans",
    owner: "owner",
    session: "one",
    active: true,
  });
  const node = (key: string) =>
    host.nodes().find((n) => n.props["data-testid"] === key);
  const visible = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  try {
    await node("dav-sync-open")?.props.onClick();
    await flush();
    node("dav-sync-both")?.props["onUpdate:modelValue"](true);
    node("dav-sync-recursive")?.props["onUpdate:modelValue"](true);
    await flush();
    assert.match(visible(), /两边按原路径/);
    assert.equal(node("dav-sync-apply"), undefined);
    await node("dav-sync-preview")?.props.onClick();
    await flush();
    assert.match(visible(), /右\/空/);
    assert.match(visible(), /写回来源目录/);
    assert.equal(applied, false);
    await node("dav-sync-apply")?.props.onClick();
    await flush();
    assert.equal(applied, true);
    assert.match(visible(), /已验证复制完成/);
  } finally {
    mounted.app.unmount();
  }
});

test("conflict review validates both proposed byte hashes and rejects a mismatched receipt", async () => {
  const actor = { session: "a".repeat(64), owner: "0".repeat(64) };
  const scope = {
    from: "dav-" + "1".repeat(32),
    to: "dav-" + "2".repeat(32),
    sourceFolder: ["old"],
    targetFolder: ["new"],
    bidirectional: true as const,
    preserveConflict: true as const,
    conflictName: "普通.txt",
    conflictIntoSource: "目标版本.txt",
    conflictIntoTarget: "来源版本.txt",
  };
  const sourceSHA256 = "6".repeat(64),
    targetSHA256 = "7".repeat(64);
  const conflict = { sourceSHA256, targetSHA256 };
  const entry = (name: string) => ({
    name,
    directory: false,
    etag: '"version"',
  });
  const plan = {
    digest: "4".repeat(64),
    bidirectional: true,
    occupied: [scope.conflictName],
    subdirectories: 0,
    conflict,
    missing: [entry(scope.conflictIntoTarget)],
    reverseMissing: [entry(scope.conflictIntoSource)],
  };
  const original = globalThis.fetch;
  let reply: object = { id: "c".repeat(48), plan };
  setExpectedSession(actor.session);
  globalThis.fetch = async () => {
    const body = JSON.stringify(reply);
    return new Response(body, {
      headers: {
        "Content-Length": String(Buffer.byteLength(body)),
        "Content-Type": "application/json",
      },
    });
  };
  try {
    const signal = new AbortController().signal;
    reply = {
      id: "c".repeat(48),
      plan: { ...plan, conflict: { sourceSHA256, targetSHA256: sourceSHA256 } },
    };
    await assert.rejects(
      previewDAVSync(scope, actor, signal),
      /dav_sync_unverified/,
    );
    reply = { id: "c".repeat(48), plan };
    const approved = await previewDAVSync(scope, actor, signal);
    assert.deepEqual(Reflect.get(approved, "conflict"), conflict);
    const left = { name: scope.conflictIntoTarget, sha256: sourceSHA256 };
    const right = {
      name: scope.conflictIntoSource,
      sha256: targetSHA256,
      toSource: true,
    };
    reply = {
      state: "completed",
      copied: [{ ...left, sha256: targetSHA256 }, right],
    };
    await assert.rejects(
      applyDAVSync(approved, actor, signal),
      /dav_sync_unverified/,
    );
    reply = { state: "completed", copied: [left, right] };
    assert.deepEqual((await applyDAVSync(approved, actor, signal)).copied, [
      left,
      right,
    ]);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("the Files panel reviews a single conflict and a batch without silently writing or running a directory sync", async () => {
  const one = "dav-" + "a".repeat(32),
    two = "dav-" + "b".repeat(32);
  const conflictName = "相同名.txt",
    conflictIntoTarget = "甲版本.txt",
    conflictIntoSource = "乙版本.txt";
  const conflict = {
    sourceSHA256: "c".repeat(64),
    targetSHA256: "d".repeat(64),
  };
  const plan = {
    id: "9".repeat(48),
    missing: [conflictIntoTarget],
    reverseMissing: [conflictIntoSource],
    occupied: [conflictName],
    subdirectories: 0,
    conflict,
  };
  const batchSecond = {
    original: "另一项.txt",
    intoTarget: "另一份来源.txt",
    intoSource: "另一份目标.txt",
  };
  const batchPairs = [
    {
      original: conflictName,
      intoTarget: conflictIntoTarget,
      intoSource: conflictIntoSource,
    },
    batchSecond,
  ];
  const batchPlan = {
    id: "8".repeat(48),
    missing: batchPairs.map((row) => row.intoTarget),
    reverseMissing: batchPairs.map((row) => row.intoSource),
    occupied: batchPairs.map((row) => row.original),
    subdirectories: 0,
    conflicts: [
      { ...batchPairs[0], ...conflict },
      {
        ...batchSecond,
        sourceSHA256: "a".repeat(64),
        targetSHA256: "b".repeat(64),
      },
    ],
  };
  let applied = 0;
  let batch = false;
  const host = harness(
    async () => {
      throw Error("ambient request");
    },
    undefined,
    {
      imports: {
        "./files-dav-catalog-api": {
          loadDAVCatalog: async () => ({
            active: one,
            sources: [
              { id: one, collection: "https://a.example/" },
              { id: two, collection: "https://b.example/" },
            ],
          }),
        },
        "./files-dav-sync-api": {
          parseDAVSyncFolder,
          probeDAVSync: async () => {},
          previewDAVSync: async (selection: unknown) => {
            assert.deepEqual(JSON.parse(JSON.stringify(selection)), {
              from: one,
              to: two,
              sourceFolder: [],
              targetFolder: [],
              bidirectional: true,
              preserveConflict: true,
              ...(batch
                ? { conflictBatch: batchPairs }
                : { conflictName, conflictIntoTarget, conflictIntoSource }),
            });
            return batch ? batchPlan : plan;
          },
          applyDAVSync: async (approved: typeof plan | typeof batchPlan) => {
            assert.equal(approved.id, batch ? batchPlan.id : plan.id);
            applied++;
            return { state: "completed", copied: [] };
          },
        },
      },
    },
  );
  const mounted = host.mount("DAVSyncPanel.vue", {
    locale: "zh-Hans",
    owner: "owner",
    session: "one",
    active: true,
  });
  const node = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === id);
  const set = (id: string, value: string | boolean) => {
    const input = node(id);
    assert.ok(input, "missing input " + id);
    input.props["onUpdate:modelValue"](value);
  };
  const visible = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  try {
    await node("dav-sync-open")?.props.onClick();
    await flush();
    set("dav-sync-both", true);
    await flush();
    set("dav-sync-conflict", true);
    await flush();
    assert.equal(node("dav-sync-preview")?.props.disabled, true);
    set("dav-sync-conflict-name", conflictName);
    set("dav-sync-conflict-into-target", conflictIntoTarget);
    set("dav-sync-conflict-into-source", conflictIntoSource);
    await flush();
    assert.equal(node("dav-sync-preview")?.props.disabled, false);
    await node("dav-sync-preview")?.props.onClick();
    await flush();
    assert.match(visible(), new RegExp(conflict.sourceSHA256));
    assert.match(visible(), new RegExp(conflict.targetSHA256));
    assert.equal(applied, 0);
    set("dav-sync-conflict-into-source", conflictIntoSource + ".old");
    await flush();
    assert.equal(node("dav-sync-apply"), undefined);
    set("dav-sync-conflict-into-source", conflictIntoSource);
    await flush();
    await node("dav-sync-preview")?.props.onClick();
    await flush();
    await node("dav-sync-apply")?.props.onClick();
    await flush();
    assert.equal(applied, 1);
    assert.match(visible(), /已验证复制完成/);
    batch = true;
    await node("dav-sync-batch-add")?.props.onClick();
    await flush();
    assert.equal(node("dav-sync-preview")?.props.disabled, true);
    set("dav-sync-batch-original-0", batchSecond.original);
    set("dav-sync-batch-target-0", conflictIntoTarget);
    set("dav-sync-batch-source-0", batchSecond.intoSource);
    await flush();
    assert.equal(node("dav-sync-preview")?.props.disabled, true);
    set("dav-sync-batch-target-0", batchSecond.intoTarget);
    await flush();
    assert.equal(node("dav-sync-preview")?.props.disabled, false);
    await node("dav-sync-preview")?.props.onClick();
    await flush();
    assert.ok(node("dav-sync-batch-review"));
    assert.match(visible(), /确认保全整批版本/);
    assert.match(visible(), new RegExp("b".repeat(64)));
    assert.equal(applied, 1);
    set("dav-sync-batch-original-0", "并未审核.txt");
    await flush();
    assert.equal(node("dav-sync-apply"), undefined);
    set("dav-sync-batch-original-0", batchSecond.original);
    await flush();
    await node("dav-sync-preview")?.props.onClick();
    await flush();
    await node("dav-sync-apply")?.props.onClick();
    await flush();
    assert.equal(applied, 2);
  } finally {
    mounted.app.unmount();
  }
});

for (const changed of [
  "from",
  "to",
  "source-folder",
  "target-folder",
  "both",
  "recursive",
  "conflict",
]) {
  test(
    "conflict copies belong only to the chosen pair: " + changed,
    async () => {
      const ids = ["a", "b", "c"].map((c) => "dav-" + c.repeat(32));
      const previews: unknown[] = [];
      let applied = 0;
      const host = harness(
        async () => {
          throw Error("unexpected request");
        },
        undefined,
        {
          imports: {
            "./files-dav-catalog-api": {
              loadDAVCatalog: async () => ({
                active: ids[0],
                sources: ids.map((id, i) => ({
                  id,
                  collection: "https://dav.example/" + i + "/",
                })),
              }),
            },
            "./files-dav-sync-api": {
              parseDAVSyncFolder,
              probeDAVSync: async () => {},
              previewDAVSync: async (input: unknown) => {
                const request = JSON.parse(JSON.stringify(input));
                previews.push(request);
                const { conflictBatch, conflictName } = request;
                const hashes = {
                  sourceSHA256: "1".repeat(64),
                  targetSHA256: "2".repeat(64),
                };
                return {
                  id: (conflictBatch ? "d" : "e").repeat(48),
                  missing: conflictBatch ? ["L", "L2"] : ["L"],
                  reverseMissing: conflictBatch ? ["R", "R2"] : ["R"],
                  occupied: conflictBatch ? ["old", "other"] : [conflictName],
                  ...(conflictBatch
                    ? {
                        conflicts: conflictBatch.map((row: object) => ({
                          ...row,
                          ...hashes,
                        })),
                      }
                    : { conflict: hashes }),
                  subdirectories: 0,
                };
              },
              applyDAVSync: async () => {
                applied++;
              },
            },
          },
        },
      );
      const mounted = host.mount("DAVSyncPanel.vue", {
        locale: "en",
        owner: "owner",
        session: "one",
        active: true,
      });
      const node = (key: string) =>
        host.nodes().find((n) => n.props["data-testid"] === "dav-sync-" + key);
      const edit = (key: string, value: string | boolean) => {
        const input = node(key);
        assert.ok(input, key);
        input.props["onUpdate:modelValue"](value);
      };
      const fill = (original: string) => {
        edit("conflict-name", original);
        edit("conflict-into-target", "L");
        edit("conflict-into-source", "R");
      };
      try {
        await node("open")!.props.onClick();
        await flush();
        edit("both", true);
        await flush();
        edit("conflict", true);
        await flush();
        fill("old");
        await node("batch-add")!.props.onClick();
        await flush();
        edit("batch-original-0", "other");
        edit("batch-target-0", "L2");
        edit("batch-source-0", "R2");
        edit("source-folder", "/");
        await flush();
        assert.equal(node("preview")!.props.disabled, false);
        await node("preview")!.props.onClick();
        await flush();
        assert.ok(node("batch-review"));
        const oldApply = node("apply")!.props.onClick;
        if (
          changed === "both" ||
          changed === "recursive" ||
          changed === "conflict"
        ) {
          edit(changed, changed === "recursive");
          await flush();
          assert.ok(!node("conflict-name"));
          if (changed !== "conflict") {
            edit(changed, changed === "both");
            await flush();
            assert.ok(!node("conflict-name"));
          }
          edit("conflict", true);
        } else {
          edit(changed, changed.endsWith("folder") ? "second" : ids[2]!);
        }
        await flush();
        assert.ok(!node("apply"));
        assert.ok(!node("batch-original-0"));
        assert.equal(node("preview")!.props.disabled, true);
        await oldApply();
        await node("preview")!.props.onClick();
        assert.equal(previews.length, 1);
        assert.equal(applied, 0);
        edit("conflict-name", "fresh");
        await flush();
        assert.equal(node("preview")!.props.disabled, true);
        fill("fresh");
        await flush();
        await node("preview")!.props.onClick();
        assert.deepEqual(previews[1], {
          from: changed === "from" ? ids[2] : ids[0],
          to: changed === "to" ? ids[2] : ids[1],
          sourceFolder: changed === "source-folder" ? ["second"] : [],
          targetFolder: changed === "target-folder" ? ["second"] : [],
          bidirectional: true,
          preserveConflict: true,
          conflictName: "fresh",
          conflictIntoTarget: "L",
          conflictIntoSource: "R",
        });
        assert.equal(applied, 0);
      } finally {
        mounted.app.unmount();
      }
    },
  );
}

test("batch conflict preview binds each receipt to that file's approved opposite version", async () => {
  const actor = { session: "a".repeat(64), owner: "0".repeat(64) };
  const batch = [
    { original: "甲.txt", intoTarget: "来源甲.txt", intoSource: "目标甲.txt" },
    { original: "乙.txt", intoTarget: "来源乙.txt", intoSource: "目标乙.txt" },
  ];
  const scope = {
    from: "dav-" + "1".repeat(32),
    to: "dav-" + "2".repeat(32),
    sourceFolder: [],
    targetFolder: [],
    bidirectional: true as const,
    preserveConflict: true as const,
    conflictBatch: batch,
  };
  const conflicts = batch.map((row, i) => ({
    ...row,
    sourceSHA256: String(i + 1).repeat(64),
    targetSHA256: String(i + 3).repeat(64),
  }));
  const entry = (name: string) => ({
    name,
    directory: false,
    etag: '"version"',
  });
  const plan = {
    digest: "4".repeat(64),
    subdirectories: 0,
    bidirectional: true,
    occupied: batch.map((row) => row.original),
    conflicts,
    missing: batch.map((row) => entry(row.intoTarget)),
    reverseMissing: batch.map((row) => entry(row.intoSource)),
  };
  const original = globalThis.fetch;
  let reply: object;
  setExpectedSession(actor.session);
  globalThis.fetch = async () => {
    const body = JSON.stringify(reply);
    return new Response(body, {
      headers: {
        "Content-Length": String(Buffer.byteLength(body)),
        "Content-Type": "application/json",
      },
    });
  };
  try {
    const signal = new AbortController().signal;
    reply = {
      id: "c".repeat(48),
      plan: { ...plan, conflicts: [...conflicts].reverse() },
    };
    await assert.rejects(
      previewDAVSync(scope, actor, signal),
      /dav_sync_unverified/,
    );
    reply = { id: "c".repeat(48), plan };
    const approved = await previewDAVSync(scope, actor, signal);
    assert.deepEqual(approved.conflicts, conflicts);
    const forward = conflicts.map((row) => ({
      name: row.intoTarget,
      sha256: row.sourceSHA256,
    }));
    const reverse = conflicts.map((row) => ({
      name: row.intoSource,
      sha256: row.targetSHA256,
      toSource: true,
    }));
    reply = {
      state: "completed",
      copied: [forward[1], forward[0], ...reverse],
    };
    await assert.rejects(
      applyDAVSync(approved, actor, signal),
      /dav_sync_unverified/,
    );
    reply = {
      state: "stopped",
      copied: forward,
      failed: batch[0].intoSource,
      failedToSource: true,
    };
    assert.equal(
      (await applyDAVSync(approved, actor, signal)).state,
      "stopped",
    );
    reply = {
      state: "completed",
      copied: [
        forward[0],
        { ...forward[1], sha256: conflicts[0].sourceSHA256 },
        ...reverse,
      ],
    };
    await assert.rejects(
      applyDAVSync(approved, actor, signal),
      /dav_sync_unverified/,
    );
    reply = { state: "completed", copied: [...forward, ...reverse] };
    assert.equal(
      (await applyDAVSync(approved, actor, signal)).copied.length,
      4,
    );
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});

test("recheck a new WebDAV destination without remounting or replaying a copy", async () => {
  const actor = { owner: "e".repeat(64), session: "d".repeat(64) };
  const row = (letter: string) => ({
    id: "dav-" + letter.repeat(32),
    collection: "https://" + letter + ".example/",
    caSha256: letter.repeat(64),
    privateLan: false,
  });
  const a = row("a"),
    b = row("b");
  const id = () => reads.toString().repeat(48);
  const digest = "f".repeat(64);
  const file = "report.txt";
  const original = globalThis.fetch;
  const calls: string[] = [];
  let reads = 0;
  const host = harness(async () => {
    throw Error("unexpected transport");
  });
  const mounted = host.mount("DAVSyncPanel.vue", {
    locale: "zh-Hans",
    active: true,
    ...actor,
  });
  const node = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "dav-sync-" + id);
  const text = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  async function click(id: string) {
    const action = node(id);
    assert.ok(action, id);
    assert.notEqual(action.props.disabled, true);
    await action.props.onClick();
    await flush();
  }
  async function choose() {
    node("from")?.props["onUpdate:modelValue"](a.id);
    node("to")?.props["onUpdate:modelValue"](b.id);
    await flush();
    await click("preview");
  }
  setExpectedSession(actor.session);
  globalThis.fetch = async (url, init) => {
    const route = String(url).slice("/api/files/dav-source/".length);
    calls.push(init?.method + " " + route);
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("X-Happy-Session"), actor.session);
    assert.equal(headers.get("X-Happy-Owner"), actor.owner);
    function json(value: unknown, status = 200) {
      const body = JSON.stringify(value);
      return new Response(body, {
        status,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(body)),
        },
      });
    }
    if (route === "sync") return json({ ready: true });
    if (route === "registry/catalog") {
      reads++;
      if (reads === 3) return json({}, 403);
      return json({
        active: a.id,
        editable: true,
        revision: reads,
        sources: reads === 1 ? [a] : [a, b],
      });
    }
    if (route === "sync/preview") {
      assert.deepEqual(JSON.parse(String(init?.body)), {
        from: a.id,
        to: b.id,
        sourceFolder: [],
        targetFolder: [],
      });
      return json({
        id: id(),
        plan: {
          digest,
          missing: [{ name: file, directory: false, etag: '"abc"' }],
          occupied: [],
          subdirectories: 0,
        },
      });
    }
    assert.equal(route, "sync/apply");
    assert.deepEqual(JSON.parse(String(init?.body)), {
      planId: id(),
      confirm: true,
    });
    if (reads === 5) throw Error("response lost");
    return json({
      state: "completed",
      copied: [{ name: file, sha256: digest }],
    });
  };
  try {
    await click("open");
    assert.equal(node("preview"), undefined);
    await click("reload");
    assert.deepEqual(calls, [
      "GET sync",
      "GET registry/catalog",
      "GET sync",
      "GET registry/catalog",
    ]);
    assert.equal(node("preview")?.props.disabled, true);
    await choose();
    const approval = node("apply");
    assert.ok(approval);
    await click("reload");
    assert.equal(node("apply"), undefined);
    assert.equal(node("preview"), undefined);
    await approval.props.onClick();
    await click("reload");
    assert.equal(node("preview")?.props.disabled, true);
    await choose();
    await click("apply");
    assert.match(text(), /已验证复制完成/);
    await click("reload");
    assert.match(text(), /已验证复制完成/);
    assert.match(text(), /report.txt/);
    await choose();
    await click("apply");
    assert.match(text(), /结果未完全确认/);
    await click("reload");
    assert.match(text(), /结果未完全确认/);
    assert.doesNotMatch(text(), /已验证复制完成/);
    mounted.props.owner = "f".repeat(64);
    await flush();
    assert.doesNotMatch(text(), /结果未完全确认/);
    assert.equal(node("preview"), undefined);
    assert.ok(node("open"));
    assert.deepEqual(
      calls.filter((c) => c.startsWith("POST")),
      [
        "POST sync/preview",
        "POST sync/preview",
        "POST sync/apply",
        "POST sync/preview",
        "POST sync/apply",
      ],
    );
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
    mounted.app.unmount();
  }
});

test("lost WebDAV copy: read only its original scope, preserve uncertainty and leave fresh approvals alone", async () => {
  const actor = { owner: "e".repeat(64), session: "d".repeat(64) };
  const sources = ["a", "b"].map((letter) => ({
    id: "dav-" + letter.repeat(32),
    collection: "https://" + letter + ".example/",
    caSha256: letter.repeat(64),
    privateLan: false,
  }));
  const observation = "1".repeat(64);
  const original = globalThis.fetch;
  const calls: string[] = [];
  let previews = 0,
    reads = 0;
  let finish!: () => void;
  const host = harness(async () => {
    throw Error("unexpected transport");
  });
  const mounted = host.mount("DAVSyncPanel.vue", {
    locale: "zh-Hans",
    active: true,
    ...actor,
  });
  const node = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "dav-sync-" + id);
  const text = () =>
    host
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  async function click(id: string) {
    const button = node(id);
    assert.ok(button, id);
    assert.notEqual(button.props.disabled, true);
    await button.props.onClick();
    await flush();
  }
  const entry = (name: string, etag = '"v1"') => ({
    name,
    directory: false,
    etag,
  });
  const plan = {
    bidirectional: true,
    digest: "c".repeat(64),
    subdirectories: 0,
    occupied: [],
    missing: [entry("same.txt"), entry("old.txt")],
    reverseMissing: [entry("back.txt")],
  };
  setExpectedSession(actor.session);
  globalThis.fetch = async (url, init) => {
    const route = String(url).slice("/api/files/dav-source/".length);
    calls.push(route);
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("X-Happy-Session"), actor.session);
    assert.equal(headers.get("X-Happy-Owner"), actor.owner);
    const json = (data: unknown, status = 200) => {
      const body = JSON.stringify(data);
      return new Response(body, {
        status,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(body)),
        },
      });
    };
    if (route === "sync") return json({ ready: true });
    if (route === "registry/catalog")
      return json({
        active: sources[0]!.id,
        editable: true,
        revision: 1,
        sources,
      });
    const body = JSON.parse(String(init?.body));
    if (route === "sync/preview") {
      previews++;
      return json({
        id: String(previews).repeat(48),
        observation: String(previews).repeat(64),
        plan,
      });
    }
    if (route === "sync/apply") {
      assert.deepEqual(body, { planId: "1".repeat(48), confirm: true });
      throw Error("lost reply");
    }
    assert.equal(route, "sync/inspect");
    assert.deepEqual(body, { observation });
    reads++;
    if (reads === 2) return json({}, 412);
    if (reads === 3)
      await new Promise<void>((resolve) => {
        finish = resolve;
      });
    return json({
      observation,
      checks: [
        {
          name: "same.txt",
          toSource: false,
          bytes: 3,
          sha256: "c".repeat(64),
          state: "bytesMatch",
        },
        {
          name: "old.txt",
          toSource: false,
          bytes: 3,
          sha256: "a".repeat(64),
          state: "bytesDifferent",
        },
        {
          name: "back.txt",
          toSource: true,
          bytes: 5,
          sha256: "e".repeat(64),
          state: "unresolved",
        },
      ],
    });
  };
  try {
    await click("open");
    node("both")!.props["onUpdate:modelValue"](true);
    node("source-folder")!.props["onUpdate:modelValue"]("Q4");
    await flush();
    await click("preview");
    assert.equal(node("inspect"), undefined);
    const staleApply = node("apply")!.props.onClick;
    await click("apply");
    await click("reload");
    assert.equal(reads, 0);
    assert.match(text(), /结果未完全确认/);
    assert.match(text(), /Q4/);
    await click("inspect");
    assert.equal(node("apply"), undefined);
    assert.match(text(), /与原复制内容一致/);
    assert.match(text(), /内容不同/);
    assert.match(text(), /未核实/);
    assert.match(text(), /写回来源目录/);
    assert.doesNotMatch(text(), /unrelated|已验证复制完成/);
    await click("inspect");
    assert.doesNotMatch(text(), /未核实/);
    assert.match(text(), /结果未完全确认/);
    node("from")!.props["onUpdate:modelValue"](sources[0]!.id);
    node("to")!.props["onUpdate:modelValue"](sources[1]!.id);
    node("both")!.props["onUpdate:modelValue"](true);
    await flush();
    await click("preview");
    assert.match(text(), /结果未完全确认/);
    assert.ok(node("apply"));
    await staleApply();
    await flush();
    assert.ok(node("apply"));
    const late = click("inspect");
    await flush();
    mounted.props.session = "f".repeat(64);
    await flush();
    finish();
    await late;
    assert.equal(node("inspect"), undefined);
    assert.doesNotMatch(text(), /结果未完全确认|Q4|未核实/);
    assert.equal(calls.filter((x) => x === "sync/apply").length, 1);
    assert.equal(previews, 2);
    assert.equal(reads, 3);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
    mounted.app.unmount();
  }
});

test("a conflict observation pins the reviewed byte hashes and never accepts a second executable plan", async () => {
  const { inspectDAVSync } = await import("../src/files-dav-sync-api.ts");
  const actor = { owner: "1".repeat(64), session: "2".repeat(64) };
  const ref = "3".repeat(64);
  const original = globalThis.fetch;
  const scope = {
    from: "dav-" + "a".repeat(32),
    to: "dav-" + "b".repeat(32),
    sourceFolder: [],
    targetFolder: [],
    bidirectional: true as const,
    preserveConflict: true as const,
    conflictName: "shared",
    conflictIntoTarget: "left",
    conflictIntoSource: "right",
  };
  const entry = (name: string) => ({ name, directory: false, etag: '"v1"' });
  const conflict = {
    sourceSHA256: "a".repeat(64),
    targetSHA256: "b".repeat(64),
  };
  const plan = {
    digest: "c".repeat(64),
    bidirectional: true,
    occupied: ["shared"],
    subdirectories: 0,
    missing: [],
    conflict,
  };
  const forward = {
    name: "left",
    toSource: false,
    bytes: 4,
    sha256: conflict.sourceSHA256,
    state: "bytesMatch",
  };
  const reverse = {
    name: "right",
    toSource: true,
    bytes: 6,
    sha256: conflict.targetSHA256,
    state: "bytesMatch",
  };
  const response = { observation: ref, checks: [forward, reverse] };
  let result: unknown = response;
  setExpectedSession(actor.session);
  globalThis.fetch = async (url, init) => {
    const preview = String(url).endsWith("/preview");
    if (!preview) {
      assert.equal(String(url), "/api/files/dav-source/sync/inspect");
      assert.deepEqual(JSON.parse(String(init?.body)), { observation: ref });
    }
    const raw = JSON.stringify(
      preview
        ? {
            ...response,
            id: "d".repeat(48),
            plan: {
              ...plan,
              missing: [entry("left")],
              reverseMissing: [entry("right")],
            },
          }
        : result,
    );
    return new Response(raw, {
      headers: {
        "Content-Length": String(raw.length),
        "Content-Type": "application/json",
      },
    });
  };
  try {
    const signal = new AbortController().signal;
    const approved = await previewDAVSync(scope, actor, signal);
    const evidence = approved.observation!;
    assert.ok(evidence);
    assert.equal("id" in evidence, false);
    const inspect = () => inspectDAVSync(evidence, actor, signal);
    assert.deepEqual(
      (await inspect()).map((x) => x.state),
      ["bytesMatch", "bytesMatch"],
    );
    result = { ...response, checks: [forward] };
    assert.deepEqual(
      (await inspect()).map((x) => x.state),
      ["bytesMatch", "unresolved"],
    );
    for (result of [
      { ...response, id: approved.id },
      { ...response, observation: "f".repeat(64) },
      { ...response, checks: [forward, forward] },
      { ...response, checks: [reverse, forward] },
      { ...response, checks: [{ ...forward, toSource: true }] },
      { ...response, checks: [{ ...forward, sha256: "f".repeat(64) }] },
      { ...response, checks: [{ ...forward, bytes: 8 * 1024 * 1024 + 1 }] },
      { ...response, checks: [{ ...forward, name: "other" }] },
      { ...response, checks: [{ ...forward, state: "completed" }] },
      { ...response, checks: [{ ...forward, id: approved.id }] },
    ])
      await assert.rejects(inspect(), /dav_sync_unverified/);
  } finally {
    globalThis.fetch = original;
    setExpectedSession("");
  }
});
