/* eslint-disable @typescript-eslint/no-explicit-any -- Synthetic hostile DTOs and deferred transport, never real network. */
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { reactive } from "vue";
import {
  NewFileBrowserController,
  type FileBrowserController,
  FILE_LIMITS,
  type FileItem,
  type FilePlan,
  type FileReceipt,
  type FileSnapshot,
  type FileState,
  type FileTransport,
} from "../src/file-browser-model.ts";
const clone = <T>(v: T): T => structuredClone(v);
const source = (): FileItem => ({
  id: "f-" + "1".repeat(32),
  name: "Original.txt",
  bytes: 1,
  sha256: "a".repeat(64),
  revision: 1,
  trashed: false,
});
const snapshot = (): FileSnapshot => ({
  schema: 2,
  storeId: "fs-" + "2".repeat(32),
  version: 3,
  blocked: false,
  observation: "current",
  items: [source()],
  stages: [],
  receipts: [],
  limits: FILE_LIMITS,
});
function seal(p: FilePlan) {
  const raw = JSON.stringify({
    operation: p.operation,
    storeId: p.storeId,
    identityVersion: p.identityVersion,
    version: p.version,
    before: p.before,
    after: p.after,
    stageId: p.stageId,
  }).replace(
    /[<>&\u2028\u2029]/g,
    (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
  );
  p.digest = createHash("sha256").update(raw).digest("hex");
  return p;
}
const plan = (): FilePlan =>
  seal({
    id: "p-" + "3".repeat(32),
    operation: "rename",
    storeId: snapshot().storeId,
    identityVersion: 7,
    version: 3,
    before: source(),
    after: { ...source(), name: "Renamed.txt", revision: 2 },
    stageId: null,
    expiresAt: new Date(Date.now() + 90000).toISOString(),
    digest: "",
  });
const receipt = (
  p: FilePlan,
  status: FileReceipt["status"] = "committed",
): FileReceipt => ({
  id: "r-" + "4".repeat(32),
  planId: p.id,
  operation: p.operation,
  storeId: p.storeId,
  identityVersion: p.identityVersion,
  stageId: p.stageId,
  planDigest: p.digest,
  fileId: p.after.id,
  baseVersion: p.version,
  resultVersion:
    status === "committed"
      ? p.version + 1
      : status === "not_applied"
        ? p.version
        : null,
  before: p.before,
  after: p.after,
  status,
  recordedAt: "2026-11-13T00:00:00Z",
});
function deferred<T>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { resolve, promise };
}
type FileTestController = Pick<
  FileBrowserController,
  keyof FileBrowserController
>;
function setup(
  onState?: (state: FileState) => void,
  reactiveController = false,
) {
  const calls: { path: string; body: any }[] = [],
    states: FileState[] = [];
  const replies = {
    catalog: (): any => snapshot(),
    preview: (): any => plan(),
    execute: (): any => {
      throw Error("offline");
    },
    receipt: (): any => receipt(plan()),
    cancel: (): any => ({ cancelled: true }),
  };
  const transport: FileTransport = {
    async json<T>(path: string, body?: unknown) {
      calls.push({ path, body: clone(body) });
      const read =
        path === "/api/files"
          ? replies.catalog
          : path.endsWith("/preview")
            ? replies.preview
            : path.endsWith("/execute")
              ? replies.execute
              : path.endsWith("/receipt")
                ? replies.receipt
                : path.endsWith("/cancel")
                  ? replies.cancel
                  : () => {
                      throw Error("unexpected_path");
                    };
      return clone(await read()) as T;
    },
    async upload() {
      throw Error("unexpected_upload");
    },
    async download() {
      throw Error("unexpected_download");
    },
  };
  const publish = (s: FileState) => {
    states.push(clone(s));
    onState?.(s);
  };
  const c: FileTestController = reactiveController
    ? reactive(NewFileBrowserController(transport, publish))
    : NewFileBrowserController(transport, publish);
  c.setAuthority("synthetic-session", 7);
  c.configure(true, true, false);
  return { c, calls, states, replies };
}
function reactiveSetup(onState?: (state: FileState) => void) {
  return setup(onState, true);
}
async function draft(h: ReturnType<typeof setup>) {
  await h.c.load();
  h.c.startRename(source());
  h.c.setRenameName("Renamed.txt");
}
const count = (h: ReturnType<typeof setup>, end: string) =>
  h.calls.filter((c) => c.path.endsWith(end)).length;

test("rename requires schema2, current active exact source, and exclusive mutation state", async () => {
  const guards: [string, (h: ReturnType<typeof setup>) => void][] = [
    [
      "schema1",
      (h) => {
        h.c.snapshot!.schema = 1;
      },
    ],
    [
      "last verified",
      (h) => {
        h.c.snapshot!.observation = "last_verified";
        h.c.snapshot!.blocked = true;
      },
    ],
    [
      "detached",
      (h) => {
        h.c.snapshot!.items[0]!.bytes++;
      },
    ],
    [
      "missing",
      (h) => {
        h.c.snapshot!.items = [];
      },
    ],
    [
      "trash",
      (h) => {
        h.c.snapshot!.items[0]!.trashed = true;
      },
    ],
    [
      "name",
      (h) => {
        h.c.name = "upload.txt";
      },
    ],
    [
      "selected",
      (h) => {
        h.c.select(new File([], "upload.txt"), "upload.txt");
      },
    ],
    [
      "stage",
      (h) => {
        h.c.stageRecord = {
          id: "s-" + "5".repeat(32),
          name: "upload.txt",
          bytes: 0,
          sha256: null,
          status: "reserved",
          expiresAt: plan().expiresAt,
        };
      },
    ],
    [
      "review",
      (h) => {
        h.c.plan = plan();
        h.c.awaiting = true;
      },
    ],
    [
      "initializer",
      (h) => {
        h.c.initPlan = {} as any;
      },
    ],
    [
      "pending",
      (h) => {
        h.c.pending = true;
      },
    ],
    [
      "unknown",
      (h) => {
        h.c.unknown = true;
      },
    ],
    [
      "blocked",
      (h) => {
        h.c.configure(true, true, true);
      },
    ],
    [
      "uninitialized",
      (h) => {
        h.c.configure(true, false, false);
      },
    ],
    [
      "authority",
      (h) => {
        h.c.configure(false, true, false);
      },
    ],
    [
      "route",
      (h) => {
        h.c.setActive(false);
      },
    ],
  ];
  for (const [name, change] of guards) {
    const h = setup();
    try {
      await h.c.load();
      change(h);
      h.c.startRename(source());
      await h.c.previewRename();
      assert.equal(h.c.renameDraft, null, name);
      assert.equal(count(h, "/preview"), 0, name);
    } finally {
      h.c.dispose();
    }
  }
});
test("detached rename draft owns dirty state and excludes upload, trash and restore", async () => {
  const h = setup();
  try {
    await h.c.load();
    const selected = source();
    h.c.startRename(selected);
    selected.name = "outside.txt";
    assert.deepEqual(h.c.renameDraft, { item: source(), name: "Original.txt" });
    assert.equal(h.c.dirty, true);
    assert.equal(h.states.at(-1)!.dirty, true);
    h.c.select(new File([], "upload.txt"), "upload.txt");
    await h.c.stage();
    await h.c.previewTrash(source());
    await h.c.previewRestore({ ...source(), trashed: true });
    assert.equal(h.c.selected, null);
    assert.equal(h.c.name, "");
    assert.equal(count(h, "/preview"), 0);
    h.c.discardRename();
    assert.equal(h.c.renameDraft, null);
    assert.equal(h.c.dirty, false);
  } finally {
    h.c.dispose();
  }
});
test("exact no-op and invalid names preserve unnormalized draft without dispatch", async () => {
  const h = setup();
  try {
    await draft(h);
    for (const [name, error] of [
      ["Original.txt", "files_conflict"],
      ["", "files_invalid"],
      [" invalid.txt", "files_invalid"],
      ["e\u0301.txt", "files_invalid"],
      ["bad/name", "files_invalid"],
      ["a".repeat(121), "files_invalid"],
    ]) {
      h.c.setRenameName(name!);
      await h.c.previewRename();
      assert.equal(h.c.error, error);
      assert.equal(h.c.renameDraft?.name, name);
    }
    assert.equal(count(h, "/preview"), 0);
  } finally {
    h.c.dispose();
  }
});
test("case-only and collision names reach sole server collision authority unchanged", async () => {
  for (const name of ["original.txt", "RESERVED.txt", "Straße.txt"]) {
    const h = setup();
    h.replies.catalog = () => ({
      ...snapshot(),
      items: [
        source(),
        { ...source(), id: "f-" + "9".repeat(32), name: "reserved.txt" },
      ],
    });
    h.replies.preview = () => {
      throw Error("files_name_conflict");
    };
    try {
      await draft(h);
      h.c.setRenameName(name);
      await h.c.previewRename();
      assert.deepEqual(h.calls.at(-1), {
        path: "/api/files/preview",
        body: {
          operation: "rename",
          version: 3,
          fileId: source().id,
          revision: 1,
          name,
        },
      });
      assert.equal(h.c.error, "files_name_conflict");
      assert.equal(h.c.renameDraft?.name, name);
      assert.equal(count(h, "/preview"), 1);
    } finally {
      h.c.dispose();
    }
  }
});
test("valid detached preview binds five request fields and locks editor until cancellation", async () => {
  const h = setup(),
    p = plan();
  h.replies.preview = () => p;
  try {
    await draft(h);
    await h.c.previewRename();
    assert.deepEqual(h.calls.at(-1), {
      path: "/api/files/preview",
      body: {
        operation: "rename",
        version: 3,
        fileId: source().id,
        revision: 1,
        name: "Renamed.txt",
      },
    });
    assert.deepEqual(h.c.plan, p);
    p.after.name = "outside.txt";
    assert.equal(h.c.plan!.after.name, "Renamed.txt");
    assert.equal(h.c.awaiting, true);
    h.c.setRenameName("Changed.txt");
    h.c.discardRename();
    h.c.startRename(source());
    assert.equal(h.c.renameDraft?.name, "Renamed.txt");
    await h.c.cancel();
    assert.equal(h.c.plan, null);
    assert.equal(h.c.awaiting, false);
    assert.deepEqual(h.c.renameDraft, { item: source(), name: "Renamed.txt" });
    assert.equal(count(h, "/preview"), 1);
    assert.equal(count(h, "/cancel"), 1);
    h.c.setRenameName("Editable.txt");
    assert.equal(h.c.renameDraft?.name, "Editable.txt");
  } finally {
    h.c.dispose();
  }
});
const badPlans: [string, (p: FilePlan) => void][] = [
  [
    "self-consistent wrong after name",
    (p) => {
      p.after.name = "Wrong.txt";
      seal(p);
    },
  ],
  [
    "before name",
    (p) => {
      p.before!.name = "Other.txt";
      seal(p);
    },
  ],
  [
    "before ID",
    (p) => {
      p.before!.id = p.after.id = "f-" + "8".repeat(32);
      seal(p);
    },
  ],
  [
    "before bytes",
    (p) => {
      p.before!.bytes = p.after.bytes = 2;
      seal(p);
    },
  ],
  [
    "before SHA",
    (p) => {
      p.before!.sha256 = p.after.sha256 = "b".repeat(64);
      seal(p);
    },
  ],
  [
    "before revision",
    (p) => {
      p.before!.revision = 2;
      p.after.revision = 3;
      seal(p);
    },
  ],
  [
    "store",
    (p) => {
      p.storeId = "fs-" + "8".repeat(32);
      seal(p);
    },
  ],
  [
    "identity",
    (p) => {
      p.identityVersion++;
      seal(p);
    },
  ],
  [
    "catalog",
    (p) => {
      p.version++;
      seal(p);
    },
  ],
  [
    "expired",
    (p) => {
      p.expiresAt = "2020-01-01T00:00:00Z";
    },
  ],
  [
    "overlong expiry",
    (p) => {
      p.expiresAt = new Date(Date.now() + 130000).toISOString();
    },
  ],
  [
    "digest",
    (p) => {
      p.digest = "b".repeat(64);
    },
  ],
  [
    "unknown key",
    (p) => {
      (p as any).key = "k-" + "8".repeat(32);
    },
  ],
];
for (const [name, change] of badPlans)
  test(`preview rejects ${name} and retains editable draft`, async () => {
    const h = setup(),
      p = plan();
    change(p);
    h.replies.preview = () => p;
    try {
      await draft(h);
      await h.c.previewRename();
      assert.equal(h.c.plan, null);
      assert.equal(h.c.awaiting, false);
      assert.equal(h.c.renameDraft?.name, "Renamed.txt");
      assert.ok(["files_invalid", "files_conflict"].includes(h.c.error));
    } finally {
      h.c.dispose();
    }
  });

test("unchanged refresh preserves draft, changed source stays non-executable until row reselection", async () => {
  const h = setup();
  try {
    await draft(h);
    await h.c.load();
    assert.deepEqual(h.c.renameDraft, { item: source(), name: "Renamed.txt" });
    const changed = { ...source(), name: "Server.txt", revision: 2 };
    h.replies.catalog = () => ({ ...snapshot(), version: 4, items: [changed] });
    await h.c.load();
    await h.c.previewRename();
    assert.equal(count(h, "/preview"), 0);
    assert.deepEqual(h.c.renameDraft, { item: source(), name: "Renamed.txt" });
    h.c.startRename(changed);
    assert.deepEqual(h.c.renameDraft, { item: changed, name: "Server.txt" });
    h.c.setRenameName("Next.txt");
    const p = seal({
      ...plan(),
      version: 4,
      before: changed,
      after: { ...changed, revision: 3, name: "Next.txt" },
    });
    h.replies.preview = () => p;
    await h.c.previewRename();
    assert.deepEqual(h.c.plan, p);
  } finally {
    h.c.dispose();
  }
});
test("changed source even at unchanged catalog version prevents reviewed rename execution", async () => {
  const h = setup();
  try {
    await draft(h);
    await h.c.previewRename();
    h.replies.catalog = () => ({
      ...snapshot(),
      items: [{ ...source(), name: "Other.txt" }],
    });
    await h.c.load();
    await h.c.approve();
    assert.equal(count(h, "/execute"), 0);
    assert.equal(h.c.plan, null);
    assert.equal(h.c.renameDraft?.name, "Renamed.txt");
  } finally {
    h.c.dispose();
  }
});
const transitions: [string, (c: FileTestController) => void, boolean][] = [
  ["route", (c) => c.setActive(false), true],
  ["session", (c) => c.setAuthority("replacement-session", 7), false],
  ["identity", (c) => c.setAuthority("synthetic-session", 8), false],
  ["disposal", (c) => c.dispose(), true],
  ["lost capability", (c) => c.configure(false, true, false), true],
];
for (const [name, change] of transitions)
  test(`${name} clears names and late load cannot restore them`, async () => {
    const h = setup();
    try {
      await draft(h);
      const pending = deferred<FileSnapshot>();
      h.replies.catalog = () => pending.promise;
      const loading = h.c.load();
      change(h.c);
      pending.resolve(snapshot());
      await loading;
      assert.equal(h.c.renameDraft, null);
      assert.equal(h.c.plan, null);
      assert.equal(h.c.awaiting, false);
    } finally {
      h.c.dispose();
    }
  });
for (const [name, change, cleanup] of transitions)
  test(`late preview after ${name} never restores state, cancels at most once`, async () => {
    const h = setup();
    try {
      await draft(h);
      const pending = deferred<FilePlan>();
      h.replies.preview = () => pending.promise;
      const reviewing = h.c.previewRename();
      change(h.c);
      pending.resolve(plan());
      await reviewing;
      await Promise.resolve();
      assert.equal(h.c.renameDraft, null);
      assert.equal(h.c.plan, null);
      assert.equal(h.c.awaiting, false);
      assert.equal(count(h, "/cancel"), cleanup ? 1 : 0);
      h.c.dispose();
      await Promise.resolve();
      assert.ok(count(h, "/cancel") <= 1);
    } finally {
      h.c.dispose();
    }
  });
test("duplicate cancellation plus route hiding cancels a reviewed rename once", async () => {
  const h = setup();
  try {
    await draft(h);
    await h.c.previewRename();
    const pending = deferred<{ cancelled: boolean }>();
    h.replies.cancel = () => pending.promise;
    const cancelling = h.c.cancel();
    await h.c.cancel();
    h.c.setActive(false);
    pending.resolve({ cancelled: true });
    await cancelling;
    assert.equal(count(h, "/cancel"), 1);
    assert.equal(h.c.renameDraft, null);
    assert.equal(h.c.plan, null);
  } finally {
    h.c.dispose();
  }
});
test("review expiry keeps only non-executable draft without automatic preview", async (t) => {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"] });
  const h = setup();
  try {
    await draft(h);
    await h.c.previewRename();
    t.mock.timers.tick(120000);
    assert.equal(h.c.plan, null);
    assert.equal(h.c.awaiting, false);
    assert.equal(h.c.renameDraft?.name, "Renamed.txt");
    assert.equal(h.c.error, "files_expired");
    assert.equal(count(h, "/preview"), 1);
    await h.c.approve();
    assert.equal(count(h, "/execute"), 0);
  } finally {
    h.c.dispose();
    t.mock.timers.reset();
  }
});
async function lostRename() {
  const h = setup(),
    p = plan();
  h.replies.preview = () => p;
  await draft(h);
  await h.c.previewRename();
  await h.c.approve();
  return { ...h, p };
}
test("dispatch retires draft and plan, keeps detached name/key-free recovery, never retries", async () => {
  const h = await lostRename();
  try {
    assert.equal(h.c.renameDraft, null);
    assert.equal(h.c.plan, null);
    assert.equal(h.c.unknown, true);
    assert.equal(h.c.recovery?.kind, "mutation");
    assert.deepEqual(
      Object.keys(h.c.recovery!).sort(),
      [
        "kind",
        "storeId",
        "planId",
        "operation",
        "planDigest",
        "fileId",
        "baseVersion",
        "expectedRevision",
        "bytes",
        "sha256",
      ].sort(),
    );
    assert.ok(
      !/Original|Renamed|key|before|after/.test(JSON.stringify(h.c.recovery)),
    );
    assert.equal(
      h.states.some(
        (s) =>
          s.unknown &&
          s.recovery?.kind === "mutation" &&
          s.recovery.operation === "rename",
      ),
      true,
    );
    h.p.after.bytes = 7;
    assert.equal((h.c.recovery as any).bytes, 1);
    h.c.startRename(source());
    await h.c.previewRename();
    await h.c.approve();
    await h.c.cancel();
    assert.equal(h.c.unknown, true);
    assert.equal(count(h, "/preview"), 1);
    assert.equal(count(h, "/execute"), 1);
    assert.equal(count(h, "/cancel"), 0);
  } finally {
    h.c.dispose();
  }
});
test("unknown, missing and mismatched original receipts never unlock or refresh", async () => {
  const variants: [string, (p: FilePlan) => any][] = [
    ["unknown", (p) => receipt(p, "unknown")],
    [
      "missing",
      () => {
        throw Error("files_not_found");
      },
    ],
    ["empty", () => ({})],
    ["plan", (p) => ({ ...receipt(p), planId: "p-" + "8".repeat(32) })],
    [
      "operation",
      (p) =>
        receipt(
          seal({
            ...p,
            operation: "trash",
            after: { ...p.before!, trashed: true, revision: 2 },
          }),
        ),
    ],
    [
      "name with valid digest",
      (p) => receipt(seal({ ...p, after: { ...p.after, name: "Wrong.txt" } })),
    ],
    [
      "bytes with valid digest",
      (p) =>
        receipt(
          seal({
            ...p,
            before: { ...p.before!, bytes: 2 },
            after: { ...p.after, bytes: 2 },
          }),
        ),
    ],
    [
      "revision",
      (p) => ({ ...receipt(p), after: { ...p.after, revision: 3 } }),
    ],
  ];
  for (const [name, read] of variants) {
    const h = await lostRename();
    try {
      const saved = clone(h.c.recovery);
      h.replies.receipt = () => read(h.p);
      await h.c.checkReceipt();
      assert.equal(h.c.unknown, true, name);
      assert.deepEqual(h.c.recovery, saved, name);
      assert.equal(count(h, "/api/files"), 1, name);
      assert.equal(count(h, "/execute"), 1, name);
    } finally {
      h.c.dispose();
    }
  }
});
for (const status of ["committed", "not_applied"] as const)
  test(`restored rename ${status} reads only original receipt then authoritative catalog`, async () => {
    const old = await lostRename(),
      saved = clone(old.c.recovery),
      p = old.p;
    old.c.dispose();
    const h = setup();
    h.c.setAuthority("new-session", 9);
    const terminal = receipt(p, status),
      fresh = {
        ...snapshot(),
        version: status === "committed" ? 4 : 3,
        items: status === "committed" ? [p.after] : [source()],
        receipts: [terminal],
      };
    h.replies.receipt = () => terminal;
    h.replies.catalog = () => fresh;
    try {
      h.c.restoreRecovery(saved);
      assert.equal(h.c.unknown, true);
      assert.equal(h.c.plan, null);
      assert.equal(h.c.renameDraft, null);
      await h.c.approve();
      await h.c.checkReceipt();
      assert.deepEqual(
        h.calls.map((c) => c.path),
        ["/api/files/receipt", "/api/files"],
      );
      assert.deepEqual(h.calls[0]!.body, { planId: p.id });
      assert.deepEqual(h.c.snapshot, fresh);
      assert.equal(h.c.unknown, false);
      assert.equal(h.c.recovery, null);
      assert.equal(h.c.plan, null);
      assert.equal(h.c.renameDraft, null);
      await h.c.approve();
      await h.c.checkReceipt();
      assert.equal(h.calls.length, 2);
    } finally {
      h.c.dispose();
    }
  });
test("unknown original receipt pins immutable identity before terminal refresh", async () => {
  const h = await lostRename();
  try {
    h.replies.receipt = () => receipt(h.p, "unknown");
    await h.c.checkReceipt();
    h.replies.receipt = () => ({ ...receipt(h.p), id: "r-" + "9".repeat(32) });
    await h.c.checkReceipt();
    assert.equal(h.c.unknown, true);
    assert.equal(count(h, "/api/files"), 1);
    h.replies.receipt = () => receipt(h.p);
    h.replies.catalog = () => ({
      ...snapshot(),
      version: 4,
      items: [h.p.after],
      receipts: [receipt(h.p)],
    });
    await h.c.checkReceipt();
    assert.equal(h.c.unknown, false);
    assert.equal(count(h, "/api/files"), 2);
  } finally {
    h.c.dispose();
  }
});
test("recovery rejects smuggled draft, File, Plan, names and keys", () => {
  for (const field of ["name", "before", "after", "plan", "file", "key"]) {
    const h = setup();
    try {
      const p = plan();
      h.c.restoreRecovery({
        kind: "mutation",
        storeId: p.storeId,
        planId: p.id,
        operation: "rename",
        planDigest: p.digest,
        fileId: p.after.id,
        baseVersion: p.version,
        expectedRevision: p.after.revision,
        bytes: p.after.bytes,
        sha256: p.after.sha256,
        [field]: "forbidden",
      } as any);
      assert.equal(h.c.recovery, null);
      assert.equal(h.c.unknown, false);
    } finally {
      h.c.dispose();
    }
  }
});

for (const phase of [
  "preview begin",
  "approve begin",
  "execute publication",
] as const) {
  test(`synchronous ${phase} invalidation prevents stale dispatch and recovery publication`, async () => {
    let armed = false;
    const h = setup((s) => {
      if (
        armed &&
        s.pending &&
        (phase !== "execute publication" || s.unknown)
      ) {
        armed = false;
        h.c.setAuthority("replacement-session", 8);
      }
    });
    try {
      await draft(h);
      if (phase !== "preview begin") await h.c.previewRename();
      armed = true;
      if (phase === "preview begin") await h.c.previewRename();
      else await h.c.approve();
      assert.equal(count(h, "/execute"), 0);
      assert.equal(count(h, "/preview"), phase === "preview begin" ? 0 : 1);
      assert.equal(h.c.renameDraft, null);
      assert.equal(h.c.plan, null);
      assert.equal(h.c.recovery, null);
      assert.equal(h.c.unknown, false);
      assert.equal(count(h, "/api/files"), 1);
    } finally {
      h.c.dispose();
    }
  });
}
for (const [name, change] of transitions) {
  test(`late execution after ${name} cannot refresh a replacement generation`, async () => {
    const h = setup(),
      p = plan(),
      pending = deferred<FileReceipt>();
    h.replies.preview = () => p;
    h.replies.execute = () => pending.promise;
    try {
      await draft(h);
      await h.c.previewRename();
      const executing = h.c.approve();
      change(h.c);
      if (!h.c.active) h.c.setActive(true);
      pending.resolve(receipt(p));
      await executing;
      assert.equal(h.c.renameDraft, null);
      assert.equal(h.c.plan, null);
      assert.equal(count(h, "/execute"), 1);
      assert.equal(count(h, "/api/files"), 1);
    } finally {
      h.c.dispose();
    }
  });
}
test("attaching rename recovery aborts an in-flight preview and retires all draft authority", async () => {
  const old = await lostRename(),
    saved = clone(old.c.recovery);
  old.c.dispose();
  const h = setup(),
    pending = deferred<FilePlan>();
  h.replies.preview = () => pending.promise;
  try {
    await draft(h);
    const reviewing = h.c.previewRename();
    h.c.restoreRecovery(saved);
    pending.resolve(plan());
    await reviewing;
    assert.equal(h.c.renameDraft, null);
    assert.equal(h.c.plan, null);
    assert.equal(h.c.unknown, true);
    assert.deepEqual(h.c.recovery, saved);
    await h.c.approve();
    assert.equal(count(h, "/execute"), 0);
    assert.equal(count(h, "/cancel"), 1);
  } finally {
    h.c.dispose();
  }
});
test("catalog history cannot clear unknown execution or reconstruct an approval", async () => {
  const h = await lostRename();
  try {
    const saved = clone(h.c.recovery);
    h.replies.catalog = () => ({
      ...snapshot(),
      version: 4,
      items: [h.p.after],
      receipts: [receipt(h.p)],
    });
    await h.c.load();
    assert.equal(h.c.unknown, true);
    assert.deepEqual(h.c.recovery, saved);
    assert.equal(h.c.plan, null);
    assert.equal(h.c.renameDraft, null);
    await h.c.approve();
    assert.equal(count(h, "/execute"), 1);
  } finally {
    h.c.dispose();
  }
});

test("rename recovery requires a literal operation, never a coercible object", () => {
  const p = plan();
  for (const operation of [["rename"], { toString: () => "rename" }]) {
    const h = setup();
    try {
      h.c.restoreRecovery({
        kind: "mutation",
        storeId: p.storeId,
        planId: p.id,
        operation,
        planDigest: p.digest,
        fileId: p.after.id,
        baseVersion: p.version,
        expectedRevision: p.after.revision,
        bytes: p.after.bytes,
        sha256: p.after.sha256,
      } as any);
      assert.equal(h.c.recovery, null);
      assert.equal(h.c.unknown, false);
    } finally {
      h.c.dispose();
    }
  }
});

const beforeDispatchChanges: [string, (c: FileTestController) => void][] = [
  ["route hide", (c) => c.setActive(false)],
  [
    "route round trip",
    (c) => {
      c.setActive(false);
      c.setActive(true);
    },
  ],
  ["management capability", (c) => c.configure(false, true, false)],
  ["initialized capability", (c) => c.configure(true, false, false)],
  ["write fence", (c) => c.configure(true, true, true)],
  [
    "cancel",
    (c) => {
      void c.cancel();
    },
  ],
];
for (const [name, change] of beforeDispatchChanges) {
  test(`provably unsent rename after synchronous ${name} retires only its recovery and cancels its unused plan once`, async () => {
    let armed = false;
    const h = setup((s) => {
      if (armed && s.pending && s.unknown) {
        armed = false;
        change(h.c);
      }
    });
    try {
      await draft(h);
      await h.c.previewRename();
      armed = true;
      await h.c.approve();
      assert.equal(count(h, "/execute"), 0);
      assert.equal(h.c.recovery, null);
      assert.equal(h.c.unknown, false);
      assert.equal(h.c.plan, null);
      assert.equal(h.c.renameDraft, null);
      assert.equal(h.c.awaiting, false);
      assert.equal(count(h, "/cancel"), 1);
      h.c.configure(true, true, false);
      h.c.setActive(true);
      h.replies.receipt = () => {
        throw Error("files_not_found");
      };
      await h.c.checkReceipt();
      assert.equal(count(h, "/receipt"), 0);
      assert.equal(h.c.locked, false);
      await h.c.approve();
      await h.c.cancel();
      h.c.setActive(false);
      assert.equal(count(h, "/execute"), 0);
      assert.equal(count(h, "/cancel"), 1);
    } finally {
      h.c.dispose();
    }
  });
}

test("provably unsent rename stays retired when its single best-effort cleanup fails", async () => {
  let armed = false;
  const h = setup((s) => {
    if (armed && s.pending && s.unknown) {
      armed = false;
      h.c.setActive(false);
    }
  });
  h.replies.cancel = () => {
    throw Error("offline");
  };
  try {
    await draft(h);
    await h.c.previewRename();
    armed = true;
    await h.c.approve();
    await Promise.resolve();
    h.c.setActive(true);
    assert.equal(count(h, "/execute"), 0);
    assert.equal(count(h, "/cancel"), 1);
    assert.equal(h.c.recovery, null);
    assert.equal(h.c.unknown, false);
    assert.equal(h.c.locked, false);
    await h.c.checkReceipt();
    h.c.dispose();
    assert.equal(count(h, "/cancel"), 1);
  } finally {
    h.c.dispose();
  }
});

test("retiring an unsent attempt cannot clear another identity's restored recovery", async () => {
  const saved = {
    kind: "mutation" as const,
    storeId: snapshot().storeId,
    planId: "p-" + "9".repeat(32),
    operation: "rename" as const,
    planDigest: "b".repeat(64),
    fileId: source().id,
    baseVersion: 9,
    expectedRevision: 4,
    bytes: 1,
    sha256: source().sha256,
  };
  let armed = false;
  const h = setup((s) => {
    if (armed && s.pending && s.unknown) {
      armed = false;
      h.c.setAuthority("replacement-session", 8);
      h.c.restoreRecovery(saved);
    }
  });
  try {
    await draft(h);
    await h.c.previewRename();
    armed = true;
    await h.c.approve();
    assert.equal(count(h, "/execute"), 0);
    assert.equal(count(h, "/cancel"), 0);
    assert.deepEqual(h.c.recovery, saved);
    assert.equal(h.c.unknown, true);
  } finally {
    h.c.dispose();
  }
});

for (const [name, change] of beforeDispatchChanges) {
  test(`dispatched rename remains unknown after ${name} and a missing original receipt`, async () => {
    const h = await lostRename();
    const saved = clone(h.c.recovery);
    try {
      change(h.c);
      h.c.configure(true, true, false);
      h.c.setActive(true);
      h.replies.receipt = () => {
        throw Error("files_not_found");
      };
      await h.c.checkReceipt();
      assert.equal(count(h, "/execute"), 1);
      assert.equal(count(h, "/cancel"), 0);
      assert.deepEqual(h.c.recovery, saved);
      assert.equal(h.c.unknown, true);
      assert.equal(h.c.locked, true);
    } finally {
      h.c.dispose();
    }
  });
}

for (const [name, change] of beforeDispatchChanges) {
  test(`reactive controller retires provably unsent rename after synchronous ${name}`, async () => {
    let armed = false;
    const h = reactiveSetup((s) => {
      if (armed && s.pending && s.unknown) {
        armed = false;
        change(h.c);
      }
    });
    try {
      await draft(h);
      await h.c.previewRename();
      armed = true;
      await h.c.approve();
      assert.equal(count(h, "/execute"), 0);
      assert.equal(count(h, "/cancel"), 1);
      assert.equal(h.c.recovery, null);
      assert.equal(h.c.unknown, false);
      assert.equal(h.states.at(-1)!.recovery, null);
      assert.equal(h.states.at(-1)!.unknown, false);
      h.c.configure(true, true, false);
      h.c.setActive(true);
      h.replies.receipt = () => {
        throw Error("files_not_found");
      };
      await h.c.checkReceipt();
      assert.equal(count(h, "/receipt"), 0);
      assert.equal(h.c.locked, false);
      await h.c.cancel();
      h.c.setActive(false);
      h.c.dispose();
      assert.equal(count(h, "/cancel"), 1);
    } finally {
      h.c.dispose();
    }
  });
}

test("reactive controller preserves a replacement identity's recovery for an equal-valued attempt", async () => {
  let armed = false;
  let saved: FileState["recovery"] = null;
  const h = reactiveSetup((s) => {
    if (armed && s.pending && s.unknown) {
      armed = false;
      saved = clone(s.recovery);
      h.c.setAuthority("replacement-session", 8);
      h.c.restoreRecovery(saved);
    }
  });
  try {
    await draft(h);
    await h.c.previewRename();
    armed = true;
    await h.c.approve();
    assert.equal(count(h, "/execute"), 0);
    assert.equal(count(h, "/cancel"), 0);
    assert.deepEqual(h.c.recovery, saved);
    assert.equal(h.c.unknown, true);
    h.replies.receipt = () => {
      throw Error("files_not_found");
    };
    await h.c.checkReceipt();
    assert.deepEqual(h.c.recovery, saved);
    assert.equal(h.c.unknown, true);
    assert.equal(h.c.locked, true);
  } finally {
    h.c.dispose();
  }
});

for (const [name, change] of beforeDispatchChanges) {
  test(`reactive controller preserves dispatched unknown rename after ${name}`, async () => {
    const h = reactiveSetup();
    try {
      await draft(h);
      await h.c.previewRename();
      await h.c.approve();
      const saved = clone(h.states.at(-1)!.recovery);
      assert.ok(saved);
      assert.equal(count(h, "/execute"), 1);
      change(h.c);
      h.c.configure(true, true, false);
      h.c.setActive(true);
      h.replies.receipt = () => {
        throw Error("files_not_found");
      };
      await h.c.checkReceipt();
      assert.equal(count(h, "/execute"), 1);
      assert.equal(count(h, "/cancel"), 0);
      assert.deepEqual(h.c.recovery, saved);
      assert.equal(h.c.unknown, true);
      assert.equal(h.c.locked, true);
    } finally {
      h.c.dispose();
    }
  });
}

for (const reactiveController of [false, true]) {
  test(`local rename discard remains available after blocked catalog refresh (reactive=${reactiveController})`, async () => {
    const h = setup(undefined, reactiveController);
    try {
      await draft(h);
      h.replies.catalog = () => ({
        ...snapshot(),
        blocked: true,
        observation: "last_verified",
      });
      await h.c.load();
      assert.equal(h.c.locked, true, "storage remains mutation-blocked");
      assert.equal(h.c.renameDraft?.name, "Renamed.txt");
      const calls = h.calls.length;
      await h.c.previewRename();
      assert.equal(h.calls.length, calls, "blocking still forbids previews");
      assert.equal(
        h.c.canDiscardRename,
        true,
        "only local abandonment is permitted",
      );
      h.c.discardRename();
      assert.equal(h.c.renameDraft, null);
      assert.equal(h.c.dirty, false);
      assert.equal(h.states.at(-1)?.dirty, false);
      assert.equal(h.c.locked, true);
      assert.equal(h.c.snapshot?.items[0]?.name, "Original.txt");
      assert.equal(h.calls.length, calls, "discard creates no request");
    } finally {
      h.c.dispose();
    }
  });
}

for (const [name, patch] of [
  ["pending", { pending: true }],
  ["unknown", { unknown: true }],
  ["awaiting", { awaiting: true }],
  ["cancelling", { cancelling: true }],
  ["plan", { plan: plan() }],
  ["initializer review", { initPlan: { id: "6".repeat(48) } }],
  ["stage", { stageRecord: { id: "s-" + "5".repeat(32) } }],
  ["recovery", { recovery: { kind: "mutation", planId: plan().id } }],
  ["inactive", { active: false }],
  ["unauthorized", { canManage: false }],
] as const) {
  test(`local rename discard preserves ${name} safeguards even while storage is blocked`, async () => {
    const h = setup();
    try {
      await draft(h);
      Object.assign(h.c, patch);
      h.c.snapshot!.blocked = true;
      const draftBefore = h.c.renameDraft;
      const calls = h.calls.length;
      assert.equal(h.c.canDiscardRename, false);
      h.c.discardRename();
      assert.equal(h.c.renameDraft, draftBefore);
      assert.equal(h.calls.length, calls);
    } finally {
      h.c.dispose();
    }
  });
}
