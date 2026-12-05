import assert from "node:assert/strict";
import test from "node:test";
import {
  initialFolderMove,
  reduceFolderMove,
  type FolderMoveState,
} from "../src/file-browser-folder-move-model.ts";

const proposal = {
  folder: "d-22222222222222222222222222222222",
  source: "d-11111111111111111111111111111111",
  destination: "root",
  folderRevision: 2,
  sourceRevision: 3,
  destinationRevision: 4,
  generation: 12,
};
const scope = { session: "session", owner: "owner", identityVersion: 1 };
const bind = { scope, candidates: [proposal] };
const now = Date.parse("2026-11-22T10:00:00Z");
const plan = {
  ...proposal,
  planId: "p-" + "a".repeat(32),
  reviewDigest: "b".repeat(64),
  expiresAt: "2026-11-22T10:00:30.123456789Z",
};
const receipt = {
  receiptId: "r-" + "c".repeat(32),
  status: "committed",
  generation: 14,
};

const setup = () =>
  reduceFolderMove(initialFolderMove, { type: "authority", authority: bind });
const preview = (prior: FolderMoveState) => {
  const s = reduceFolderMove(prior, { type: "preview", proposal });
  if (s.status !== "previewing") throw new Error("expected explicit preview");
  return s;
};
const reviewed = (s: ReturnType<typeof preview>, value: unknown = plan) =>
  reduceFolderMove(s, { type: "previewReply", ticket: s.ticket, value, now });
const confirm = (s: FolderMoveState, when = now) =>
  reduceFolderMove(s, {
    type: "confirm",
    acknowledge: true,
    now: when,
    ticket: s.status === "review" ? s.ticket : Symbol(),
  });

test("closed fd771 preview, explicit confirmation and exact committed receipt", () => {
  const idle = setup();
  assert.equal(idle.status, "idle");
  assert.equal(confirm(idle), idle);
  assert.equal(
    reduceFolderMove(idle, {
      type: "preview",
      proposal: { ...proposal, destinationRevision: 9 },
    }),
    idle,
  );
  const p = preview(idle);
  assert.deepEqual(p.command, proposal);
  assert.equal(confirm(p), p);
  for (const bad of [
    { ...plan, sourceRevision: 5 },
    { ...plan, proof: "private" },
    { ...plan, planId: "p-short" },
    { ...plan, reviewDigest: "A".repeat(64) },
    { ...plan, expiresAt: "2026-02-30T10:20:30Z" },
    { ...plan, expiresAt: "2026-11-22T10:00:30+01:00" },
  ])
    assert.equal(reviewed(p, bad).status, "invalid");
  const s = reviewed(p);
  assert.equal(s.status, "review");
  assert.equal(
    reduceFolderMove(s, {
      type: "confirm",
      acknowledge: false,
      now,
      ticket: s.status === "review" ? s.ticket : Symbol(),
    }),
    s,
  );
  assert.equal(
    confirm(s, Date.parse("2026-11-22T10:00:30.123Z")).status,
    "invalid",
  );
  const busy = confirm(s);
  if (busy.status !== "pending")
    throw new Error("expected exact execute command");
  assert.deepEqual(busy.command, {
    planId: plan.planId,
    reviewDigest: plan.reviewDigest,
    acknowledge: true,
  });
  assert.equal(confirm(busy), busy);
  const done = reduceFolderMove(busy, {
    type: "executeReply",
    ticket: busy.ticket,
    value: receipt,
  });
  assert.deepEqual(done.status === "committed" && done.receipt, receipt);
  assert.equal(confirm(done), done);
});
test("late results cannot resurrect owner context and uncertain submissions are not retryable", () => {
  const a = setup(),
    p = preview(a),
    latest = preview(p);
  assert.equal(
    reduceFolderMove(latest, {
      type: "previewReply",
      ticket: p.ticket,
      value: plan,
      now,
    }),
    latest,
  );
  const b = confirm(reviewed(latest));
  if (b.status !== "pending") throw new Error("expected pending");
  for (const bad of [
    null,
    { ...receipt, generation: 13 },
    { ...receipt, status: "unknown" },
    { ...receipt, path: "/private" },
  ]) {
    const unsure = reduceFolderMove(b, {
      type: "executeReply",
      ticket: b.ticket,
      value: bad,
    });
    assert.equal(unsure.status, "unknown");
    assert.equal(confirm(unsure), unsure);
    assert.equal(
      reduceFolderMove(unsure, { type: "preview", proposal }),
      unsure,
    );
    assert.equal(
      reduceFolderMove(unsure, { type: "authority", authority: bind }),
      unsure,
    );
    const hidden = reduceFolderMove(unsure, {
      type: "authority",
      authority: null,
    });
    assert.equal(hidden.status, "hidden");
    assert.equal(
      reduceFolderMove(hidden, { type: "authority", authority: bind }).status,
      "unknown",
    );
  }
  for (const authority of [
    null,
    { ...bind, scope: { ...scope, identityVersion: 2 } },
  ]) {
    const changed = reduceFolderMove(b, { type: "authority", authority });
    assert.equal(
      reduceFolderMove(changed, {
        type: "executeReply",
        ticket: b.ticket,
        value: receipt,
      }),
      changed,
    );
    assert.equal(confirm(changed), changed);
  }
});

test("a stale rendered review cannot confirm its replacement and old snapshots cannot restore it", () => {
  const first = preview(setup());
  const a = reviewed(first);
  if (a.status !== "review") throw new Error("missing first review");
  const next = preview(a);
  const b = reviewed(next, { ...plan, planId: "p-" + "d".repeat(32) });
  if (b.status !== "review") throw new Error("missing next review");
  assert.equal(
    reduceFolderMove(b, {
      type: "confirm",
      acknowledge: true,
      now,
      ticket: first.ticket,
    }),
    b,
  );
  const actual = reduceFolderMove(b, {
    type: "confirm",
    acknowledge: true,
    now,
    ticket: next.ticket,
  });
  assert.equal(
    actual.status === "pending" && actual.command.planId,
    "p-" + "d".repeat(32),
  );

  const old = {
    ...bind,
    candidates: [{ ...proposal, generation: proposal.generation - 1 }],
  };
  assert.equal(reduceFolderMove(b, { type: "authority", authority: old }), b);
  const hidden = reduceFolderMove(b, { type: "authority", authority: null });
  assert.equal(
    reduceFolderMove(hidden, { type: "authority", authority: old }).status,
    "hidden",
  );
  const staleLease = { ...old, scope: { ...scope, identityVersion: 2 } };
  assert.equal(
    reduceFolderMove(b, { type: "authority", authority: staleLease }).status,
    "hidden",
  );
});
