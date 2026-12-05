import test from "node:test";
import assert from "node:assert/strict";
import { MutationRegistry } from "../src/mutation-registry.ts";
import {
  receiptEvidence,
  receiptProof,
  type ReceiptEvidence,
} from "../src/receipt-proof.ts";
const scope = { ownerStamp: "b".repeat(64), identityVersion: 4 };
const evidence = (module: string, planId: string): ReceiptEvidence =>
  receiptEvidence({
    module,
    planId,
    actor: "actor-owner",
    digest: "a".repeat(64),
    operation: `${module}.configure`,
    version: 7,
    ...scope,
  });
const job = (e: ReceiptEvidence) => ({
  id: "job-" + e.planId,
  planId: e.planId,
  actor: e.actor ?? "owner-account",
  digest: e.digest,
  operation: e.operation,
  version: e.version,
  at: "2026-11-17T00:00:00Z",
  status: "succeeded",
});
const decode = (v: unknown) => {
  const j = v as ReturnType<typeof job>;
  return j?.operation === "dlna.configure" ||
    j?.operation === "rclone.configure"
    ? j
    : null;
};
test("unknown receipts survive newer receipts and resolve independently across and within modules", () => {
  const r = new MutationRegistry();
  const a = evidence("dlna", "a"),
    b = evidence("dlna", "b"),
    c = evidence("rclone", "c");
  r.retain(a);
  r.retain(b);
  r.retain(c);
  r.state("dlna", false, false, false);
  r.signedOut();
  assert.equal(r.unknown, true);
  assert.equal(r.modules.dlna!.evidence.length, 2);
  // Generic and empty legacy events cannot clear typed evidence.
  r.receipt("dlna", "");
  r.reconcile([job(a), job(b), job(c)]);
  assert.equal(r.modules.dlna!.evidence.length, 2);
  assert.equal(r.reconcileEvidence(a, [job(a)], scope, decode), "succeeded");
  assert.equal(r.modules.dlna!.evidence.length, 1);
  assert.equal(r.unknown, true);
  assert.equal(r.reconcileEvidence(c, [job(c)], scope, decode), "succeeded");
  assert.equal(r.unknown, true);
  assert.equal(r.reconcileEvidence(b, [job(b)], scope, decode), "succeeded");
  assert.equal(r.unknown, false);
});
test("typed proof rejects cross-owner/epoch, mismatched fields, decoder failure and contradictory duplicates", () => {
  const a = evidence("dlna", "a");
  for (const [jobs, context, decoder] of [
    [[job(a)], { ...scope, ownerStamp: "c".repeat(64) }, decode],
    [[{ ...job(a), actor: "other" }], scope, decode],
    [[{ ...job(a), digest: "c".repeat(64) }], scope, decode],
    [[{ ...job(a), operation: "rclone.configure" }], scope, decode],
    [[{ ...job(a), version: 8 }], scope, decode],
    [[job(a), job(a)], scope, decode],
    [[job(a)], scope, () => null],
    [[{ ...job(a), status: "failed", code: "outcome_unknown" }], scope, decode],
    [[{ ...job(a), status: "succeeded", code: "failed" }], scope, decode],
  ] as const)
    assert.equal(receiptProof(a, jobs, context, decoder), "unknown");
  assert.equal(
    receiptProof(a, [job(a)], { ...scope, identityVersion: 5 }, decode),
    "succeeded",
  );
  assert.equal(
    receiptProof(
      a,
      [{ ...job(a), status: "failed", code: "rejected" }],
      scope,
      decode,
    ),
    "failed",
  );
});
test("evidence detached clone and bounded admission never evict unresolved receipts", () => {
  const r = new MutationRegistry();
  const a = evidence("dlna", "a");
  r.retain(a);
  a.digest = "c".repeat(64);
  assert.equal(r.modules.dlna!.evidence[0]!.digest, "a".repeat(64));
  for (let i = 1; i < 64; i++)
    assert.equal(r.retain(evidence("dlna", `p${i}`)), true);
  assert.equal(r.retain(evidence("dlna", "overflow")), false);
  assert.equal(r.modules.dlna!.evidence.length, 64);
  assert.equal(r.unknown, true);
  assert.throws(() =>
    receiptEvidence({ ...evidence("dlna", "x"), secret: "not-public" }),
  );
});
test("legacy multi-receipts are not overwritten, and each readback removes only its own ID", () => {
  const r = new MutationRegistry();
  r.receipt("certificate", "a");
  r.receipt("certificate", "b");
  r.signedOut();
  r.reconcile([{ planId: "b", status: "succeeded" }]);
  assert.equal(r.unknown, true);
  assert.equal(r.modules.certificate!.receipt, "a");
  r.reconcile([{ planId: "a", status: "succeeded" }]);
  assert.equal(r.unknown, false);
});

test("an unrelated terminal receipt does not erase a module-level unknown without evidence", () => {
  const r = new MutationRegistry();
  r.receipt("certificate", "a");
  r.state("ipdb", false, true, false);
  r.reconcile([{ planId: "a", status: "succeeded" }]);
  assert.equal(r.modules.ipdb!.unknown, true);
});
test("owner-bound modules without actor projection rely on complete tuple and strict endpoint decoder", () => {
  const original = evidence("dlna", "no-actor");
  delete original.actor;
  const parsed = receiptEvidence(original);
  assert.equal(
    receiptProof(
      parsed,
      [job(parsed)],
      { ...scope, identityVersion: 9 },
      decode,
    ),
    "succeeded",
  );
  assert.equal(
    receiptProof(
      parsed,
      [{ ...job(parsed), digest: "c".repeat(64) }],
      scope,
      decode,
    ),
    "unknown",
  );
});
test("zero initial configuration version is valid evidence and not confused with identity epoch", () => {
  const e = receiptEvidence({ ...evidence("dlna", "initial"), version: 0 });
  assert.equal(receiptProof(e, [job(e)], scope, decode), "succeeded");
});
test("signout cannot erase an unknown lacking a recoverable identifier", () => {
  const r = new MutationRegistry();
  r.state("dlna", false, true, false);
  r.signedOut();
  assert.equal(r.unknown, true);
});
test("WebDAV configuration receipts retain the existing empty operation without generalizing it", () => {
  const e = receiptEvidence({
    ...evidence("webdav", "config"),
    operation: "",
    version: 8,
  });
  const j = { ...job(e), operation: undefined };
  assert.equal(
    receiptProof(e, [j], scope, () => j),
    "succeeded",
  );
  assert.throws(() =>
    receiptEvidence({ ...evidence("dlna", "invalid"), operation: "" }),
  );
});
