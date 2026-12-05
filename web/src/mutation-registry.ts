import { resolveOutcome } from "./outcome.ts";
import {
  receiptEvidence,
  receiptProof,
  sameReceipt,
  type ReceiptEvidence,
  type ReceiptScope,
  type ReceiptDecoder,
} from "./receipt-proof.ts";
type ModuleState = {
  pending: boolean;
  unknown: boolean;
  awaiting: boolean;
  receipt: string;
  receiptKind: "core-job" | "file" | "typed";
  receipts: { id: string; kind: "core-job" | "file" | "typed" }[];
  evidence: ReceiptEvidence[];
  retentionBlocked: boolean;
};
export class MutationRegistry {
  modules: Record<string, ModuleState> = {};
  private module(id: string) {
    return this.normalize(
      this.modules[id] ??
        (this.modules[id] = {
          pending: false,
          unknown: false,
          awaiting: false,
          receipt: "",
          receipts: [],
          evidence: [],
          retentionBlocked: false,
          receiptKind: "core-job",
        }),
    );
  }
  private normalize(s: ModuleState): ModuleState {
    // SessionWorkspace snapshots made through the original public shape remain
    // detached legacy evidence, never implicitly promoted to typed proof.
    s.receipts ??= s.receipt
      ? [{ id: s.receipt, kind: s.receiptKind ?? "core-job" }]
      : [];
    s.evidence ??= [];
    s.retentionBlocked ??= false;
    return s;
  }
  get pending() {
    return Object.values(this.modules).some((s) => s.pending);
  }
  get unknown() {
    return Object.values(this.modules).some((s) => s.unknown);
  }
  get awaiting() {
    return Object.values(this.modules).some((s) => s.awaiting);
  }
  state(id: string, pending: boolean, unknown: boolean, awaiting: boolean) {
    const s = this.module(id);
    s.pending = pending;
    s.unknown =
      unknown ||
      s.retentionBlocked ||
      s.evidence.length > 0 ||
      (!!s.receipts.length && !pending);
    s.awaiting = awaiting;
  }
  receipt(
    id: string,
    receipt: string,
    kind: "core-job" | "file" | "typed" = "core-job",
  ) {
    const s = this.module(id);
    if (receipt) {
      if (!s.receipts.some((r) => r.id === receipt && r.kind === kind))
        s.receipts.push({ id: receipt, kind });
    } else {
      // Legacy empty events may clear only the most recently reported legacy ID.
      s.receipts = s.receipts.filter(
        (r) => r.id !== s.receipt || r.kind !== s.receiptKind,
      );
    }
    this.project(s);
    if (!receipt)
      s.unknown =
        s.retentionBlocked || !!s.receipts.length || !!s.evidence.length;
  }
  private project(s: ModuleState) {
    const latest = s.receipts.at(-1);
    s.receipt = latest?.id ?? "";
    s.receiptKind = latest?.kind ?? "core-job";
  }
  retain(value: ReceiptEvidence): boolean {
    const e = receiptEvidence(value),
      s = this.module(e.module);
    if (s.evidence.some((r) => sameReceipt(r, e))) return true;
    if (
      s.evidence.length >= 64 ||
      Object.values(this.modules).reduce(
        (n, m) => n + this.normalize(m).evidence.length,
        0,
      ) >= 256
    ) {
      s.retentionBlocked = true;
      s.unknown = true;
      return false;
    }
    s.evidence.push(e);
    s.unknown = true;
    return true;
  }
  reconcileEvidence(
    value: ReceiptEvidence,
    jobs: readonly unknown[],
    scope: ReceiptScope,
    decode: ReceiptDecoder,
  ) {
    const s = this.modules[value.module];
    if (!s?.evidence.some((e) => sameReceipt(e, value))) return "unknown";
    const outcome = receiptProof(value, jobs, scope, decode);
    if (outcome !== "unknown") {
      s.evidence = s.evidence.filter((e) => !sameReceipt(e, value));
      s.unknown =
        s.retentionBlocked || !!s.evidence.length || !!s.receipts.length;
    }
    return outcome;
  }
  rejectEvidence(value: ReceiptEvidence) {
    const s = this.modules[value.module];
    if (!s) return;
    s.evidence = s.evidence.filter((e) => !sameReceipt(e, value));
    s.unknown =
      s.retentionBlocked || !!s.evidence.length || !!s.receipts.length;
  }
  signedOut() {
    for (const s of Object.values(this.modules)) {
      this.normalize(s);
      s.pending = false;
      s.awaiting = false;
      s.unknown =
        s.unknown ||
        s.retentionBlocked ||
        !!s.receipts.length ||
        !!s.evidence.length;
    }
  }
  reconcile(jobs: { planId: string; status: string }[]) {
    let result = "";
    for (const s of Object.values(this.modules)) {
      this.normalize(s);
      let resolved = false;
      s.receipts = s.receipts.filter((r) => {
        if (r.kind !== "core-job") return true;
        const matching = jobs.filter((j) => j.planId === r.id);
        const outcome =
          matching.length === 1 ? resolveOutcome(r.id, matching) : "unknown";
        if (outcome === "unknown") return true;
        result = outcome;
        resolved = true;
        return false;
      });
      this.project(s);
      if (
        resolved &&
        !s.retentionBlocked &&
        !s.receipts.length &&
        !s.evidence.length
      )
        s.pending = s.unknown = s.awaiting = false;
    }
    return result;
  }
}
