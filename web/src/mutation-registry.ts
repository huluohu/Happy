import { resolveOutcome } from "./outcome.ts";
type ModuleState = {
  pending: boolean;
  unknown: boolean;
  awaiting: boolean;
  receipt: string;
};
export class MutationRegistry {
  modules: Record<string, ModuleState> = {};
  private module(id: string) {
    return (
      this.modules[id] ??
      (this.modules[id] = {
        pending: false,
        unknown: false,
        awaiting: false,
        receipt: "",
      })
    );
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
    s.unknown = unknown || (!!s.receipt && !pending);
    s.awaiting = awaiting;
  }
  receipt(id: string, receipt: string) {
    const s = this.module(id);
    s.receipt = receipt;
    if (!receipt) s.unknown = false;
  }
  signedOut() {
    for (const s of Object.values(this.modules)) {
      s.pending = false;
      s.awaiting = false;
      s.unknown = !!s.receipt;
    }
  }
  reconcile(jobs: { planId: string; status: string }[]) {
    let result = "";
    for (const s of Object.values(this.modules)) {
      if (!s.receipt) continue;
      const outcome = resolveOutcome(s.receipt, jobs);
      if (outcome !== "unknown") {
        s.receipt = "";
        s.pending = s.unknown = s.awaiting = false;
        result = outcome;
      }
    }
    return result;
  }
}
