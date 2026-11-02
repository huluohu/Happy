import { ReadEpoch } from "./request-gate.ts";
// Only current, same-session state reads may publish data or auth failures.
export class SessionReadGate extends ReadEpoch {
  async read<T>(request: () => Promise<T>): Promise<T | undefined> {
    const epoch = this.begin();
    try {
      const value = await request();
      return this.accepts(epoch) ? value : undefined;
    } catch (error) {
      if (!this.accepts(epoch)) return undefined;
      throw error;
    }
  }
}
