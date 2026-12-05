import { ReadEpoch } from "./request-gate.ts";
// Only current, same-session state reads may publish data or auth failures.
export class SessionReadGate extends ReadEpoch {
  // consume and fail must finish synchronously, inside the accepted read batch.
  async run<T>(
    request: () => Promise<T>,
    consume: (value: T) => void,
    fail: (error: unknown) => void,
  ): Promise<void> {
    const epoch = this.begin();
    let value: T;
    try {
      value = await request();
    } catch (error) {
      if (this.accepts(epoch)) fail(error);
      return;
    }
    if (!this.accepts(epoch)) return;
    try {
      consume(value);
    } catch (error) {
      // Adoption may invalidate the gate within this already accepted batch.
      fail(error);
    }
  }
}
