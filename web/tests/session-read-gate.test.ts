import test from "node:test";
import assert from "node:assert/strict";
import { SessionReadGate } from "../src/session-read-gate.ts";
test("old state and authorization failures cannot cross signout/relogin boundaries", async () => {
  const gate = new SessionReadGate();
  let finish!: (value: string) => void;
  const old = gate.read(
    () =>
      new Promise<string>((resolve) => {
        finish = resolve;
      }),
  );
  gate.invalidate();
  const current = await gate.read(async () => "new-user-state");
  finish("old-owner-state");
  assert.equal(current, "new-user-state");
  assert.equal(await old, undefined);
  let reject!: (error: Error) => void;
  const staleFailure = gate.read(
    () =>
      new Promise<string>((_, fail) => {
        reject = fail;
      }),
  );
  gate.invalidate();
  await gate.read(async () => "new-user-state");
  reject(new Error("unauthorized"));
  assert.equal(await staleFailure, undefined);
  await assert.rejects(
    gate.read(async () => {
      throw new Error("current-failure");
    }),
    /current-failure/,
  );
});

test("delayed root preview cannot republish after identity or configuration version changes", async () => {
  const { PreviewGate } = await import("../src/request-gate.ts");
  const gate = new PreviewGate();
  let version = 1,
    identityVersion = 2;
  const request = gate.begin(version, identityVersion);
  let finish!: (value: string) => void;
  const pending = (async () => {
    const value = await new Promise<string>((resolve) => {
      finish = resolve;
    });
    return gate.accepts(request, version, identityVersion) ? value : undefined;
  })();
  identityVersion = 3;
  finish("old-authority-review");
  assert.equal(await pending, undefined);
  const next = gate.begin(version, identityVersion);
  version = 2;
  assert.equal(gate.accepts(next, version, identityVersion), false);
});
