import test from "node:test";
import assert from "node:assert/strict";
import { resolveOutcome } from "../src/outcome.ts";
test("an uncertain mutation stays blocked until its original plan has a terminal verified job", () => {
  assert.equal(resolveOutcome("p", []), "unknown");
  assert.equal(
    resolveOutcome("p", [{ planId: "other", status: "succeeded" }]),
    "unknown",
  );
  assert.equal(
    resolveOutcome("p", [{ planId: "p", status: "unknown" }]),
    "unknown",
  );
  assert.equal(
    resolveOutcome("p", [{ planId: "p", status: "running" }]),
    "unknown",
  );
  assert.equal(
    resolveOutcome("p", [{ planId: "p", status: "succeeded" }]),
    "succeeded",
  );
  assert.equal(
    resolveOutcome("p", [{ planId: "p", status: "failed" }]),
    "failed",
  );
});
