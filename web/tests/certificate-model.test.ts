import test from "node:test";
import assert from "node:assert/strict";
import {
  configurationEvidence,
  certificateHistory,
} from "../src/certificate-model.ts";
import { PreviewGate } from "../src/request-gate.ts";
import { MutationRegistry } from "../src/mutation-registry.ts";
import type { Spec, State } from "../src/api.ts";

test("public certificate reviews retain bound fingerprint and omit raw material", () => {
  const spec = {
    name: "cert",
    kind: "certificate",
    listen: "",
    target: "",
    enabled: true,
    certificatePEM: "PUBLIC-PEM",
    certificateSHA256: "bound-hash",
  } as Spec;
  const projection = configurationEvidence(spec);
  assert.equal(projection.certificateSHA256, "bound-hash");
  assert.equal("certificatePEM" in projection, false);
  assert.equal(spec.certificatePEM, "PUBLIC-PEM");
});
test("shared previews reject changed input and changed configuration versions", () => {
  const gate = new PreviewGate();
  const old = gate.begin(3);
  gate.invalidate();
  assert.equal(gate.accepts(old, 3), false);
  const next = gate.begin(3);
  assert.equal(gate.accepts(next, 4), false);
  assert.equal(gate.accepts(next, 3), true);
});
test("certificate history belongs to same current kind and unique prior revision", () => {
  const certificate = {
    name: "cert",
    kind: "certificate",
    listen: "",
    target: "",
    enabled: true,
    certificatePEM: "PUBLIC",
    certificateSHA256: "HASH",
  } as Spec;
  const state = {
    version: 4,
    services: [certificate],
    snapshots: [
      { version: 1, services: [certificate] },
      { version: 2, services: [certificate] },
      { version: 2, services: [certificate] },
      { version: 4, services: [certificate] },
    ],
  } as State;
  assert.deepEqual(
    certificateHistory(state, "cert").map((h) => h.version),
    [1],
  );
  assert.deepEqual(
    certificateHistory(
      { ...state, services: [{ ...certificate, kind: "tcp" }] },
      "cert",
    ),
    [],
  );
});
test("cross-view receipts cannot erase another pending or unknown operation", () => {
  const registry = new MutationRegistry();
  registry.receipt("certificate", "plan-a");
  registry.state("certificate", true, false, false);
  registry.state("ipdb", false, false, false);
  assert.equal(registry.pending, true);
  registry.signedOut();
  assert.equal(registry.pending, false);
  assert.equal(registry.unknown, true);
  registry.receipt("ipdb", "");
  assert.equal(registry.unknown, true);
  registry.reconcile([{ planId: "plan-a", status: "succeeded" }]);
  assert.equal(registry.unknown, false);
  assert.equal(registry.pending, false);
});
