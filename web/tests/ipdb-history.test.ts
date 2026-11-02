import test from "node:test";
import assert from "node:assert/strict";
import { ipdbHistory } from "../src/ipdb-history.ts";
import { IPDBReadEpoch } from "../src/ipdb-model.ts";
import type { Spec } from "../src/api.ts";
const database = (name: string, sha256: string): Spec => ({
  name,
  kind: "ipdb",
  listen: "",
  target: "",
  enabled: true,
  database: {
    format: "ip2region-xdb",
    family: 4,
    sha256,
    bytes: 524600,
    source: "Synthetic",
    license: "Project authored",
  },
});
test("restore options contain only unambiguous prior versions of the same current IPDB object", () => {
  const current = database("alpha", "new");
  const state = {
    version: 4,
    services: [current],
    snapshots: [
      { version: 0, services: [] },
      {
        version: 1,
        services: [database("alpha", "old"), database("beta", "private")],
      },
      { version: 2, services: [database("beta", "private")] },
      { version: 3, services: [database("alpha", "middle")] },
      { version: 4, services: [current] },
    ],
  };
  const rows = ipdbHistory(state, "alpha");
  assert.deepEqual(
    rows.map((r) => [r.version, r.spec.database?.sha256]),
    [
      [3, "middle"],
      [1, "old"],
    ],
  );
  assert.deepEqual(
    ipdbHistory(
      {
        ...state,
        services: [{ ...current, kind: "tcp", database: undefined }],
      },
      "alpha",
    ),
    [],
  );
  const duplicated = {
    ...state,
    snapshots: [
      ...state.snapshots,
      { version: 1, services: [database("alpha", "conflicting")] },
    ],
  };
  assert.deepEqual(
    ipdbHistory(duplicated, "alpha").map((r) => r.version),
    [3],
  );
});
test("changing a restore selection invalidates an earlier asynchronous preview identity", () => {
  const preview = new IPDBReadEpoch();
  const old = preview.begin();
  preview.invalidate();
  assert.equal(preview.accepts(old), false);
  const current = preview.begin();
  assert.equal(preview.accepts(current), true);
  preview.invalidate();
  assert.equal(preview.accepts(current), false);
});

test("a delayed restore preview cannot attach to a newer configuration even with unchanged form input", async () => {
  const { IPDBPreviewGate } = await import("../src/ipdb-model.ts");
  const gate = new IPDBPreviewGate();
  const old = gate.begin(3);
  assert.equal(gate.accepts(old, 4), false);
  const fresh = gate.begin(4);
  assert.equal(gate.accepts(fresh, 4), true);
  gate.invalidate();
  assert.equal(gate.accepts(fresh, 4), false);
});
