import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import type { State } from "../src/api.ts";
// Raw unchanged /api/state responses from testbinary f0b6c41, not browser/native.
export const hashes = {
  owner: "f802a68970f5305cb7f121b431e703963c26bd56a7f8831562397cf5a21709e2",
  viewer: "853bc8e8314a4516d8d9fc1e4ff15102c7808a714046b62518c585690540352c",
  "scoped-owner":
    "b1d2dded1cecffa4cb29596a88049db9292e8dcf4d2f9b4507400f0c05ac86c4",
};
export function wire(role: keyof typeof hashes): State {
  const raw = readFileSync(
    new URL(`./fixtures/schema36/${role}.wire`, import.meta.url),
  );
  assert.equal(createHash("sha256").update(raw).digest("hex"), hashes[role]);
  return JSON.parse(raw.toString("utf8"));
}
