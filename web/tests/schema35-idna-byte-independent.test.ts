import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "./captured-wire.ts";
import { decodeCloudflareDNSSpec } from "../src/cloudflare-dns-model.ts";
const spec = JSON.parse(
  readFileSync(
    new URL("./fixtures/cloudflare-dns-task1-snapshot.json", import.meta.url),
    "utf8",
  ),
).services[0];
test("independent decoded ACE hyphens follow actual Go UTF8 byte positions", () => {
  // Actual public Go109c ValidateRecord false; ACE decodes to é--a.
  assert.throws(() =>
    decodeCloudflareDNSSpec({
      ...spec,
      cloudflareDNS: {
        ...spec.cloudflareDNS,
        recordName: "xn----a-9la.example",
      },
    }),
  );
});
