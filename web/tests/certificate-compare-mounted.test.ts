import test from "node:test";
import assert from "node:assert/strict";
import type { Spec, State } from "../src/api.ts";
import { pairedCertificateRow } from "../src/certificate-compare-model.ts";
import { harness, click, set, flush, type N } from "./auth-static-harness.ts";

const row = (name: string, digit: string): Spec => ({
  name,
  kind: "certificate",
  listen: "",
  target: "",
  enabled: true,
  certificateSHA256: digit.repeat(64),
});
const left = row("before", "a"),
  right = row("next", "b");
const synthetic = (ref: Spec, version = 4) => ({
  name: ref.name,
  version,
  enabled: ref.enabled,
  report: {
    sha256: ref.certificateSHA256,
    certificates: [
      {
        sha256: "d".repeat(64),
        notBefore: "2025-11-22T00:00:00Z",
        notAfter: "2027-11-22T00:00:00Z",
        dnsNames: ["fixture.invalid"],
        ipAddresses: [],
      },
    ],
  },
});
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
test("pair projection rejects replaced bundle, stale revision or invalid dates without trusting receipt", () => {
  assert.equal(pairedCertificateRow(left, 4, synthetic(left))?.name, left.name);
  assert.equal(pairedCertificateRow(left, 4, synthetic(left, 5)), null);
  assert.equal(pairedCertificateRow(left, 4, synthetic(right)), null);
  assert.equal(
    pairedCertificateRow(left, 4, {
      ...synthetic(left),
      report: { ...synthetic(left).report, sha256: right.certificateSHA256 },
    }),
    null,
  );
});
function setup(
  t: test.TestContext,
  mutateSecond = false,
  held?: Promise<void>,
) {
  const calls: [string, unknown][] = [];
  const h = harness(
    async () => {
      throw Error("unexpected generic request");
    },
    undefined,
    {
      api: {
        readComparedCertificate: async (name: string, session: string) => {
          assert.equal(session, "a".repeat(64));
          calls.push(["certificates/read", { name, hostname: "" }]);
          if (held && name === left.name) await held;
          return synthetic(
            name === left.name ? left : right,
            name === right.name && mutateSecond ? 5 : 4,
          );
        },
      },
    },
  );
  const state = {
    version: 4,
    identityVersion: 2,
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    canManageAccounts: true,
  } as State;
  const v = h.mount("CertificateCompare.vue", {
    state,
    visible: [left, right],
    active: true,
    readStatus: "current",
    locale: "en",
    blocked: false,
  });
  t.after(() => v.app.unmount());
  return { h, v, calls };
}
test("only explicit comparison reads the two named rows; explicit filter loss clears display", async (t) => {
  const x = setup(t);
  await set(x.h.id("cert-compare-first"), left.name);
  await set(x.h.id("cert-compare-second"), right.name);
  assert.deepEqual(x.calls, []);
  await click(x.h.id("cert-compare-run"));
  assert.deepEqual(x.calls, [
    ["certificates/read", { name: left.name, hostname: "" }],
    ["certificates/read", { name: right.name, hostname: "" }],
  ]);
  const result = text(x.h.id("cert-compare-result"));
  assert.match(result, /fixture\.invalid/);
  assert.match(result, /not checked|no trust check/i);
  x.v.props.visible = [right];
  await flush();
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "cert-compare-result"),
    false,
  );
  assert.equal(x.calls.length, 2);
});
test("mixed revision produces no partial projection", async (t) => {
  const x = setup(t, true);
  await set(x.h.id("cert-compare-first"), left.name);
  await set(x.h.id("cert-compare-second"), right.name);
  await click(x.h.id("cert-compare-run"));
  assert.equal(x.calls.length, 2);
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "cert-compare-result"),
    false,
  );
});

test("a lost owner/config scope during the first read prevents even the second read", async (t) => {
  let release!: () => void;
  const barrier = new Promise<void>((resolve) => {
    release = resolve;
  });
  const x = setup(t, false, barrier);
  await set(x.h.id("cert-compare-first"), left.name);
  await set(x.h.id("cert-compare-second"), right.name);
  const pending = x.h.id("cert-compare-run").props.onClick({});
  await flush();
  assert.equal(x.calls.length, 1);
  x.v.props.state = { ...x.v.props.state, version: 5 };
  await flush();
  release();
  await pending;
  assert.equal(x.calls.length, 1);
  assert.equal(
    x.h.nodes().some((n) => n.props.id === "cert-compare-result"),
    false,
  );
});
