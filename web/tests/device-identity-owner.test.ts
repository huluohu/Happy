/* eslint-disable @typescript-eslint/no-explicit-any -- Actual compiled Vue with genuine public HTTP DTOs, not browser qualification. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, set, click, type N } from "./auth-static-harness.ts";
import { deviceEvidence } from "../src/device-identity-model.ts";
import { messages } from "../src/locales.ts";
const { wire } = JSON.parse(
  readFileSync(
    new URL("./fixtures/device-identity-http-wire.json", import.meta.url),
    "utf8",
  ),
);
const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
async function until(f: () => boolean) {
  for (let i = 0; i < 80 && !f(); i++) await flush();
  assert.ok(f());
}
function setup(t: test.TestContext, options: any = {}) {
  t.mock.method(
    Date,
    "now",
    () => Date.parse(wire.approveReview.expires) - 30000,
  );
  const c = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    identityVersion: wire.approveReview.identityVersion,
    configVersion: wire.approveReview.version,
  };
  const calls: any[] = [],
    recoveries: any[] = [],
    settled: any[] = [];
  let v: any = null;
  const h = harness(
    async () => {
      throw Error("ordinary API forbidden");
    },
    undefined,
    {
      components: ["./ApprovalReview.vue"],
      randomUUID: () => "12345678-1234-4234-8234-123456789abc",
    },
  );
  v = h.mount("DeviceIdentityManagement.vue", {
    locale: "en",
    active: true,
    blocked: false,
    canManage: true,
    context: c,
    currentContext: () =>
      v ? (v.props.active && v.props.canManage ? v.props.context : null) : c,
    authorityContext: () =>
      v ? (v.props.active && v.props.canManage ? v.props.context : null) : c,
    recoveries: options.recoveries ?? [],
    request: async (a: string, b: any, s: any, hook: any) => {
      calls.push({ a, b });
      if (a === "devices")
        return options.recoveries
          ? wire.page
          : {
              ...wire.page,
              version: wire.approveReview.deviceVersion,
              devices: [],
              total: 0,
              nextOffset: 0,
            };
      if (a === "approve/preview") return wire.approveReview;
      if (a === "revoke/preview") return wire.revokeReview;
      if (a === "execute") {
        if (options.beforeDispatch) throw Error("cancelled");
        hook?.();
        if (options.lost) throw Error("connection_unknown");
        return wire.execute;
      }
      if (a === "receipt")
        return options.receipt ? options.receipt() : wire.receipt;
      if (a === "cancel") return { cancelled: true };
      throw Error(a);
    },
    onUnresolved: (e: any) => recoveries.push(e),
    onSettled: (...args: any[]) => settled.push(args),
  });
  t.after(() => v.app.unmount());
  return { h, v, c, calls, recoveries, settled };
}
async function prepare(x: ReturnType<typeof setup>) {
  await flush();
  await set(x.h.id("device-approve-code"), wire.approveReview.code);
  await set(x.h.id("device-approve-expires"), wire.approveReview.grantExpires);
  await x.h.id("device-approve-form").props.onSubmit({ preventDefault() {} });
  await flush();
}
async function apply(x: ReturnType<typeof setup>) {
  const review = x.h.id("device-approval-review");
  const b = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        review.contains(n) &&
        text(n) === messages.en.execute,
    );
  assert.ok(b);
  await click(b);
}
test("owner exact complete review executes only on explicit apply and settles solely through fresh original receipt", async (t) => {
  let release!: (v: unknown) => void;
  const x = setup(t, {
    receipt: () =>
      new Promise((r) => {
        release = r;
      }),
  });
  await prepare(x);
  assert.ok(x.h.id("device-approval-review"));
  assert.equal(
    x.calls.some((c) => c.a === "execute"),
    false,
  );
  const work = apply(x);
  await until(() => !!release);
  assert.equal(x.settled.length, 0);
  assert.equal(x.recoveries.at(-1).length, 1);
  assert.equal(Object.hasOwn(x.recoveries.at(-1)[0], "key"), false);
  release(wire.receipt);
  await work;
  assert.equal(x.settled.length, 1);
  await until(() => x.calls.filter((c) => c.a === "devices").length === 2);
  assert.equal(x.calls.filter((c) => c.a === "receipt").length, 1);
  assert.ok(x.h.nodes().map(text).join("").includes("independent"));
});
test("owner local pre-dispatch refusal manufactures no unknown, while dispatched loss preserves metadata only", async (t) => {
  for (const beforeDispatch of [true, false])
    await t.test(String(beforeDispatch), async (child) => {
      const x = setup(child, { beforeDispatch, lost: true });
      await prepare(x);
      await apply(x);
      assert.equal(x.recoveries.flat().length > 0, !beforeDispatch);
      assert.equal(x.settled.length, 0);
      assert.equal(x.h.storage.length, 0);
    });
});
test("owner empty incoming recovery cannot clear a submitted original and changed authority clears private inventory", async (t) => {
  const context = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    identityVersion: wire.approveReview.identityVersion,
    configVersion: wire.approveReview.version,
  };
  const e = deviceEvidence(wire.approveReview, context);
  const x = setup(t, { recoveries: [e] });
  await flush();
  x.v.props.recoveries = [];
  await flush();
  const verify = x.h
    .nodes()
    .find(
      (n) => n.type === "button" && text(n).includes("Check original receipt"),
    );
  assert.ok(verify);
  x.v.props.context = { ...x.c, identityVersion: x.c.identityVersion + 1 };
  x.v.props.canManage = false;
  await flush();
  assert.equal(
    x.h.nodes().map(text).join("").includes(wire.page.devices[0].keyDigest),
    false,
  );
  assert.equal(x.settled.length, 0);
});

test("independent review late receipt cannot settle replacement owner and historical original stays readonly", async (t) => {
  let hold = true,
    finish: ((v: unknown) => void) | undefined;
  const options: any = {
    lost: true,
    receipt: () =>
      hold
        ? new Promise((r) => {
            finish = r;
          })
        : wire.receipt,
  };
  const x = setup(t, options);
  await prepare(x);
  await apply(x);
  const original = structuredClone(x.recoveries.at(-1)[0]);
  const verify = x.h
    .nodes()
    .find(
      (n) => n.type === "button" && text(n).includes("Check original receipt"),
    )!;
  const work = click(verify);
  await until(() => !!finish);
  x.v.props.context = {
    ...x.c,
    ownerStamp: "f".repeat(64),
    sessionStamp: "e".repeat(64),
    identityVersion: x.c.identityVersion + 1,
  };
  await flush();
  await click(verify);
  finish!(wire.receipt);
  await work;
  await flush();
  assert.equal(x.settled.length, 0);
  assert.equal(x.calls.filter((v) => v.a === "receipt").length, 1);
  assert.equal(
    x.h.nodes().map(text).join("").includes(wire.approveReview.code),
    false,
  );
  assert.equal(x.h.nodes().map(text).join("").includes(original.planId), false);
  hold = false;
  x.v.props.context = {
    ...x.c,
    sessionStamp: "e".repeat(64),
    identityVersion: x.c.identityVersion + 1,
  };
  x.v.props.recoveries = [original];
  await flush();
  const fresh = x.h
    .nodes()
    .find(
      (n) => n.type === "button" && text(n).includes("Check original receipt"),
    )!;
  await click(fresh);
  await flush();
  assert.equal(x.settled.length, 1);
  assert.equal(x.settled[0][0].sessionStamp, original.sessionStamp);
  assert.equal(x.calls.filter((v) => v.a === "execute").length, 1);
  assert.equal(x.calls.filter((v) => v.a === "receipt").length, 2);
});

test("owner original receipt keeps exact full wrapping evidence and independently focusable Verify", async (t) => {
  const context = {
    sessionStamp: "a".repeat(64),
    ownerStamp: "b".repeat(64),
    identityVersion: wire.approveReview.identityVersion,
    configVersion: wire.approveReview.version,
  };
  const e = deviceEvidence(wire.approveReview, context);
  const x = setup(t, { recoveries: [e] });
  await flush();
  const evidence = x.h.id("device-original-" + e.planId);
  assert.equal(evidence.type, "p");
  assert.equal(evidence.props.class, "technical-wrap");
  assert.ok(
    text(evidence).includes(e.deviceId) && text(evidence).includes(e.planId),
  );
  const verify = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        n.props["aria-describedby"] === evidence.props.id,
    );
  assert.ok(verify);
  assert.equal(verify.props.type, "button");
  assert.equal(verify.props.disabled, false);
  assert.notEqual(verify.parent, evidence);
  verify.focus();
  assert.equal(x.calls.filter((c) => c.a === "receipt").length, 0);
  await click(verify);
  assert.deepEqual(
    x.calls.filter((c) => c.a === "receipt").map((c) => c.b.planId),
    [e.planId],
  );
  assert.equal(
    x.calls.some((c) => c.a === "execute"),
    false,
  );
});
