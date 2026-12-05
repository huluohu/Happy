/* eslint-disable @typescript-eslint/no-explicit-any -- Synthetic API boundary and host renderer. */
import test from "node:test";
import assert from "node:assert/strict";
import { flush, click, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import { locales, themes } from "../src/preferences.ts";
import { setup, receipt } from "./http-transfer-fixture.ts";
const m = messages["zh-Hans"];
test("root validates first raw budget before dispatch, preserves it and invalidates every changed policy preview", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  for (const [id, raw] of [
    ["http-transfer-total", ""],
    ["http-transfer-upload", "121"],
    ["http-transfer-header", "121"],
  ]) {
    await set(x.h.id(id!), raw);
    await x.submit();
    assert.equal(x.h.focused, id);
    assert.equal(x.h.id(id!).props["aria-invalid"], true);
    assert.equal(x.h.id(id!).value, raw);
    assert.ok(!x.calls.some((c) => c.path === "preview"));
    await set(x.h.id(id!), id === "http-transfer-header" ? "15" : "120");
  }
  for (const [id, value] of [
    ["http-transfer-total", "130"],
    ["http-transfer-upload", "119"],
    ["http-transfer-header", "14"],
    ["http-transfer-enabled", false],
  ] as const) {
    await x.submit();
    x.button(m.execute);
    await set(x.h.id(id), value);
    assert.ok(
      !x.h.nodes().some((n) => n.type === "button" && n.text === m.execute),
      id,
    );
  }
  assert.ok(!x.calls.some((c) => c.path === "execute"));
  x.v.app.unmount();
});
test("six locales and four themes preserve raw invalid draft without requests and retain neutral 200 semantics", async () => {
  const x = setup();
  x.current.httpDiagnostics = {
    proxy: {
      code: "http_transfer_completion_unverified",
      status: 200,
      requests: 1,
      responses: 1,
      rejected: 0,
      failures: 0,
      at: "2026-11-07T12:00:00Z",
    },
  };
  await flush();
  await click(x.button(m.refresh));
  await click(x.button(m.edit));
  await set(x.h.id("http-transfer-total"), "1e2");
  for (const locale of locales)
    for (const theme of themes) {
      await set(x.h.id("top-locale"), locale);
      await set(x.h.id("top-theme"), theme);
      assert.equal(x.h.id("http-transfer-total").value, "1e2");
      assert.ok(
        x.h
          .nodes()
          .some((n) =>
            n.text?.includes(
              messages[locale].http_transfer_completion_unverified,
            ),
          ),
        locale,
      );
      assert.ok(
        x.h
          .nodes()
          .some((n) =>
            n.text?.includes(messages[locale].transferUnverifiedHelp),
          ),
        locale,
      );
      assert.ok(
        x.h
          .nodes()
          .some((n) =>
            n.text?.includes(messages[locale].transferObservationHelp),
          ),
        locale,
      );
      assert.ok(
        !x.h.nodes().some((n) => n.props.id === "service-receipt-check"),
      );
    }
  assert.ok(!x.calls.some((c) => ["preview", "execute"].includes(c.path)));
  assert.ok(!JSON.stringify(x.h.storage).includes("1e2"));
  await set(x.h.id("http-transfer-total"), "120");
  await x.submit();
  x.button(messages.eo.execute);
  x.v.app.unmount();
});
test("raw draft resets new/load/copy/logout and retains hidden kind/action values without payload", async () => {
  const x = setup();
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("http-transfer-total"), "80");
  await set(x.h.id("http-transfer-upload"), "70");
  await set(x.h.id("http-action"), "redirect");
  assert.ok(!x.h.nodes().some((n) => n.props.id === "http-transfer-enabled"));
  await set(x.h.id("http-action"), "proxy");
  assert.equal(x.h.id("http-transfer-total").value, "80");
  await set(x.h.id("protocol"), "tcp");
  await x.submit();
  assert.equal(
    x.calls.filter((c) => c.path === "preview").at(-1)!.body.httpTransfer,
    undefined,
  );
  await click(x.button(m.cancel));
  await click(x.button(m.edit));
  await click(x.h.id("service-draft-discard"));
  assert.equal(x.h.id("http-transfer-total").value, "120");
  await set(x.h.id("http-transfer-total"), "80");
  await click(x.button(m.serviceCopy));
  assert.equal(x.h.id("http-transfer-total").value, "80");
  await click(x.h.id("service-draft-discard"));
  assert.equal(x.h.id("http-transfer-total").value, "120");
  assert.equal(x.h.id("name").value, "");
  await click(x.button(m.serviceNew));
  await click(x.h.id("service-draft-discard"));
  await set(x.h.id("protocol"), "http");
  assert.ok(!x.h.nodes().some((n) => n.props.id === "http-transfer-total"));
  await set(x.h.id("http-transfer-enabled"), true);
  assert.equal(x.h.id("http-transfer-total").value, "120");
  await click(x.h.id("account-signout"));
  await set(x.h.id("login-username"), "fixture-owner");
  await set(x.h.id("login-password"), "fixture password only");
  await x.submit();
  await set(x.h.id("protocol"), "http");
  assert.ok(!x.h.nodes().some((n) => n.props.id === "http-transfer-total"));
  x.v.app.unmount();
});
test("same-event preview and execute admit once and unknown fences all controls until exact original receipt", async () => {
  const x = setup((path) =>
    path === "execute" ? Promise.resolve(receipt()) : undefined,
  );
  await flush();
  await click(x.button(m.edit));
  const form = x.h.nodes().find((n) => n.type === "form" && n.props.onSubmit)!;
  await Promise.all([
    form.props.onSubmit({ preventDefault() {} }),
    form.props.onSubmit({ preventDefault() {} }),
  ]);
  await flush();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  const apply = x.button(m.execute);
  await Promise.all([click(apply), click(apply)]);
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  for (const id of [
    "http-transfer-enabled",
    "http-transfer-total",
    "http-transfer-upload",
    "http-transfer-header",
  ]) {
    let held = false;
    for (let n: any = x.h.id(id); n; n = n.parent)
      if (n.props.disabled) held = true;
    assert.equal(held, true, id);
  }
  x.current.httpDiagnostics = {
    proxy: {
      code: "http_transfer_completion_unverified",
      status: 200,
      requests: 1,
      responses: 1,
      rejected: 0,
      failures: 0,
    },
  };
  x.current.jobs = [{ ...receipt("succeeded"), digest: "0".repeat(64) }];
  await click(x.button(m.refresh));
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 1);
  x.current.jobs = [receipt("succeeded")];
  await click(x.button(m.refresh));
  await x.submit();
  assert.equal(x.calls.filter((c) => c.path === "preview").length, 2);
  x.v.app.unmount();
});
test("late transfer preview cannot cross route, owner, session or unmount", async () => {
  for (const action of ["route", "session", "owner", "unmount"]) {
    let resolve!: (p: any) => void;
    let saved: any;
    const x = setup((path, body) =>
      path === "preview"
        ? new Promise((r) => {
            resolve = r;
            saved = body;
          })
        : undefined,
    );
    await flush();
    await click(x.button(m.edit));
    const pending = x.submit();
    await flush();
    if (action === "route") await click(x.h.id("nav-settings"));
    if (action === "session" || action === "owner") {
      x.current.sessionStamp = "c".repeat(64);
      if (action === "owner") x.current.ownerStamp = "e".repeat(64);
      await click(x.button(m.refresh));
    }
    if (action === "unmount") x.v.app.unmount();
    resolve({
      id: "late",
      actor: "owner",
      version: 3,
      digest: "d".repeat(64),
      expires: "2099-01-01T00:00:00Z",
      cancelled: false,
      after: saved,
    });
    await pending;
    await flush();
    if (action === "route") await click(x.h.id("nav-web"));
    assert.ok(
      !x.h.nodes().some((n) => n.type === "button" && n.text === m.execute),
      action,
    );
    assert.ok(!x.calls.some((c) => c.path === "execute"));
    if (action !== "unmount") x.v.app.unmount();
  }
});

test("failed preview and cancellation retain active values; only explicit approval dispatches the original plan", async () => {
  let fail = true;
  const x = setup((path) =>
    path === "preview" && fail
      ? Promise.reject(Error("unavailable"))
      : undefined,
  );
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("http-transfer-total"), "135");
  await set(x.h.id("http-transfer-upload"), "95");
  await set(x.h.id("http-transfer-header"), "19");
  await x.submit();
  assert.equal(x.h.id("http-transfer-total").value, "135");
  assert.ok(!x.calls.some((c) => c.path === "execute"));
  fail = false;
  await x.submit();
  assert.deepEqual(
    x.calls.filter((c) => c.path === "preview").at(-1)!.body.httpTransfer,
    {
      version: "bounded-v1",
      totalSeconds: 135,
      uploadSeconds: 95,
      responseHeaderSeconds: 19,
    },
  );
  const trigger = x.button(m.preview);
  const cancel = x.button(m.cancel);
  cancel.focus();
  await click(cancel);
  assert.equal(x.h.focused, trigger.props.id ?? trigger.text ?? "");
  assert.equal(x.h.id("http-transfer-upload").value, "95");
  assert.ok(!x.calls.some((c) => c.path === "execute"));
  await x.submit();
  await click(x.button(m.execute));
  assert.deepEqual(x.calls.find((c) => c.path === "execute")!.body, {
    planId: "original",
    key: "root-test-key",
    confirm: true,
  });
  x.v.app.unmount();
});
test("same-owner receipt recovery survives reauthentication without reviving transfer execution authority", async () => {
  const x = setup((path) =>
    path === "execute" ? Promise.resolve(receipt()) : undefined,
  );
  await flush();
  await click(x.button(m.edit));
  await x.submit();
  await click(x.button(m.execute));
  await click(x.h.id("account-expiry"));
  x.current.sessionStamp = "c".repeat(64);
  x.current.ownerStamp = "e".repeat(64);
  await set(x.h.id("login-username"), "fixture-owner");
  await set(x.h.id("login-password"), "fixture only password");
  await x.submit();
  assert.ok(!x.h.nodes().some((n) => n.props.id === "service-receipt-check"));
  await click(x.h.id("account-expiry"));
  x.current.sessionStamp = "f".repeat(64);
  x.current.ownerStamp = "b".repeat(64);
  await set(x.h.id("login-username"), "fixture-owner");
  await set(x.h.id("login-password"), "fixture only password");
  await x.submit();
  x.h.id("service-receipt-check");
  assert.ok(
    !x.h.nodes().some((n) => n.type === "button" && n.text === m.execute),
  );
  assert.equal(x.calls.filter((c) => c.path === "execute").length, 1);
  x.current.jobs = [receipt("succeeded")];
  await click(x.h.id("service-receipt-check"));
  assert.ok(!x.h.nodes().some((n) => n.props.id === "service-receipt-check"));
  x.v.app.unmount();
});
test("a legacy omitted policy replaces the previous raw owner and pending locks every visible transfer control", async () => {
  let resolve!: (job: any) => void;
  const x = setup((path) =>
    path === "execute" ? new Promise((r) => (resolve = r)) : undefined,
  );
  await flush();
  await click(x.button(m.edit));
  await set(x.h.id("http-transfer-total"), "130");
  x.current.services = [{ ...x.current.services[0], httpTransfer: undefined }];
  await click(x.button(m.refresh));
  await click(x.button(m.edit));
  await click(x.h.id("service-draft-discard"));
  assert.ok(!x.h.nodes().some((n) => n.props.id === "http-transfer-total"));
  await set(x.h.id("http-transfer-enabled"), true);
  assert.equal(x.h.id("http-transfer-total").value, "120");
  await x.submit();
  const pending = click(x.button(m.execute));
  await flush();
  for (const id of [
    "http-transfer-enabled",
    "http-transfer-total",
    "http-transfer-upload",
    "http-transfer-header",
  ]) {
    let held = false;
    for (let n: any = x.h.id(id); n; n = n.parent)
      if (n.props.disabled) held = true;
    assert.equal(held, true, id);
  }
  resolve(receipt("succeeded"));
  await pending;
  x.v.app.unmount();
});
