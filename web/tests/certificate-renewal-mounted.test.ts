import test from "node:test";
import assert from "node:assert/strict";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import { localeKeys, messages } from "../src/locales.ts";

test("certificate report shows the read-only renewal hint and accepts an older response", async (t) => {
  const h = harness(async () => {
    throw Error("unexpected network");
  });
  const report = {
    currentlyValid: true,
    certificates: [],
    hostnameStatus: "not_checked",
    chainStatus: "incomplete",
  };
  const view = h.mount("CertificateReport.vue", { locale: "en", report });
  t.after(() => view.app.unmount());
  await flush();
  assert.ok(
    !h
      .nodes()
      .some((n) => n.props["data-testid"] === "certificate-renewal-window"),
  );
  for (const state of ["upcoming", "due", "expired"]) {
    view.props.report = {
      ...report,
      renewalWindow: { startsAt: "2026-11-25T08:30:00Z", status: state },
    };
    await flush();
    const panel = h
      .nodes()
      .find((n) => n.props["data-testid"] === "certificate-renewal-window");
    assert.ok(panel, "renewal hint should be visible");
    assert.equal(panel.props["data-status"], state);
    assert.ok(
      h.nodes().some((n) => n.props.datetime === "2026-11-25T08:30:00Z"),
    );
    assert.ok(
      h
        .nodes()
        .some(
          (n) =>
            n.text ===
            "Based on the certificate lifetime. No automatic renewal is configured by this report.",
        ),
    );
  }
  for (const locale of localeKeys) {
    view.props.locale = locale;
    await flush();
    assert.ok(
      h
        .nodes()
        .some((n) => n.text === messages[locale].certificateRenewalWindowHint),
    );
    assert.ok(
      h
        .nodes()
        .some((n) =>
          n.text?.includes(messages[locale].certificateRenewalWindow_expired),
        ),
    );
  }
});

type CertificateAction = "restore" | "import" | "disable" | "enable";
async function certificateAction(
  action: CertificateAction,
  lose = false,
  beforeReply?: () => Promise<void>,
) {
  const calls: string[] = [],
    receipts: string[] = [];
  const row = {
    kind: "certificate",
    name: "site",
    enabled: action !== "enable",
    certificatePEM: "fixture",
    certificateSHA256: "1".repeat(64),
  };
  const old = {
    ...row,
    certificatePEM: "old",
    certificateSHA256: "2".repeat(64),
  };
  class Lost extends Error {
    code = "connection_unknown";
  }
  const h = harness(
    async (path) => {
      calls.push(path);
      if (path === "execute") {
        if (lose) throw new Lost();
        return { status: "succeeded" };
      }
      await beforeReply?.();
      return {
        id: "cert-plan",
        version: 3,
        expires: "2099-02-02T02:02:02Z",
        before: row,
        after:
          action === "restore"
            ? old
            : { ...row, enabled: action !== "disable" },
      };
    },
    undefined,
    { api: { APIError: Lost } },
  );
  const view = h.mount("CertificateView.vue", {
    state: {
      version: 3,
      identityVersion: 1,
      canWrite: true,
      writeBlocked: false,
      ownerStamp: "a".repeat(64),
      sessionStamp: "b".repeat(64),
      services: [row],
      snapshots: [{ version: 2, services: [old] }],
      jobs: [],
    },
    locale: "en",
    active: true,
    blocked: false,
    readStatus: "current",
    onReceipt: (id: string) => receipts.push(id),
  });
  await flush();
  if (action === "restore") {
    await set(h.id("certificate-selection"), "site");
    await set(h.id("certificate-revision"), "2");
  } else if (action === "import") {
    await set(h.id("certificate-name"), "site");
    h.id("certificate-file").props.onChange({
      target: { files: [new File(["fixture"], "site.pem")] },
    });
    await flush();
  }
  const buttons = () => h.nodes().filter((n) => n.type === "button");
  const button = () => {
    const label =
      action === "enable"
        ? messages.en.certificateEnable
        : messages.en.certificateDisable;
    const previews = buttons().filter((n) => n.text === messages.en.preview);
    const b =
      action === "enable" || action === "disable"
        ? buttons().find((n) => n.text?.startsWith(label + " · site"))
        : previews[action === "import" ? 0 : 1];
    assert.ok(b, action);
    return b;
  };
  const prepare = async () => {
    if (action === "import") {
      await button().parent!.parent!.props.onSubmit({ preventDefault() {} });
      await flush();
    } else await click(button());
  };
  const execute = () => {
    const review = h.id("certificate-review");
    const b = buttons().find(
      (n) => review.contains(n) && n.props.class === "primary",
    );
    assert.ok(b);
    return b;
  };
  const status = async (s: string) => {
    view.props.readStatus = s;
    await flush();
  };
  const endpoint =
    action === "restore"
      ? "certificates/restore-preview"
      : "certificates/preview";
  return {
    h,
    view,
    calls,
    receipts,
    endpoint,
    button,
    prepare,
    execute,
    status,
  };
}

for (const action of ["restore", "import", "enable", "disable"] as const) {
  test(`certificate ${action}: no preview from stale inventory; new review after recovery`, async (t) => {
    const x = await certificateAction(action);
    t.after(() => x.view.app.unmount());
    for (const state of ["reading", "failed"]) {
      await x.status(state);
      await x.prepare();
      assert.deepEqual(x.calls, []);
      assert.equal(x.button().props.disabled, true);
    }
    await x.status("current");
    await x.prepare();
    assert.deepEqual(x.calls, [x.endpoint]);
    await click(x.execute());
    assert.deepEqual(x.calls, [x.endpoint, "execute"]);
  });
  test(`certificate ${action}: failed refresh discards the old review even at same version`, async (t) => {
    const x = await certificateAction(action);
    t.after(() => x.view.app.unmount());
    await x.prepare();
    const confirm = x.execute();
    await x.status("reading");
    await click(confirm);
    assert.deepEqual(x.calls, [x.endpoint]);
    assert.equal(x.execute().props.disabled, true);
    await x.status("failed");
    await x.status("current");
    assert.ok(!x.h.nodes().some((n) => n.props.id === "certificate-review"));
    await x.prepare();
    await x.status("reading");
    await x.status("current");
    await click(x.execute());
    assert.deepEqual(x.calls, [x.endpoint, x.endpoint, "execute"]);
  });
}

test("certificate restore: receipt survives a failed refresh until explicit readback", async (t) => {
  const x = await certificateAction("restore", true);
  t.after(() => x.view.app.unmount());
  await x.prepare();
  await click(x.execute());
  await x.status("failed");
  await x.status("current");
  assert.deepEqual(x.receipts, ["cert-plan"]);
  assert.equal(x.button().props.disabled, true);
  await x.prepare();
  x.view.props.state.jobs = [{ planId: "cert-plan", status: "succeeded" }];
  await flush();
  assert.deepEqual(x.receipts, ["cert-plan", ""]);
  assert.ok(!x.button().props.disabled);
  assert.deepEqual(x.calls, [x.endpoint, "execute"]);
});

for (const changed of [
  { canWrite: false },
  { writeBlocked: true },
  { ownerStamp: "c".repeat(64) },
  { sessionStamp: "d".repeat(64) },
]) {
  test(`certificate import: old review not restored after ${Object.keys(changed)[0]} change`, async (t) => {
    const x = await certificateAction("import");
    t.after(() => x.view.app.unmount());
    await x.prepare();
    x.execute();
    const previous = { ...x.view.props.state };
    x.view.props.state = { ...previous, ...changed };
    await flush();
    x.view.props.state = previous;
    await flush();
    assert.ok(!x.h.nodes().some((n) => n.props.id === "certificate-review"));
    assert.deepEqual(x.calls, [x.endpoint]);
  });
}

test("certificate restore: parent block mirrors pending request; failed refresh retires late reply", async (t) => {
  let finish!: () => void;
  const gate = new Promise<void>((resolve) => {
    finish = resolve;
  });
  const x = await certificateAction("restore", false, () => gate);
  t.after(() => x.view.app.unmount());
  const pending = x.prepare();
  await flush();
  x.view.props.blocked = true;
  await x.status("failed");
  await x.status("current");
  finish();
  await pending;
  x.view.props.blocked = false;
  await flush();
  assert.ok(!x.h.nodes().some((n) => n.props.id === "certificate-review"));
  assert.deepEqual(x.calls, [x.endpoint]);
  const again = x.prepare();
  x.view.props.blocked = true;
  await again;
  x.view.props.blocked = false;
  await flush();
  assert.ok(!x.execute().props.disabled);
});
