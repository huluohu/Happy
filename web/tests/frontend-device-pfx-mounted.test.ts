import assert from "node:assert/strict";
import test from "node:test";
import { flush, harness, set } from "./auth-static-harness.ts";

for (const loss of ["hold", "owner replacement", "queued hold"] as const) {
  test(`device PFX cannot leave a retired issuance view after ${loss}`, async (t) => {
    let writes = 0;
    let downloads = 0;
    let release: (() => void) | undefined;
    let delay = true;
    const queued = loss === "queued hold";
    const state = { devices: [], revision: 1 };
    const h = harness(
      async (path, body) => {
        assert.equal(path, "http/tls/device-gate");
        if (!body) return state;
        assert.equal(body.action, "issue");
        assert.equal(body.confirm, true);
        writes++;
        if (delay && !queued)
          await new Promise<void>((resolve) => {
            release = resolve;
          });
        return { state: { ...state, revision: 2 }, pfx: "ZmFrZQ==" };
      },
      async (action, current) => {
        if (delay && queued)
          await new Promise<void>((resolve) => {
            release = resolve;
          });
        return current?.() === false ? undefined : action();
      },
      {
        globals: {
          atob,
          URL: {
            createObjectURL: () => "blob:owned-test",
            revokeObjectURL() {},
          },
          document: {
            createElement: () => ({
              click: () => downloads++,
            }),
          },
          window: { setTimeout: (f: () => void) => f() },
        },
      },
    );
    const view = h.mount("FrontendDeviceGate.vue", {
      locale: "en",
      active: true,
      blocked: false,
      authority: "owner-1",
    });
    t.after(() => view.app.unmount());
    const id = (value: string) => h.nodes().find((n) => n.props.id === value);
    const issue = async () => {
      await set(id("frontend-device-label")!, "Test device");
      await set(id("frontend-device-password")!, "owned fixture password");
      await set(id("frontend-device-approve-issue")!, true);
      const form = id("frontend-device-issue")!.parent!;
      assert.equal(form.type, "form");
      form.props.onSubmit({ preventDefault() {} });
      await flush();
    };
    await flush();
    await issue();
    assert.equal(writes, queued ? 0 : 1);
    assert.ok(release, "the original export is pending");
    if (loss !== "owner replacement") view.props.blocked = true;
    else view.props.authority = "owner-2";
    await flush();
    release();
    await flush();
    assert.equal(
      downloads,
      0,
      "retired view downloaded the device private key",
    );

    assert.equal(writes, queued ? 0 : 1, "retired export crossed the queue");

    delay = false;
    if (loss !== "owner replacement") view.props.blocked = false;
    await flush();
    await issue();
    assert.equal(writes, queued ? 1 : 2);
    assert.equal(downloads, 1, "fresh explicit issuance did not download once");
  });
}
