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

for (const loss of [
  "hold",
  "owner replacement",
  "unmount",
  "natural expiry",
  "click failure",
] as const) {
  test(`device PFX Blob URL is retired on ${loss}`, async () => {
    const live = new Set<string>(),
      revocations: string[] = [];
    const timers: (() => void)[] = [];
    let writes = 0;
    const state = { devices: [], revision: 1 };
    const h = harness(
      async (_path, body) => {
        if (!body) return state;
        assert.equal(body.action, "issue");
        assert.equal(body.confirm, true);
        writes++;
        return { state: { ...state, revision: 2 }, pfx: "ZmFrZQ==" };
      },
      undefined,
      {
        globals: {
          atob,
          URL: {
            createObjectURL() {
              live.add("blob:owned-test");
              return "blob:owned-test";
            },
            revokeObjectURL(url: string) {
              revocations.push(url);
              live.delete(url);
            },
          },
          document: {
            createElement: () => ({
              click() {
                assert.deepEqual([...live], ["blob:owned-test"]);
                if (loss === "click failure")
                  throw new Error("owned click failure");
              },
            }),
          },
          window: { setTimeout: (f: () => void) => timers.push(f) },
        },
      },
    );
    const view = h.mount("FrontendDeviceGate.vue", {
      locale: "en",
      active: true,
      blocked: false,
      authority: "owner-1",
    });
    try {
      await flush();
      await set(h.id("frontend-device-label"), "Test device");
      await set(h.id("frontend-device-password"), "owned fixture password");
      await set(h.id("frontend-device-approve-issue"), true);
      h.id("frontend-device-issue").parent!.props.onSubmit({
        preventDefault() {},
      });
      await flush();
      assert.equal(writes, 1);
      if (loss !== "click failure") assert.equal(live.size, 1);
      if (loss === "hold") view.props.blocked = true;
      if (loss === "owner replacement") view.props.authority = "owner-2";
      if (loss === "unmount") view.app.unmount();
      if (loss === "natural expiry") timers.splice(0).forEach((f) => f());
      await flush();
      assert.equal(live.size, 0, "retired issuance Blob URL is still live");
      timers.splice(0).forEach((f) => f());
      assert.deepEqual(revocations, ["blob:owned-test"], "only one revocation");
      assert.equal(writes, 1, "no issuance replay");
    } finally {
      if (loss !== "unmount") view.app.unmount();
    }
  });
}

for (const mode of ["selected", "unrelated", "unknown", "issuer"] as const) {
  test(
    "site access draft and explicit device retirement: " + mode,
    async (t) => {
      const a = "a".repeat(64),
        b = "b".repeat(64),
        ca = "c".repeat(64);
      const device = (id: string) => ({
        id,
        label: id === a ? "First" : "Second",
        expires: "2099-01-01T00:00:00Z",
        revoked: false,
        ...(mode === "issuer" && id === a ? { ca } : {}),
      });
      const site = {
        host: "files.test",
        listen: "127.0.0.1:18443",
        deviceIds: mode === "unrelated" ? [b] : [a, b],
      };
      const original = {
        revision: 3,
        devices: [device(a), device(b)],
        sites: [site],
        ...(mode === "issuer"
          ? { ca: { fingerprint: ca, expires: "2099-12-01T00:00:00Z" } }
          : {}),
      };
      const changed = {
        revision: 4,
        devices: [{ ...device(a), revoked: true }, device(b)],
        sites: [site],
      };
      const writes: unknown[] = [];
      let reads = 0;
      const h = harness(async (path, body) => {
        assert.equal(path, "http/tls/device-gate");
        if (!body) {
          if (++reads === 1) return original;
          if (mode === "unknown" && reads === 2)
            throw Error("refresh unavailable");
          return changed;
        }
        writes.push(JSON.parse(JSON.stringify(body)));
        if (body.action === "save-site")
          return {
            state: {
              ...changed,
              revision: 5,
              sites: [{ ...site, deviceIds: [b] }],
            },
          };
        if (mode === "unknown") throw Error("lost response");
        return { state: changed };
      });
      const mounted = h.mount("FrontendDeviceGate.vue", {
        active: true,
        blocked: false,
        authority: "owner",
        locale: "en",
      });
      t.after(() => mounted.app.unmount());
      await flush();
      const byClass = (name: string) =>
        h.nodes().find((n) => n.props.class === "frontend-device-" + name)!;
      const edit = async () => {
        await h
          .nodes()
          .find((n) => n.type === "button" && n.text === "Edit device access")!
          .props.onClick();
        await flush();
      };
      const field = () => h.id("frontend-device-host");
      const allow = () => set(h.id("frontend-device-approve-protect"), true);
      const save = async () => {
        await h
          .id("frontend-device-protect")
          .parent!.props.onSubmit({ preventDefault() {} });
        await flush();
      };
      await edit();
      await allow();
      assert.equal(field().value, site.host);
      if (mode === "issuer") {
        await h.id("frontend-device-ca-retire").props.onClick();
        await flush();
        await h.id("frontend-device-ca-retire-confirm").props.onClick();
      } else {
        await byClass("review-revoke").props.onClick();
        await flush();
        await byClass("confirm-revoke").props.onClick();
      }
      await flush();
      assert.deepEqual(writes, [
        mode === "issuer"
          ? {
              action: "retire-ca",
              revision: 3,
              confirm: true,
              caFingerprint: ca,
            }
          : { action: "revoke", revision: 3, confirm: true, id: a },
      ]);
      if (mode === "unknown") {
        assert.equal(field().value, site.host);
        await allow();
        await save();
        assert.equal(writes.length, 1);
        await h.id("frontend-device-refresh").props.onClick();
        await flush();
        await edit();
        await allow();
        await save();
        assert.equal(writes.length, 1);
        await h.id("frontend-device-refresh").props.onClick();
        await flush();
      }
      if (mode !== "unrelated") {
        assert.equal(field().value, "");
        assert.equal(h.id("frontend-device-protect").props.disabled, true);
        await save();
        assert.equal(writes.length, 1);
        await edit();
      }
      assert.equal(field().value, site.host);
      assert.equal(h.id("frontend-device-site-device-1").value, b);
      await allow();
      await save();
      assert.deepEqual(writes[1], {
        action: "save-site",
        revision: 4,
        confirm: true,
        ...site,
        deviceIds: [b],
      });
      assert.equal(writes.length, 2);
      assert.equal(reads, mode === "unknown" ? 3 : 1);
    },
  );
}
