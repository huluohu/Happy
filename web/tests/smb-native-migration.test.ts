import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { setExpectedSession } from "../src/api.ts";
import { click, flush, harness } from "./auth-static-harness.ts";

const owner = "a".repeat(64);
const session = "b".repeat(64);
const original = {
  enabled: true,
  listening: true,
  signingRequired: true,
  readOnly: true,
  encryptionRequired: true,
  address: "192.168.1.5:14445",
  share: "happy",
  additionalShares: ["video", "audio"],
  writableWorkspace: "edit",
  revokeDataAccess: true,
};
const migrated = {
  ...original,
  additionalShares: ["audio", "video"],
  dedicatedAccountTransports: true,
};
const code =
  "HAPPY-SMB-1-" +
  createHash("sha256")
    .update(
      '["happy-smb-listener-v1","192.168.1.5:14445","happy",["audio","video"],"edit",true,true,true]',
    )
    .digest("hex");

function fixture(t: test.TestContext) {
  const calls: string[] = [];
  let payload: object = original;
  let gate: Promise<void> | undefined;
  let status = 200;
  t.mock.method(
    globalThis,
    "fetch",
    async (path: string, init: RequestInit) => {
      calls.push(init.method + " " + path);
      assert.equal(init.body, undefined);
      assert.equal(init.cache, "no-store");
      assert.equal(init.credentials, "same-origin");
      assert.equal(init.redirect, "error");
      const headers = new Headers(init.headers);
      assert.equal(headers.get("X-Happy-Session"), session);
      assert.equal(headers.get("X-Happy-Owner"), owner);
      assert.ok(!JSON.stringify([...headers]).includes(code));
      if (gate) await gate;
      const body = JSON.stringify(payload);
      return new Response(body, {
        status,
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(body)),
        },
      });
    },
  );
  setExpectedSession(session);
  t.after(() => {
    setExpectedSession("");
    assert.deepEqual(
      calls,
      Array(calls.length).fill("GET /api/smb-local/status"),
    );
  });
  return {
    calls,
    report(next: object, wait?: Promise<void>, http = 200) {
      payload = next;
      gate = wait;
      status = http;
    },
  };
}

function ui(host: ReturnType<typeof harness>) {
  const find = (id: string) =>
    host.nodes().find((n) => n.props["data-testid"] === "native-smb-" + id);
  const node = (id: string) => {
    const n = find(id);
    assert.ok(n, id);
    return n;
  };
  const input = async (value: string) => {
    node("compare-code").props.onInput({ target: { value } });
    await flush();
  };
  return { node, find, input };
}

test("App verifies a migrated encrypted SMB listener on a new page without calling an account endpoint", async (t) => {
  const f = fixture(t);
  const open = async (allowed: boolean) => {
    const host = harness(
      async (path) => {
        if (path === "auth/mode") return { kind: "local-account" };
        assert.equal(path, "state");
        return {
          schema: 26,
          version: 7,
          appliedVersion: 7,
          identityVersion: 3,
          sessionStamp: session,
          ownerStamp: owner,
          canWrite: true,
          canManageAccounts: allowed,
          writeBlocked: false,
          services: [],
          snapshots: [],
          jobs: [],
          audit: [],
          runtime: {},
          fileBrowser: { available: true, initialized: false, blocked: false },
        };
      },
      undefined,
      {
        origin: "https://management.test",
        components: ["./SMBNativePanel.vue"],
        routes: ["smb"],
        api: { setExpectedSession },
      },
    );
    const page = host.mount("App.vue");
    await flush();
    await click(host.id("nav-smb"));
    return { ...ui(host), page, storage: host.storage };
  };
  const denied = await open(false);
  assert.ok(!denied.find("source-code"));
  denied.page.app.unmount();
  const before = await open(true);
  assert.equal(f.calls.length, 0);
  await click(before.node("source-code"));
  assert.equal(before.node("original-code").text, code);
  assert.ok(before.find("data-open") && !before.find("retire"));
  assert.ok(!JSON.stringify(before.storage).includes(code));
  before.page.app.unmount();
  f.report(migrated);
  const after = await open(true);
  try {
    assert.ok(!after.find("original-code") && !after.find("compare-result"));
    assert.equal(after.node("compare-code").props.value, "");
    await after.input(code);
    assert.equal(f.calls.length, 1);
    await click(after.node("compare-read"));
    assert.equal(after.node("compare-result").props["data-outcome"], "matched");
    assert.ok(after.find("retire") && !after.find("account"));
    assert.equal(f.calls.length, 2);
    assert.ok(!JSON.stringify(after.storage).includes(code));
  } finally {
    after.page.app.unmount();
  }
});

for (const scenario of [
  "mode",
  "address",
  "workspace",
  "share",
  "loopback",
  "malformed",
  "offline",
  "unknown",
  "denied",
  "expired",
  "owner",
  "session",
  "edited",
  "hidden",
  "invalid",
  "not shared",
  "http",
  "unavailable",
]) {
  test(
    "SMB migration comparison keeps its original scope: " + scenario,
    async (t) => {
      const f = fixture(t);
      const gate = Promise.withResolvers<void>();
      let ticks = 0;
      const host = harness(
        async () => assert.fail("unexpected request"),
        undefined,
        {
          origin:
            (scenario === "http" ? "http" : "https") + "://management.test",
          globals: { performance: { now: () => ticks } },
        },
      );
      const view = host.mount("SMBNativePanel.vue", {
        active: true,
        owner,
        session,
        locale: "en",
      });
      t.after(() => {
        gate.resolve();
        view.app.unmount();
      });
      const { find, node, input } = ui(host);
      if (scenario === "http") {
        assert.ok(!find("compare-read") && !find("source-code"));
        return;
      }
      if (scenario === "invalid") {
        for (const text of [
          code.slice(12),
          "SMB1-" + code.slice(12),
          code + " ",
          code + "\n",
          code.toUpperCase(),
          "HAPPY-SMB-1-",
        ]) {
          await input(text);
          assert.equal(node("compare-read").props.disabled, true);
          await click(node("compare-read"));
        }
        assert.equal(f.calls.length, 0);
        return;
      }
      if (scenario === "not shared") {
        f.report(migrated);
        await click(node("source-code"));
        assert.ok(!find("original-code"));
        assert.equal(node("compare-result").props["data-outcome"], "notShared");
        return;
      }
      const cases: Record<string, object> = {
        mode: original,
        address: { ...migrated, address: "192.168.1.6:14445" },
        workspace: { ...migrated, writableWorkspace: "other" },
        share: { ...migrated, additionalShares: ["audio"] },
        loopback: {
          ...migrated,
          address: "127.0.0.1:14445",
          encryptionRequired: undefined,
        },
        malformed: { ...migrated, encryptionRequired: undefined },
        offline: { ...original, revokeDataAccess: undefined, listening: false },
        unknown: { ...migrated, extra: "not-an-approved-field" },
        unavailable: {
          ...migrated,
          dedicatedAccountTransports: undefined,
          revokeDataAccess: undefined,
        },
      };
      f.report(
        cases[scenario] ?? migrated,
        gate.promise,
        scenario === "denied" ? 403 : 200,
      );
      await input(code);
      const control = node("compare-read");
      const oldClick = control.props.onClick;
      const held = click(control);
      await flush();
      assert.equal(f.calls.length, 1);
      if (scenario === "owner") view.props.owner = "d".repeat(64);
      if (scenario === "session") view.props.session = "d".repeat(64);
      if (scenario === "edited") {
        await input(code.slice(0, -1));
        await input(code);
      }
      if (scenario === "expired") ticks = 3001;
      if (scenario === "hidden") host.setVisibility("hidden");
      await flush();
      gate.resolve();
      await held;
      assert.ok(!find("original-code"));
      if (["address", "workspace", "share", "loopback"].includes(scenario))
        assert.equal(node("compare-result").props["data-outcome"], "different");
      else if (["mode", "offline", "unavailable"].includes(scenario)) {
        assert.equal(
          node("compare-result").props["data-outcome"],
          "unavailable",
        );
        assert.ok(!find("retire"));
      } else assert.ok(!find("compare-result"));
      if (["owner", "session", "edited", "hidden"].includes(scenario))
        await oldClick();
      assert.equal(f.calls.length, 1);
    },
  );
}

for (const change of ["owner", "session", "inactive", "hidden", "expired"]) {
  test(
    "SMB migration clears a displayed comparison code on " + change,
    async (t) => {
      const f = fixture(t);
      let ticks = 0;
      const host = harness(
        async () => assert.fail("unexpected request"),
        undefined,
        {
          origin: "https://management.test",
          globals: { performance: { now: () => ticks } },
        },
      );
      const view = host.mount("SMBNativePanel.vue", {
        active: true,
        owner,
        session,
        locale: "en",
      });
      t.after(() => view.app.unmount());
      const { node, find, input } = ui(host);
      await input(code);
      await click(node("read"));
      assert.equal(node("compare-code").props.value, code);
      await click(node("source-code"));
      assert.equal(node("original-code").text, code);
      assert.equal(node("compare-code").props.value, code);
      if (change === "owner") view.props.owner = "d".repeat(64);
      if (change === "session") view.props.session = "e".repeat(64);
      if (change === "inactive") view.props.active = false;
      if (change === "hidden") host.setVisibility("hidden");
      if (change === "expired") {
        ticks = 3001;
        host.setVisibility("visible");
      }
      await flush();
      if (change === "inactive") view.props.active = true;
      if (change === "hidden") host.setVisibility("visible");
      await flush();
      assert.ok(!find("original-code") && !find("compare-result"));
      assert.equal(
        node("compare-code").props.value,
        change === "expired" ? code : "",
      );
      assert.equal(f.calls.length, 2);
    },
  );
}
