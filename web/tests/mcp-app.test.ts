/* eslint-disable @typescript-eslint/no-explicit-any -- Compiled actual App, controlled transport boundary; not a live browser/backend claim. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { harness, flush, click } from "./auth-static-harness.ts";
import { APIError, setExpectedSession } from "../src/api.ts";
const before = JSON.parse(
  readFileSync(
    new URL("./fixtures/terminal-native-cli-https-wire.json", import.meta.url),
    "utf8",
  ),
).stateBefore;
const clone = (v: any) => JSON.parse(JSON.stringify(v));
const id = "a".repeat(48),
  grant = "b".repeat(48),
  pid = "f".repeat(48),
  expires = "2099-01-01T00:00:00Z";
const plan = {
  id,
  operation: "mcp.grant.create",
  configVersion: 0,
  names: ["alpha"],
  ttlSeconds: 300,
  audience: "http://127.0.0.1:16666/api/mcp/read",
  expires,
  grantExpires: expires,
};
const receipt = {
  id: "c".repeat(48),
  planId: id,
  grantId: grant,
  operation: "mcp.grant.create",
  status: "succeeded",
  expires,
};
const credential = {
  version: 1,
  endpoint: plan.audience,
  token: "d".repeat(64),
};
function setup(t: test.TestContext, opts: any = {}) {
  const state = {
    ...clone(before),
    schema: 34,
    canManageMCPGrants: !opts.viewer,
    services: [{ name: "alpha", kind: "tcp", enabled: false }],
    jobs: [],
  };
  const calls: any[] = [];
  let release: any, releaseState: any;
  const revoked = {
    ...receipt,
    operation: "mcp.grant.revoke",
    planId: "",
    grantId: opts.items?.[0]?.id,
  };
  const old = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const path = String(url);
    const action =
      path === "/api/mcp/grants" ? "list" : path.split("/").at(-1)!;
    calls.push({
      action,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    });
    assert.equal((init?.headers as any)["X-Happy-Session"], state.sessionStamp);
    assert.equal((init?.headers as any)["X-Happy-Owner"], state.ownerStamp);
    let value: any;
    if (action === "list") {
      if (opts.waitList) await new Promise((r) => (release = r));
      value = {
        processId: pid,
        observedAt: "2026-11-18T00:00:00Z",
        available: opts.retirementReadback ? false : (opts.available ?? true),
        ...(opts.retirementReadback || opts.available === false
          ? { reason: opts.retirementReadback ?? "mcp_native_local_required" }
          : {}),
        ...(opts.ownerOff ? { ownerOffAvailable: true } : {}),
        configVersion: opts.version ?? 0,
        items: opts.items ?? [],
      };
    } else if (action === "preview") value = plan;
    else if (action === "execute") {
      if (opts.wait) await new Promise((r) => (release = r));
      if (opts.lose) throw Error("network");
      if (opts.unauthorized)
        return new Response(JSON.stringify({ code: "unauthorized" }), {
          status: 401,
          headers: {
            "content-type": "application/json",
            "cache-control": "no-store",
          },
        });
      value = { receipt, credential };
    } else if (action === "revoke") {
      if (opts.waitRevoke) await new Promise((r) => (release = r));
      if (opts.lose) throw Error("unconfirmed");
      value = revoked;
    } else if (action === "retire") {
      assert.equal(path, "/api/mcp/grants/retire");
      assert.equal(init?.method, "POST");
      assert.deepEqual(JSON.parse(String(init?.body)), {
        version: 0,
        confirm: true,
      });
      if (opts.retirementLost) {
        return new Response(JSON.stringify({ code: "outcome_unknown" }), {
          status: 409,
          headers: {
            "content-type": "application/json",
            "cache-control": "no-store",
          },
        });
      }
      if (opts.retirementRefused) {
        return new Response(JSON.stringify({ code: "owner_denied" }), {
          status: 403,
          headers: {
            "content-type": "application/json",
            "cache-control": "no-store",
          },
        });
      }
      if (!opts.retirementAckOnly)
        opts.retirementReadback = "mcp_disabled_by_owner";
      value = { mode: "off" };
    } else if (action === "receipt")
      value = opts.waitRevoke ? revoked : receipt;
    else throw Error("unexpected MCP action");
    return new Response(JSON.stringify(value), {
      headers: {
        "content-type": "application/json",
        "cache-control": "no-store",
      },
    });
  };
  const h = harness(
    async (path) => {
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state") {
        if (opts.holdState) await new Promise((r) => (releaseState = r));
        return clone(state);
      }
      throw new APIError("not_found");
    },
    opts.transaction,
    {
      components: ["./MCPManagement.vue"],
      routes: ["mcp", "overview"],
      api: { APIError, setExpectedSession },
      expose: [
        "state",
        "prefs",
        "tab",
        "navigate",
        "mutations",
        "mcpRecovery",
        "publishState",
        "mcpTransport",
        "mcpCurrent",
        "assistantOpen",
        "ask",
        "refresh",
        "stateReadStatus",
        "authenticated",
      ],
      randomUUID: () => "12345678-1234-1234-1234-123456789012",
    },
  );
  const v = h.mount("App.vue");
  t.after(() => {
    v.app.unmount();
    globalThis.fetch = old;
    setExpectedSession("");
  });
  return {
    h,
    v,
    calls,
    state,
    root: () => v.exposed.value.testState,
    release: () => release?.(),
    releaseState: () => releaseState?.(),
  };
}
async function prepare(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  x.root().navigate("mcp");
  await flush();
  const check = x.h
    .nodes()
    .find((n) => n.type === "input" && n.props.type === "checkbox");
  assert.ok(check);
  await check.props.onChange({ target: { checked: true } });
  await flush();
  const form = x.h
    .nodes()
    .find((n) => n.type === "form" && n.contains(x.h.id("mcp-preview")));
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
}
async function execute(x: ReturnType<typeof setup>) {
  const review = x.h.id("mcp-review");
  const button = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" &&
        review.contains(n) &&
        (n.props.class === "primary" || n.props.class === "danger"),
    );
  assert.ok(button);
  await click(button);
}
test("App genuine MCP transport routes once; owner workspace never contains credential and navigation clears display", async (t) => {
  const x = setup(t);
  await prepare(x);
  await execute(x);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  assert.ok(x.h.nodes().some((n) => n.text?.includes(credential.token)));
  assert.equal(
    JSON.stringify(x.root().mcpRecovery.value).includes(credential.token),
    false,
  );
  assert.equal(x.root().mutations.unknown, false);
  x.root().navigate("overview");
  await flush();
  assert.ok(!x.h.nodes().some((n) => n.text?.includes(credential.token)));
});
test("App MCP lost outcome is local unknown, not permanent unrelated-module freeze; receipt never remints", async (t) => {
  const x = setup(t, { lose: true });
  await prepare(x);
  await execute(x);
  assert.ok(x.root().mcpRecovery.value.pending);
  assert.equal(x.root().mutations.unknown, false);
  assert.equal(x.root().mutations.pending, false);
  await click(x.h.id("mcp-check"));
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  assert.equal(x.root().mcpRecovery.value, null);
});
test("App explicit MCP owner capability and root queued context guard reject viewer and stale route", async (t) => {
  const x = setup(t, { viewer: true });
  await flush();
  assert.equal(x.root().navigate("mcp"), false);
  assert.equal(x.calls.length, 0);
});

async function until(predicate: () => boolean) {
  for (let i = 0; i < 80 && !predicate(); i++) await flush();
  assert.ok(predicate());
}
test("App rechecks queued MCP execute against live route before dispatch, no receipt for unsent request", async (t) => {
  let hold = false,
    release: any;
  const transaction = async (fn: any, current: any) => {
    if (hold) await new Promise((r) => (release = r));
    if (current && !current()) throw Error("authentication_superseded");
    return fn();
  };
  const x = setup(t, { transaction });
  await prepare(x);
  hold = true;
  const pending = execute(x);
  await flush();
  x.root().navigate("overview");
  release();
  await pending;
  await flush();
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
  assert.equal(x.root().mcpRecovery.value, null);
});
test("App late dispatched success after navigation retains only safe recovery, never reveals token", async (t) => {
  const x = setup(t, { wait: true });
  await prepare(x);
  const pending = execute(x);
  await until(() => x.calls.some((c) => c.action === "execute"));
  x.root().navigate("overview");
  x.release();
  await pending;
  await flush();
  assert.ok(x.root().mcpRecovery.value.pending);
  assert.ok(!x.h.nodes().some((n) => n.text?.includes(credential.token)));
  assert.equal(x.root().mutations.unknown, false);
});

test("late MCP 401 cannot log out a newer identity context or lose original unknown metadata", async (t) => {
  const x = setup(t, { wait: true, unauthorized: true });
  await prepare(x);
  const pending = execute(x);
  await until(() => x.calls.some((c) => c.action === "execute"));
  x.root().state.value.identityVersion++;
  x.release();
  await pending;
  await flush();
  assert.equal(x.root().authenticated.value, true);
  assert.ok(x.root().mcpRecovery.value.pending);
  assert.ok(!x.h.nodes().some((n) => n.text?.includes(credential.token)));
});

const accessRow = (i: number, names: string[], status = "active") => ({
  id: i.toString(16).padStart(48, "0"),
  planId: (i + 1000).toString(16).padStart(48, "0"),
  configVersion: 0,
  expires,
  names,
  status,
});
async function serviceStatus(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  x.root().prefs.orb = true;
  x.root().assistantOpen.value = true;
  await flush();
  await click(x.h.id("assistant-service-status-command"));
  await x.root().ask();
  await flush();
  x.h.id("assistant-service-status-result");
}
function inventoryIds(x: ReturnType<typeof setup>) {
  return x.h
    .nodes()
    .map((n) => n.props.id as string | undefined)
    .filter((id) => id?.startsWith("mcp-revoke-") && id !== "mcp-revoke-check");
}

test("RuiShou shows only active owner grants for this exact service before pagination, retaining full revoke review", async (t) => {
  const matching = accessRow(16, ["alpha", "beta"]);
  const items = [
    ...Array.from({ length: 12 }, (_, i) => accessRow(i + 1, ["alpha-other"])),
    accessRow(13, ["alpha"], "revoked"),
    accessRow(14, ["alpha"], "expired"),
    accessRow(15, ["alpha"], "invalidated"),
    matching,
  ];
  const x = setup(t, { items });
  x.state.services.push({ name: "beta", kind: "tcp", enabled: true });
  await serviceStatus(x);
  assert.deepEqual(x.calls, []);
  await click(x.h.id("assistant-service-grants"));
  assert.equal(x.root().tab.value, "mcp");
  assert.equal(x.root().assistantOpen.value, false);
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list"],
  );
  assert.deepEqual(inventoryIds(x), ["mcp-revoke-" + matching.id]);
  assert.equal(
    x.h.nodes().some((n) => n.props.class === "inventory-pagination"),
    false,
  );
  await click(x.h.id("mcp-revoke-" + matching.id));
  const review = x.h.id("mcp-review");
  assert.ok(
    x.h
      .nodes()
      .some((n) => review.contains(n) && n.text?.includes("alpha, beta")),
  );
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list"],
  );
});

test("a filtered observation with no matches is distinct from an unavailable read; no extra request to clear it", async (t) => {
  const x = setup(t, { items: [accessRow(1, ["alpha-other"])] });
  await serviceStatus(x);
  await click(x.h.id("assistant-service-grants"));
  assert.deepEqual(inventoryIds(x), []);
  x.h.id("mcp-grants-empty-service");
  await click(x.h.id("mcp-grants-clear-service"));
  assert.deepEqual(inventoryIds(x), ["mcp-revoke-" + accessRow(1, []).id]);
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list"],
  );
});

test("a viewer's local service answer has no MCP grant handoff", async (t) => {
  const x = setup(t, { viewer: true });
  await serviceStatus(x);
  assert.ok(
    !x.h.nodes().some((n) => n.props.id === "assistant-service-grants"),
  );
  assert.deepEqual(x.calls, []);
});

for (const change of [
  "withdraw",
  "identity",
  "config",
  "changed-list",
  "read-lost",
]) {
  test(
    "an old grant observation never answers this service after " + change,
    async (t) => {
      const x = setup(t, {
        waitList: true,
        items: [
          {
            ...accessRow(8, ["alpha"]),
            configVersion: change === "changed-list" ? 1 : 0,
          },
        ],
        version: change === "changed-list" ? 1 : 0,
      });
      await serviceStatus(x);
      await click(x.h.id("assistant-service-grants"));
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list"],
      );
      if (change === "withdraw")
        x.root().state.value.canManageMCPGrants = false;
      if (change === "identity") x.root().state.value.identityVersion++;
      if (change === "config") x.root().state.value.version++;
      if (change === "read-lost") x.root().stateReadStatus.value = "failed";
      x.release();
      await flush();
      assert.deepEqual(inventoryIds(x), []);
      assert.ok(
        !x.h.nodes().some((n) => n.props.id === "mcp-grants-empty-service"),
      );
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list"],
      );
    },
  );
}

test("completed service grant lookup refreshes unfiltered inventory on a new configuration", async (t) => {
  const old = accessRow(31, ["alpha"]);
  const next = { ...accessRow(32, ["beta"]), configVersion: 1 };
  const opts = { items: [old], version: 0, waitList: false };
  const x = setup(t, opts);
  await serviceStatus(x);
  await click(x.h.id("assistant-service-grants"));
  assert.deepEqual(inventoryIds(x), ["mcp-revoke-" + old.id]);
  const oldRevoke = x.h.id("mcp-revoke-" + old.id);

  opts.items = [next];
  opts.version = 1;
  opts.waitList = true;
  x.state.version = 1;
  x.state.services.push({ name: "beta", kind: "tcp", enabled: false });
  const updating = x.root().refresh();
  await updating;
  await flush();

  assert.deepEqual(
    inventoryIds(x),
    [],
    "old rows cannot survive configuration change",
  );
  assert.ok(
    !x.h.nodes().some((n) => n.props.id === "mcp-grants-clear-service"),
  );
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list", "list"],
  );
  x.release();
  await flush();
  assert.deepEqual(inventoryIds(x), ["mcp-revoke-" + next.id]);
  await click(oldRevoke);
  assert.ok(!x.h.nodes().some((n) => n.props.id === "mcp-review"));
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list", "list"],
  );
});

for (const change of ["identity", "write-blocked"]) {
  test(
    "completed service grant lookup does not requery across " + change,
    async (t) => {
      const row = accessRow(33, ["alpha"]);
      const x = setup(t, { items: [row] });
      await serviceStatus(x);
      await click(x.h.id("assistant-service-grants"));
      assert.deepEqual(inventoryIds(x), ["mcp-revoke-" + row.id]);

      x.state.version++;
      if (change === "identity") x.state.identityVersion++;
      else x.state.writeBlocked = true;
      await x.root().refresh();
      await flush();

      assert.deepEqual(inventoryIds(x), []);
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list"],
      );
      assert.ok(
        !x.h.nodes().some((n) => n.props.id === "mcp-grants-clear-service"),
      );
    },
  );
}

test("known unavailable native MCP has no automatic inventory request on configuration change", async (t) => {
  const x = setup(t, { available: false });
  await serviceStatus(x);
  await click(x.h.id("assistant-service-grants"));
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list"],
  );
  assert.deepEqual(inventoryIds(x), []);
  assert.ok(x.h.nodes().some((n) => n.props.id === "mcp-grants-clear-service"));

  x.state.version++;
  await x.root().refresh();
  await flush();
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list"],
  );
  assert.deepEqual(inventoryIds(x), []);
});

test("a fresh explicit lookup in MCP never uses the previous grant after a failed read", async (t) => {
  const opts = { items: [accessRow(1, ["alpha"])], waitList: false };
  const x = setup(t, opts);
  await flush();
  x.root().navigate("mcp");
  await flush();
  assert.equal(inventoryIds(x).length, 1);
  await serviceStatus(x);
  opts.waitList = true;
  await click(x.h.id("assistant-service-grants"));
  assert.deepEqual(inventoryIds(x), []);
  x.root().stateReadStatus.value = "failed";
  x.release();
  await flush();
  x.root().stateReadStatus.value = "current";
  await flush();
  assert.deepEqual(inventoryIds(x), []);
  assert.ok(
    !x.h.nodes().some((n) => n.props.id === "mcp-grants-empty-service"),
  );
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list", "list"],
  );
});

test("a service answer from before an identity change cannot navigate to another owner's grants", async (t) => {
  const x = setup(t);
  await serviceStatus(x);
  const old = x.h.id("assistant-service-grants");
  x.root().state.value.identityVersion++;
  await flush();
  assert.ok(
    !x.h.nodes().some((n) => n.props.id === "assistant-service-grants"),
  );
  await click(old);
  assert.deepEqual(x.calls, []);
  assert.notEqual(x.root().tab.value, "mcp");
});

for (const loss of ["refresh", "lost"]) {
  test(
    "service grant preflight is not a post-revoke observation: " + loss,
    async (t) => {
      const row = accessRow(18, ["alpha"]);
      const opts = {
        items: [row],
        waitRevoke: true,
        lose: loss === "lost",
        holdState: false,
        waitList: false,
      };
      const x = setup(t, opts);
      await serviceStatus(x);
      await click(x.h.id("assistant-service-grants"));
      await click(x.h.id("mcp-revoke-" + row.id));
      await execute(x);
      await flush();
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list", "list", "revoke"],
      );
      const pending = x.root().mcpRecovery.value.pending;
      assert.equal(pending.grant.id, row.id);

      opts.holdState = loss === "refresh";
      const refresh = opts.holdState ? x.root().refresh() : undefined;
      await flush();
      x.release();
      await flush();
      opts.holdState = false;
      x.releaseState();
      await refresh;
      await flush();
      assert.deepEqual(
        inventoryIds(x),
        [],
        "a preflight must not become an active observation after dispatch",
      );
      assert.ok(
        !x.h.nodes().some((n) => n.props.id === "mcp-grants-empty-service"),
      );
      assert.deepEqual(x.root().mcpRecovery.value.pending, pending);
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list", "list", "revoke"],
      );

      opts.waitList = true;
      const checking = click(x.h.id("mcp-refresh"));
      await flush();
      const receiptCheck = x.h.id("mcp-check");
      assert.equal(receiptCheck.props.disabled, true);
      await click(receiptCheck);
      assert.equal(x.calls.length, 4);
      opts.waitList = false;
      x.release();
      await checking;
      await flush();
      assert.deepEqual(inventoryIds(x), ["mcp-revoke-" + row.id]);
      assert.equal(x.h.id("mcp-revoke-" + row.id).props.disabled, true);
      assert.deepEqual(x.root().mcpRecovery.value.pending, pending);
      opts.items = [{ ...row, status: "revoked" }];
      await click(x.h.id("mcp-check"));
      await flush();
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list", "list", "revoke", "list", "receipt", "list"],
      );
      assert.deepEqual(x.calls[4].body, { planId: "", key: pending.key });
      assert.equal(x.root().mcpRecovery.value, null);
      assert.deepEqual(inventoryIds(x), []);
      x.h.id("mcp-grants-empty-service");
    },
  );
}

test("service review cancellation keeps its authorized read without dispatch", async (t) => {
  const row = accessRow(2, ["alpha"]);
  const x = setup(t, { items: [row] });
  await serviceStatus(x);
  await click(x.h.id("assistant-service-grants"));
  await click(x.h.id("mcp-revoke-" + row.id));
  const review = x.h.id("mcp-review");
  const cancel = x.h
    .nodes()
    .find(
      (n) =>
        n.type === "button" && review.contains(n) && n.props.class !== "danger",
    );
  assert.ok(cancel);
  await click(cancel);
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list"],
  );
  assert.equal(x.h.id("mcp-revoke-" + row.id).props.disabled, false);
  assert.equal(x.root().mcpRecovery.value, null);
});

test("a superseded direct owner inventory cannot reopen its stale grant after a same-account App refresh", async (t) => {
  const original = accessRow(19, ["alpha"]);
  const opts = { items: [original], waitList: false, holdState: false };
  const x = setup(t, opts);
  await flush();
  x.root().navigate("mcp");
  await flush();
  const old = x.h.id("mcp-revoke-" + original.id);
  assert.equal(old.props.disabled, false);

  opts.waitList = true;
  const reread = click(x.h.id("mcp-refresh"));
  await flush();
  opts.holdState = true;
  const refresh = x.root().refresh();
  await flush();
  assert.equal(x.root().stateReadStatus.value, "reading");
  opts.items = [{ ...original, status: "revoked" }, accessRow(20, ["alpha"])];
  opts.waitList = false;
  x.release();
  await reread;
  await flush();
  opts.holdState = false;
  x.releaseState();
  await refresh;
  await flush();
  assert.equal(x.root().stateReadStatus.value, "current");
  const revived = x.h
    .nodes()
    .find((n) => n.props.id === "mcp-revoke-" + original.id);
  if (revived && !revived.props.disabled) await click(revived);
  assert.ok(
    !x.h.nodes().some((n) => n.props.id === "mcp-review"),
    "the prior list enabled a stale revoke review after an interrupted refresh",
  );
  assert.deepEqual(inventoryIds(x), []);
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list", "list"],
  );
  await click(x.h.id("mcp-refresh"));
  await flush();
  assert.equal(x.h.id("mcp-revoke-" + original.id).props.disabled, true);
  await click(old);
  assert.ok(!x.h.nodes().some((n) => n.props.id === "mcp-review"));
  await click(x.h.id("mcp-revoke-" + opts.items[1]!.id));
  x.h.id("mcp-review");
  assert.equal(x.root().mcpRecovery.value, null);
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list", "list", "list"],
  );
});

test("a detached direct-list click must not re-open an old grant after a newer server observation", async (t) => {
  const original = accessRow(22, ["alpha"]);
  const opts = { items: [original] };
  const x = setup(t, opts);
  await flush();
  x.root().navigate("mcp");
  await flush();
  const old = x.h.id("mcp-revoke-" + original.id);
  opts.items = [accessRow(23, ["alpha"])];
  await click(x.h.id("mcp-refresh"));
  await click(old);
  assert.ok(!x.h.nodes().some((n) => n.props.id === "mcp-review"));
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list", "list"],
  );
});

async function openNativePermissions(x: ReturnType<typeof setup>) {
  await flush();
  x.root().prefs.locale = "en";
  x.root().navigate("mcp");
  await flush();
}
const offPosts = (x: ReturnType<typeof setup>) =>
  x.calls.filter((c) => c.action === "retire").length;
const shows = (x: ReturnType<typeof setup>, name: string) =>
  x.h.nodes().some((n) => n.props.id === name);
test("App native MCP close uses explicit capability, exact owner confirmation and observed durable status", async (t) => {
  // HTTPS is qualified to withdraw, not to authorize a native grant.
  const x = setup(t, { ownerOff: true, available: false });
  await openNativePermissions(x);
  assert(!shows(x, "mcp-preview"));
  assert(!shows(x, "mcp-owner-off-closed"));
  await click(x.h.id("mcp-owner-off"));
  assert.equal(offPosts(x), 0);
  await click(x.h.id("mcp-owner-off-cancel"));
  assert.equal(offPosts(x), 0);
  await click(x.h.id("mcp-owner-off"));
  await click(x.h.id("mcp-owner-off-confirm"));
  await until(() => shows(x, "mcp-owner-off-closed"));
  assert.equal(offPosts(x), 1);
  assert(!shows(x, "mcp-owner-off"));
  assert(!shows(x, "mcp-owner-off-unknown"));
  assert.equal(x.root().mcpRecovery.value, null);
  await click(x.h.id("mcp-refresh"));
  assert.equal(offPosts(x), 1);
  assert(shows(x, "mcp-owner-off-closed"));
});

test("App native MCP close keeps an ambiguous save across visits, does not resend and resolves only by read", async (t) => {
  const opts: any = {
    ownerOff: true,
    retirementLost: true,
    retirementReadback: "mcp_owner_off_unknown",
  };
  const x = setup(t, opts);
  await openNativePermissions(x);
  assert(shows(x, "mcp-owner-off-unknown"));
  // This fixture reports an unresolved save only after dispatch.
  delete opts.retirementReadback;
  await click(x.h.id("mcp-refresh"));
  await until(() => shows(x, "mcp-owner-off"));
  await click(x.h.id("mcp-owner-off"));
  opts.retirementReadback = "mcp_owner_off_unknown";
  await click(x.h.id("mcp-owner-off-confirm"));
  await until(() => shows(x, "mcp-owner-off-unknown"));
  assert.equal(offPosts(x), 1);
  assert(!shows(x, "mcp-owner-off-closed"));
  assert.equal(x.root().mcpRecovery.value.retirementPending, true);
  x.root().navigate("overview");
  await flush();
  x.root().navigate("mcp");
  await flush();
  assert(shows(x, "mcp-owner-off-unknown"));
  assert(!shows(x, "mcp-owner-off"));
  assert(!shows(x, "mcp-owner-off-closed"));
  opts.retirementReadback = "mcp_disabled_by_owner";
  await click(x.h.id("mcp-refresh"));
  await until(() => shows(x, "mcp-owner-off-closed"));
  assert.equal(x.root().mcpRecovery.value, null);
  assert.equal(offPosts(x), 1);
});

test("App native MCP close never claims an acknowledgement, a denied request or an unsupported deployment was saved", async (t) => {
  for (const type of ["ack alone", "denied", "unsupported", "viewer"] as const)
    await t.test(type, async (t) => {
      const x = setup(t, {
        ownerOff: type !== "unsupported",
        retirementAckOnly: type === "ack alone",
        retirementRefused: type === "denied",
        viewer: type === "viewer",
      });
      await openNativePermissions(x);
      if (type === "viewer" || type === "unsupported") {
        assert(!shows(x, "mcp-owner-off"));
        assert.equal(offPosts(x), 0);
        return;
      }
      await click(x.h.id("mcp-owner-off"));
      await click(x.h.id("mcp-owner-off-confirm"));
      await flush();
      assert.equal(offPosts(x), 1);
      assert(!shows(x, "mcp-owner-off-closed"));
      assert.equal(shows(x, "mcp-owner-off-unknown"), type === "ack alone");
      assert.equal(shows(x, "mcp-owner-off"), type === "denied");
    });
});
test("a detached native owner OFF confirmation cannot dispatch a later review", async (t) => {
  const x = setup(t, { ownerOff: true });
  await openNativePermissions(x);
  await click(x.h.id("mcp-owner-off"));
  const detached = x.h.id("mcp-owner-off-confirm").props.onClick;
  await click(x.h.id("mcp-owner-off-cancel"));
  await click(x.h.id("mcp-owner-off"));
  await detached();
  await flush();
  assert.equal(offPosts(x), 0);
  await click(x.h.id("mcp-owner-off-confirm"));
  await until(() => shows(x, "mcp-owner-off-closed"));
  assert.equal(offPosts(x), 1);
});
