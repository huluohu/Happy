/* eslint-disable @typescript-eslint/no-explicit-any -- Actual Vue host renderer with bounded owned API fixtures, not browser/server qualification. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click, set } from "./auth-static-harness.ts";
import { mcpMessages } from "../src/mcp-locales.ts";
import { APIError } from "../src/api.ts";
const id = "a".repeat(48),
  grant = "b".repeat(48),
  pid = "f".repeat(48),
  expiry = "2099-01-01T00:00:00.123456789Z";
function setup(opts: any = {}) {
  const c = {
    owner: "a".repeat(64),
    session: "b".repeat(64),
    identityVersion: 1,
    configVersion: 4,
  };
  const calls: any[] = [],
    recoveries: any[] = [],
    pending: any[] = [],
    copied: string[] = [];
  let release: any;
  const plan = {
    id,
    operation: "mcp.grant.create",
    configVersion: 4,
    names: opts.planNames ?? ["alpha"],
    ttlSeconds: 300,
    audience: "http://127.0.0.1:16666/api/mcp/read",
    expires: "2099-01-01T00:00:00Z",
    grantExpires: expiry,
  };
  const receipt = {
    id: "c".repeat(48),
    planId: id,
    grantId: grant,
    operation: "mcp.grant.create",
    status: "succeeded",
    expires: expiry,
  };
  const credential = {
    version: 1,
    endpoint: plan.audience,
    token: "d".repeat(64),
  };
  let items: any[] = opts.items ?? [];
  let processId = pid;
  let issuedCount = 0;
  let activePlan = plan;
  const host = harness(
    async () => {
      throw Error("unexpected generic API");
    },
    undefined,
    {
      randomUUID: () => "12345678-1234-1234-1234-123456789012",
      api: { APIError },
      globals: {
        ...opts.globals,
        navigator: {
          clipboard: {
            writeText: async (value: string) => {
              if (opts.copyWait) await new Promise((r) => (release = r));
              if (opts.copyFail) throw Error();
              copied.push(value);
            },
          },
        },
      },
    },
  );
  // Assigned after mount because onMounted invokes current before mount returns.
  // eslint-disable-next-line prefer-const
  let mounted: any;
  const current = () =>
    (opts.liveAuthority?.() ?? true) &&
    (mounted?.props.active ?? true) &&
    (mounted?.props.state.canManageMCPGrants ?? opts.owner ?? true)
      ? (mounted?.props.context ?? c)
      : null;
  const request = async (action: any, body: any, ctx: any, dispatch: any) => {
    calls.push({ action, body, ctx });
    if (opts.queue && action === "execute")
      await new Promise((r) => (release = r));
    if (!current() || JSON.stringify(current()) !== JSON.stringify(ctx))
      throw Error("authentication_superseded");
    dispatch?.();
    if (
      action === "list" &&
      (opts.listFailure ||
        (opts.failAfterExecute && calls.some((c) => c.action === "execute")))
    )
      throw Error("unavailable");
    if (action === "list" && opts.waitList)
      await new Promise((r) => (release = r));
    if (action === "list")
      return {
        processId,
        observedAt: opts.observedAt ?? "2026-11-18T00:00:00Z",
        available: opts.available ?? true,
        ...(opts.available === false
          ? { reason: "mcp_native_local_required" }
          : {}),
        configVersion: opts.inventoryVersion ?? 4,
        items,
      };
    if (action === "preview") {
      if (opts.waitPreview) await new Promise((r) => (release = r));
      activePlan =
        opts.secondCredential && issuedCount === 1
          ? { ...plan, id: "1".repeat(48) }
          : plan;
      return body.sourceGrantId
        ? { ...activePlan, sourceGrantId: body.sourceGrantId }
        : activePlan;
    }
    if (action === "cancel") {
      if (opts.cancelFailure) throw Error("cancel response lost");
      return { previewCancelled: true };
    }
    if (action === "execute") {
      if (opts.planMissing) throw new APIError("plan_missing");
      if (opts.waitExecute) await new Promise((r) => (release = r));
      const second = ++issuedCount === 2 && opts.secondCredential;
      const currentReceipt = second
        ? {
            ...receipt,
            planId: activePlan.id,
            id: "2".repeat(48),
            grantId: "3".repeat(48),
          }
        : receipt;
      items = [
        {
          id: currentReceipt.grantId,
          planId: currentReceipt.planId,
          names: ["alpha"],
          expires: expiry,
          configVersion: 4,
          status: opts.issuedStatus ?? "active",
        },
      ];
      if (opts.lose) throw Error("lost");
      return {
        receipt: currentReceipt,
        credential: opts.nullCredential
          ? null
          : second
            ? opts.secondCredential
            : credential,
      };
    }
    if (action === "receipt") {
      if (opts.missing) throw Error("mcp_receipt_missing");
      return { ...receipt, grantId: opts.receiptGrantId ?? receipt.grantId };
    }
    if (action === "revoke") {
      if (opts.revokeError) {
        items = items.filter((i) => i.id !== body.grantId);
        throw new APIError(opts.revokeError);
      }
      items = items.map((i) =>
        i.id === body.grantId ? { ...i, status: "revoked" } : i,
      );
      return {
        ...receipt,
        id: "e".repeat(48),
        planId: "",
        operation: "mcp.grant.revoke",
      };
    }
    throw Error("unexpected action");
  };
  mounted = host.mount("MCPManagement.vue", {
    locale: opts.locale ?? "en",
    state: {
      services: [{ name: "alpha" }, { name: "beta" }],
      canManageMCPGrants: opts.owner ?? true,
      writeBlocked: false,
      jobs: [],
    },
    context: c,
    active: true,
    blocked: false,
    recovery: opts.recovery ?? null,
    current,
    request,
    onRecovery: (v: any) => recoveries.push(v),
    onPending: (v: any) => pending.push(v),
  });
  return {
    host,
    mounted,
    calls,
    recoveries,
    pending,
    copied,
    credential,
    plan,
    receipt,
    resolve: () => release?.(),
    setPID: (v: string) => (processId = v),
    setItems: (v: any[]) => (items = v),
  };
}
async function review(x: ReturnType<typeof setup>) {
  await flush();
  const check = x.host
    .nodes()
    .find((n) => n.type === "input" && n.props.type === "checkbox")!;
  await check.props.onChange({ target: { checked: true } });
  await flush();
  const form = x.host.nodes().find((n) => n.type === "form")!;
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
}
async function execute(x: ReturnType<typeof setup>) {
  const review = x.host.id("mcp-review");
  const button = review.children
    .flatMap((n) => n.children)
    .find(
      (n) =>
        n.type === "button" && ["primary", "danger"].includes(n.props.class),
    );
  assert.ok(button);
  await click(button);
}
const text = (x: ReturnType<typeof setup>) =>
  x.host
    .nodes()
    .map((n) => n.text ?? "")
    .join(" ");
test("mounted real review emits only safe metadata, reveals/copies one credential then clears it", async () => {
  const x = setup();
  await review(x);
  assert.ok(text(x).includes("alpha"));
  await execute(x);
  assert.ok(text(x).includes(x.credential.token));
  assert.equal(
    JSON.stringify(x.recoveries).includes(x.credential.token),
    false,
  );
  assert.equal(x.host.storage.length, 0);
  await click(x.host.id("mcp-copy"));
  assert.equal(x.copied.length, 1);
  assert.ok(!text(x).includes(x.credential.token));
  assert.ok(text(x).includes(mcpMessages.en.copied));
  x.mounted.app.unmount();
});
test("lost response never replays: original receipt confirms but cannot reissue secret", async () => {
  const x = setup({ lose: true });
  await review(x);
  await execute(x);
  assert.ok(x.host.id("mcp-check"));
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  await click(x.host.id("mcp-check"));
  assert.ok(text(x).includes(mcpMessages.en.noCredential));
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list", "preview", "list", "execute", "receipt", "list"],
  );
  assert.ok(!text(x).includes(x.credential.token));
  x.mounted.app.unmount();
});
test("late execute after navigation cannot publish secret; queued denied execute makes no recovery", async () => {
  for (const queue of [false, true]) {
    const x = setup(queue ? { queue: true } : { waitExecute: true });
    await review(x);
    const attempt = execute(x);
    await flush();
    x.mounted.props.active = false;
    await flush();
    x.resolve();
    await attempt;
    assert.ok(!text(x).includes(x.credential.token));
    if (queue) assert.equal(x.recoveries.length, 0);
    else assert.ok(x.recoveries.some((r) => r?.pending));
    x.mounted.app.unmount();
  }
});
test("copy failure is explicit and retains local secret; logout/context clears it", async () => {
  const x = setup({ copyFail: true });
  await review(x);
  await execute(x);
  await click(x.host.id("mcp-copy"));
  assert.ok(text(x).includes(mcpMessages.en.copyFailed));
  assert.ok(text(x).includes(x.credential.token));
  x.mounted.props.context = {
    ...x.mounted.props.context,
    session: "c".repeat(64),
  };
  await flush();
  assert.ok(!text(x).includes(x.credential.token));
  x.mounted.app.unmount();
});
test("viewer and unavailable deployment cannot create; all six locales render safe scope", async () => {
  for (const locale of Object.keys(mcpMessages)) {
    const x = setup({ owner: false });
    x.mounted.props.locale = locale;
    await flush();
    assert.ok(
      text(x).includes(mcpMessages[locale as keyof typeof mcpMessages].owner),
    );
    assert.equal(x.calls.length, 0);
    assert.ok(
      !text(x).includes(
        mcpMessages[locale as keyof typeof mcpMessages].unavailable,
      ),
    );
    assert.ok(
      !text(x).includes(
        mcpMessages[locale as keyof typeof mcpMessages].inventoryFailed,
      ),
    );
    assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-preview"));
    x.mounted.app.unmount();
  }
  for (const failure of [false, true]) {
    const x = setup(failure ? { listFailure: true } : { available: false });
    await flush();
    assert.equal(text(x).includes(mcpMessages.en.unavailable), !failure);
    assert.equal(text(x).includes(mcpMessages.en.inventoryFailed), failure);
    assert.ok(!text(x).includes(mcpMessages.en.owner));
    assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-preview"));
    assert.deepEqual(
      x.calls.map((c) => c.action),
      ["list"],
    );
    x.mounted.app.unmount();
  }
});

test("unknown mint permits exact explicit reduction while keeping delivery history unconfirmed", async () => {
  const x = setup({ lose: true });
  await review(x);
  await execute(x);
  await click(x.host.id("mcp-refresh"));
  await click(x.host.id("mcp-revoke-" + grant));
  const before = x.calls.length;
  await execute(x);
  assert.deepEqual(
    x.calls.slice(before).map((entry) => entry.action),
    ["list", "revoke", "list"],
  );
  const recovery = x.recoveries.at(-1);
  assert.equal(recovery.pending, null);
  assert.equal(recovery.reduction, null);
  assert.equal(recovery.history.length, 1);
  assert.equal(recovery.history[0].operation, "mcp.grant.create");
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  assert.equal(x.calls.filter((c) => c.action === "revoke").length, 1);
  assert.ok(text(x).includes(mcpMessages.en.unconfirmed));
  x.mounted.app.unmount();
});
test("missing receipt/list is not risk proof; fresh process generation permits explicit acknowledgement, not historical success", async () => {
  const x = setup({ lose: true, missing: true });
  await review(x);
  await execute(x);
  await click(x.host.id("mcp-check"));
  assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-end-tracking"));
  x.setPID("e".repeat(48));
  await click(x.host.id("mcp-refresh"));
  await click(x.host.id("mcp-end-tracking"));
  assert.equal(x.recoveries.at(-1).history.length, 1);
  assert.equal(x.recoveries.at(-1).pending, null);
  assert.ok(text(x).includes(mcpMessages.en.unconfirmed));
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  x.mounted.app.unmount();
});

test("invalid native TTL focuses the field and prevents preview", async () => {
  const x = setup();
  await flush();
  const check = x.host
    .nodes()
    .find((n) => n.type === "input" && n.props.type === "checkbox")!;
  await check.props.onChange({ target: { checked: true } });
  await set(x.host.id("mcp-ttl"), "0");
  const form = x.host.nodes().find((n) => n.type === "form")!;
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(x.calls.filter((c) => c.action === "preview").length, 0);
  assert.equal(x.host.focused, "mcp-ttl");
  x.mounted.app.unmount();
});

test("failed refresh invalidates the unsubmitted review and forces fresh review", async () => {
  const x = setup();
  await review(x);
  const original = x.mounted.props.request;
  x.mounted.props.request = async (...args: any[]) => {
    if (args[0] === "list") throw Error("offline");
    return original(...args);
  };
  await click(x.host.id("mcp-refresh"));
  assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-review"));
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
  x.mounted.app.unmount();
});
test("local risk history cap explains why mint is paused in all six locales and preserves records", async () => {
  const plan = {
    id,
    operation: "mcp.grant.create",
    configVersion: 4,
    names: ["alpha"],
    ttlSeconds: 300,
    audience: "http://127.0.0.1:16666/api/mcp/read",
    expires: "2099-01-01T00:00:00Z",
    grantExpires: expiry,
  };
  const history = Array.from({ length: 63 }, (_, i) => ({
    operation: "mcp.grant.create",
    plan: { ...plan, id: i.toString(16).padStart(48, "0") },
    key: "k".repeat(32),
    processId: pid,
  }));
  const x = setup({ recovery: { pending: null, reduction: null, history } });
  await flush();
  for (const locale of ["zh-Hans", "zh-Hant", "lzh-Hant", "en", "fr", "eo"]) {
    x.mounted.props.locale = locale;
    await flush();
    assert.ok(x.host.id("mcp-history-limit"));
    assert.equal(
      x.host.nodes().find((n) => n.type === "fieldset")!.props.disabled,
      true,
    );
  }
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
  x.mounted.app.unmount();
});

test("credential copy and clear safely restore disappearing owned focus", async () => {
  for (const id of ["mcp-copy", "mcp-clear"]) {
    const x = setup();
    await review(x);
    await execute(x);
    x.host.id(id).focus();
    await click(x.host.id(id));
    assert.equal(x.host.focused, "mcp-heading");
    x.mounted.app.unmount();
  }
});
test("credential copy never steals newer foreign focus", async () => {
  const x = setup({ copyWait: true });
  await review(x);
  await execute(x);
  x.host.id("mcp-copy").focus();
  const copying = click(x.host.id("mcp-copy"));
  await flush();
  x.host.id("mcp-refresh").focus();
  x.resolve();
  await copying;
  assert.equal(x.host.focused, "mcp-refresh");
  x.mounted.app.unmount();
});

test("recovered grant receipt displays uniquely bound public audit and revoke replaces it, without reissue", async () => {
  const x = setup({ lose: true });
  const visible = () =>
    x.host.nodes().some((n) => n.props.id === "mcp-confirmed-audit");
  await review(x);
  await execute(x);
  const create = {
    id: x.receipt.id,
    planId: x.plan.id,
    operation: x.receipt.operation,
    status: "succeeded",
    actor: "actor-" + "9".repeat(24),
    version: 4,
    at: "2026-11-18T00:00:00Z",
    digest: "3".repeat(64),
    mcpGrant: {
      grantId: grant,
      names: ["alpha"],
      expires: expiry,
      configVersion: 4,
    },
  };
  x.mounted.props.state = { ...x.mounted.props.state, jobs: [create] };
  await flush();
  assert.equal(
    visible(),
    false,
    "matching state alone is not the original receipt",
  );
  await click(x.host.id("mcp-check"));
  await flush();
  assert.equal(visible(), true);
  assert.ok(text(x).includes(create.id));
  assert.ok(!text(x).includes(x.credential.token));
  for (const jobs of [
    [{ ...create, mcpGrant: { ...create.mcpGrant, names: ["beta"] } }],
    [create, create],
    [{ ...create, status: "unknown", code: "interrupted" }],
  ]) {
    x.mounted.props.state = { ...x.mounted.props.state, jobs };
    await flush();
    assert.equal(visible(), false);
  }
  x.mounted.props.state = { ...x.mounted.props.state, jobs: [create] };
  await click(x.host.id("mcp-refresh"));
  await click(x.host.id("mcp-revoke-" + grant));
  await execute(x);
  await flush();
  assert.equal(visible(), false, "create audit is not the revoke receipt");
  const revoke = {
    ...create,
    id: "e".repeat(48),
    planId: "",
    operation: "mcp.grant.revoke",
  };
  x.mounted.props.state = { ...x.mounted.props.state, jobs: [create, revoke] };
  await flush();
  assert.ok(text(x).includes(revoke.id));
  assert.ok(!text(x).includes(create.id));
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  assert.equal(x.calls.filter((c) => c.action === "revoke").length, 1);
  x.mounted.props.context = { ...x.mounted.props.context, identityVersion: 2 };
  await flush();
  assert.equal(visible(), false);
  x.mounted.app.unmount();
});

test("confirmed revoke rejects stale process, terminal grant, or unreadable inventory without dispatch", async (t) => {
  for (const reason of [
    "process",
    "expired",
    "metadata",
    "unreadable",
  ] as const) {
    await t.test(reason, async (t) => {
      const item = {
        id: grant,
        planId: id,
        names: ["alpha"],
        expires: expiry,
        configVersion: 4,
        status: "active",
      };
      const opts = { items: [item], listFailure: false };
      const x = setup(opts);
      t.after(() => x.mounted.app.unmount());
      await flush();
      await click(x.host.id("mcp-revoke-" + grant));
      if (reason === "process") x.setPID("9".repeat(48));
      if (reason === "expired") x.setItems([{ ...item, status: "expired" }]);
      if (reason === "metadata") x.setItems([{ ...item, names: ["beta"] }]);
      if (reason === "unreadable") opts.listFailure = true;
      const before = x.calls.length;
      await execute(x);
      assert.deepEqual(
        x.calls.slice(before).map((entry) => entry.action),
        ["list"],
      );
      assert.equal(
        x.host.nodes().some((n) => n.props.id === "mcp-review"),
        false,
      );
      assert.equal(
        x.recoveries.some((v) => v?.pending || v?.reduction),
        false,
      );
      if (reason === "expired")
        assert.equal(x.host.id("mcp-revoke-" + grant).props.disabled, true);
    });
  }
});

test("cancelling a native preview retires its confirmation even when cancellation acknowledgement is lost", async (t) => {
  const x = setup({ cancelFailure: true });
  t.after(() => x.mounted.app.unmount());
  await review(x);
  const buttons = x.host
    .id("mcp-review")
    .children.flatMap((n) => n.children)
    .filter((n) => n.type === "button");
  const cancel = buttons.find((n) => n.text?.includes("Cancel"));
  const oldExecute = buttons.find((n) => n.props.class === "primary");
  assert.ok(cancel && oldExecute);
  await click(cancel);
  assert.ok(
    !x.host.nodes().some((n) => n.props.id === "mcp-review"),
    "a lost cancellation acknowledgement must not restore confirmation",
  );
  assert.ok(text(x).includes(mcpMessages.en.failed));
  await click(oldExecute);
  assert.deepEqual(
    x.calls
      .filter((c) => c.action === "cancel")
      .map((c) => JSON.stringify(c.body)),
    [JSON.stringify({ planId: x.plan.id })],
  );
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
  assert.ok(!x.recoveries.some((record) => record?.pending));
  assert.ok(!text(x).includes(x.credential.token));
  const form = x.host.nodes().find((n) => n.type === "form");
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(x.calls.filter((c) => c.action === "preview").length, 2);
  assert.ok(x.host.id("mcp-review"));
});

test("a disappeared native grant preview is a known refusal of this mint, not a lost receipt", async (t) => {
  const x = setup({ planMissing: true });
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  assert.ok(text(x).includes(mcpMessages.en.failed));
  assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-check"));
  assert.equal(x.recoveries.at(-1), null);
  assert.ok(!text(x).includes(x.credential.token));
  const form = x.host.nodes().find((n) => n.type === "form");
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(x.calls.filter((c) => c.action === "preview").length, 2);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  assert.equal(x.calls.filter((c) => c.action === "receipt").length, 0);
});

test("a management lock prevents a delayed native mint receipt from re-exposing its credential", async (t) => {
  for (const releaseFirst of [false, true]) {
    await t.test(releaseFirst ? "lock cleared" : "still locked", async (t) => {
      const x = setup({ waitExecute: true });
      t.after(() => x.mounted.app.unmount());
      await review(x);
      const attempt = execute(x);
      await flush();
      assert.ok(x.recoveries.at(-1)?.pending);
      x.mounted.props.blocked = true;
      await flush();
      if (releaseFirst) {
        x.mounted.props.blocked = false;
        await flush();
      }
      x.resolve();
      await attempt;
      await flush();
      x.mounted.props.blocked = false;
      await flush();
      assert.ok(!text(x).includes(x.credential.token));
      assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-credential"));
      assert.ok(text(x).includes(mcpMessages.en.noCredential));
      assert.equal(x.recoveries.at(-1), null);
      assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
      assert.equal(x.calls.filter((c) => c.action === "receipt").length, 0);
    });
  }
});

test("native mint review displays exact requested lifetime and separate server-bounded expiry before signing", async (t) => {
  const x = setup();
  t.after(() => x.mounted.app.unmount());
  await review(x);
  const section = x.host.id("mcp-review");
  const labels = x.host
    .nodes()
    .filter((n) => n.type === "dt" && section.contains(n))
    .map((n) => n.text);
  assert.ok(labels.includes("Requested access lifetime (seconds)"));
  assert.ok(
    x.host
      .nodes()
      .some(
        (n) =>
          section.contains(n) &&
          n.type === "dd" &&
          n.text === String(x.plan.ttlSeconds),
      ),
  );
  assert.ok(
    x.host
      .nodes()
      .some(
        (n) =>
          section.contains(n) &&
          n.type === "time" &&
          n.props.datetime === x.plan.grantExpires,
      ),
  );
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 0);
});

test("confirmed native mint and revoke refresh grant metadata without recovering or reissuing a credential", async (t) => {
  const x = setup();
  t.after(() => x.mounted.app.unmount());
  await review(x);
  const actions = () => x.calls.map((c) => c.action);
  await execute(x);
  assert.deepEqual(actions(), ["list", "preview", "list", "execute", "list"]);
  assert.ok(text(x).includes(x.credential.token));
  const revoke = () => x.host.id("mcp-revoke-" + grant);
  assert.equal(revoke().props.disabled, false);
  await click(x.host.id("mcp-clear"));
  assert.equal(text(x).includes(x.credential.token), false);
  assert.equal(revoke().props.disabled, false);
  assert.equal(actions().at(-1), "list");

  await click(revoke());
  await execute(x);
  assert.deepEqual(actions(), [
    "list",
    "preview",
    "list",
    "execute",
    "list",
    "list",
    "revoke",
    "list",
  ]);
  assert.equal(text(x).includes(x.credential.token), false);
  assert.equal(revoke().props.disabled, true);
  assert.ok(text(x).includes(mcpMessages.en.revoked));
});

test("failed metadata refresh does not turn a confirmed grant into an unknown operation", async (t) => {
  const options = { failAfterExecute: true };
  const x = setup(options);
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  assert.ok(text(x).includes(mcpMessages.en.inventoryFailed));
  assert.ok(!text(x).includes(mcpMessages.en.failed));
  assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-unknown"));
  assert.ok(text(x).includes(x.credential.token));
  assert.equal(x.recoveries.at(-1), null);
  await click(x.host.id("mcp-clear"));
  assert.ok(!text(x).includes(x.credential.token));
  options.failAfterExecute = false;
  await click(x.host.id("mcp-refresh"));
  assert.ok(!text(x).includes(mcpMessages.en.inventoryFailed));
  assert.ok(!text(x).includes(x.credential.token));
  assert.equal(x.host.id("mcp-revoke-" + grant).props.disabled, false);
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list", "preview", "list", "execute", "list", "list"],
  );
});

test("a native mint preview arriving across a management lock does not regain confirmation authority", async (t) => {
  for (const unlockBeforeResponse of [false, true]) {
    await t.test(
      unlockBeforeResponse ? "unlocked before return" : "still locked",
      async (t) => {
        const x = setup({ waitPreview: true });
        t.after(() => x.mounted.app.unmount());
        await flush();
        const choice = x.host
          .nodes()
          .find((n) => n.type === "input" && n.props.type === "checkbox");
        assert.ok(choice);
        await choice.props.onChange({ target: { checked: true } });
        await flush();
        const form = x.host.nodes().find((n) => n.type === "form");
        assert.ok(form);
        const flight = form.props.onSubmit({ preventDefault() {} });
        await flush();
        assert.deepEqual(
          x.calls.map((c) => c.action),
          ["list", "preview"],
        );
        x.mounted.props.blocked = true;
        await flush();
        if (unlockBeforeResponse) {
          x.mounted.props.blocked = false;
          await flush();
        }
        x.resolve();
        await flight;
        x.mounted.props.blocked = false;
        await flush();
        assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-review"));
        assert.deepEqual(
          x.calls.map((c) => c.action),
          ["list", "preview", "cancel"],
        );
        assert.equal(x.calls.at(-1)?.body.planId, x.plan.id);
        assert.ok(!text(x).includes(x.credential.token));
        assert.ok(!x.recoveries.some(Boolean));
        assert.ok(x.host.id("mcp-preview"));
      },
    );
  }
});

test("a mint receipt cannot resolve uncertainty against a conflicting grant already observed in the same process", async (t) => {
  const options = { lose: true, receiptGrantId: "9".repeat(48) };
  const x = setup(options);
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  await click(x.host.id("mcp-refresh"));
  assert.ok(x.host.id("mcp-revoke-" + grant));
  const start = x.calls.length;
  await click(x.host.id("mcp-check"));
  assert.deepEqual(
    x.calls.slice(start).map((c) => c.action),
    ["receipt"],
  );
  assert.ok(x.host.id("mcp-check"));
  assert.ok(text(x).includes(mcpMessages.en.failed));
  assert.ok(!text(x).includes(mcpMessages.en.noCredential));
  assert.ok(!text(x).includes(x.credential.token));
  assert.equal(x.recoveries.at(-1)?.pending?.plan.id, x.plan.id);

  const exact = {
    id: grant,
    planId: x.plan.id,
    names: ["alpha"],
    expires: expiry,
    configVersion: 4,
    status: "active",
  };
  options.receiptGrantId = grant;
  x.setItems([{ ...exact, names: ["beta"] }]);
  await click(x.host.id("mcp-refresh"));
  await click(x.host.id("mcp-check"));
  assert.ok(x.host.id("mcp-check"));
  assert.equal(x.recoveries.at(-1)?.pending?.plan.id, x.plan.id);
  assert.ok(!text(x).includes(mcpMessages.en.noCredential));
  x.setItems([exact]);
  await click(x.host.id("mcp-refresh"));
  await click(x.host.id("mcp-check"));
  assert.deepEqual(
    x.calls.slice(start).map((c) => c.action),
    ["receipt", "list", "receipt", "list", "receipt", "list"],
  );
  assert.ok(text(x).includes(mcpMessages.en.noCredential));
  assert.equal(x.recoveries.at(-1), null);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
  assert.ok(!text(x).includes(x.credential.token));
});

test("one-time connector setup shows the exact grant beside the unmodified credential file payload", async (t) => {
  const x = setup();
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  const scope = x.host
    .nodes()
    .find((n) => n.props.id === "mcp-credential-scope");
  assert.ok(scope, "one-time connector setup has no attached grant scope");
  assert.ok(x.host.id("mcp-secret").contains(scope));
  const within = x.host.nodes().filter((n) => scope.contains(n));
  assert.ok(within.some((n) => n.type === "code" && n.text === grant));
  assert.ok(within.some((n) => n.type === "dd" && n.text === "alpha"));
  assert.ok(
    within.some((n) => n.type === "time" && n.props.datetime === expiry),
  );
  assert.ok(!within.some((n) => n.text?.includes(x.credential.token)));
  const calls = [...x.calls];
  await click(x.host.id("mcp-copy"));
  assert.deepEqual(x.copied, [JSON.stringify(x.credential)]);
  assert.deepEqual(x.calls, calls);
  assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-credential-scope"));
  assert.ok(!text(x).includes(x.credential.token));
});

test("a definitely refused selective revoke retires the stale list without claiming success or touching its sibling", async (t) => {
  for (const code of [
    "mcp_grant_missing",
    "idempotency_conflict",
    "mcp_expired",
    "mcp_invalidated",
  ]) {
    await t.test(code, async (t) => {
      const alpha = {
        id: grant,
        planId: id,
        names: ["alpha"],
        expires: expiry,
        configVersion: 4,
        status: "active",
      };
      const beta = {
        ...alpha,
        id: "7".repeat(48),
        planId: "6".repeat(48),
        names: ["beta"],
      };
      const x = setup({ revokeError: code, items: [alpha, beta] });
      t.after(() => x.mounted.app.unmount());
      await flush();
      await click(x.host.id("mcp-revoke-" + alpha.id));
      await execute(x);
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list", "list", "revoke"],
      );
      assert.equal(x.calls.at(-1)?.body.grantId, alpha.id);
      assert.equal(x.recoveries.at(-1), null);
      assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-unknown"));
      assert.ok(!text(x).includes(mcpMessages.en.confirmed));
      assert.ok(text(x).includes(mcpMessages.en.notCurrent));
      assert.ok(
        !x.host.nodes().some((n) => n.props.id === "mcp-revoke-" + alpha.id),
      );

      await click(x.host.id("mcp-refresh"));
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list", "list", "revoke", "list"],
      );
      assert.equal(x.host.id("mcp-revoke-" + beta.id).props.disabled, false);
      assert.ok(!text(x).includes(mcpMessages.en.notCurrent));
      assert.ok(!text(x).includes(x.credential.token));
    });
  }
});

test("an uncertain selective revoke is still tracked under the original grant without retry", async (t) => {
  const alpha = {
    id: grant,
    planId: id,
    names: ["alpha"],
    expires: expiry,
    configVersion: 4,
    status: "active",
  };
  const x = setup({ revokeError: "outcome_unknown", items: [alpha] });
  t.after(() => x.mounted.app.unmount());
  await flush();
  await click(x.host.id("mcp-revoke-" + alpha.id));
  await execute(x);
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list", "list", "revoke"],
  );
  assert.equal(x.recoveries.at(-1)?.pending?.grant.id, alpha.id);
  assert.ok(x.host.id("mcp-check"));
  assert.ok(!text(x).includes(mcpMessages.en.confirmed));
  assert.ok(!text(x).includes(mcpMessages.en.notCurrent));
});

test("native connector inventory shows only the current server process observation without opening a grant", async (t) => {
  const options = { listFailure: false };
  const x = setup(options);
  t.after(() => x.mounted.app.unmount());
  await flush();
  const id = "mcp-inventory-observation";
  const find = () => x.host.nodes().find((n) => n.props.id === id);
  const observation = find();
  assert.ok(
    observation,
    "the owner has no process provenance for this inventory",
  );
  const fields = () => x.host.nodes().filter((n) => find()?.contains(n));
  assert.ok(fields().some((n) => n.type === "code" && n.text === pid));
  assert.ok(
    fields().some(
      (n) => n.type === "time" && n.props.datetime === "2026-11-18T00:00:00Z",
    ),
  );
  assert.ok(fields().some((n) => n.type === "dd" && n.text === "4"));

  const restarted = "7".repeat(48);
  x.setPID(restarted);
  await click(x.host.id("mcp-refresh"));
  assert.ok(fields().some((n) => n.type === "code" && n.text === restarted));
  assert.ok(!fields().some((n) => n.text === pid));

  options.listFailure = true;
  await click(x.host.id("mcp-refresh"));
  assert.equal(find(), undefined);
  assert.ok(text(x).includes(mcpMessages.en.inventoryFailed));
  assert.ok(!text(x).includes(x.credential.token));
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list", "list", "list"],
  );
});

test("read-only inventory clears a delivered connector credential only when exact access has ended", async (t) => {
  for (const evidence of ["revoked", "process-replaced", "missing"] as const) {
    await t.test(evidence, async (t) => {
      const x = setup();
      t.after(() => x.mounted.app.unmount());
      await review(x);
      await execute(x);
      assert.ok(x.host.id("mcp-secret"));
      if (evidence === "revoked") {
        x.setItems([
          {
            id: grant,
            planId: x.plan.id,
            names: ["alpha"],
            expires: expiry,
            configVersion: 4,
            status: "revoked",
          },
        ]);
      } else {
        x.setItems([]);
        if (evidence === "process-replaced") x.setPID("7".repeat(48));
      }
      await click(x.host.id("mcp-refresh"));
      const secret = x.host.nodes().some((n) => n.props.id === "mcp-secret");
      assert.equal(secret, evidence === "missing");
      assert.equal(
        text(x).includes(x.credential.token),
        evidence === "missing",
      );
      assert.equal(
        text(x).includes(mcpMessages.en.credentialRetired),
        evidence !== "missing",
      );
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list", "preview", "list", "execute", "list", "list"],
      );
      assert.equal(x.recoveries.at(-1), null);
    });
  }
});

test("confirmed native mint rejects an old process, config, or unreadable inventory before dispatch", async (t) => {
  for (const drift of ["process", "config", "unreadable"] as const) {
    await t.test(drift, async (t) => {
      const opts = { inventoryVersion: 4, listFailure: false };
      const x = setup(opts);
      t.after(() => x.mounted.app.unmount());
      await review(x);
      if (drift === "process") x.setPID("9".repeat(48));
      if (drift === "config") opts.inventoryVersion = 5;
      if (drift === "unreadable") opts.listFailure = true;
      const before = x.calls.length;
      await execute(x);
      assert.deepEqual(
        x.calls.slice(before).map((c) => c.action),
        ["list"],
      );
      assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-review"));
      assert.ok(!text(x).includes(x.credential.token));
      assert.equal(
        x.recoveries.some((r) => r?.pending),
        false,
      );
    });
  }
});

test("a briefly locked queued native mint cannot dispatch the retired review", async (t) => {
  const x = setup({ queue: true });
  t.after(() => x.mounted.app.unmount());
  await review(x);
  const attempt = execute(x);
  await flush();
  x.mounted.props.blocked = true;
  await flush();
  x.mounted.props.blocked = false;
  await flush();
  x.resolve();
  await attempt;
  await flush();
  assert.equal(
    x.recoveries.some((r) => r?.pending),
    false,
  );
  assert.ok(!text(x).includes(x.credential.token));
});

test("one-time connector credential retires on its observed lifetime without another request", async (t) => {
  let now = 0;
  const timers = new Map<number, () => void>();
  let next = 0;
  const x = setup({
    failAfterExecute: true,
    observedAt: "2098-12-31T23:59:59.997Z",
    globals: {
      performance: { now: () => now },
      setTimeout: (fn: () => void) => {
        timers.set(++next, fn);
        return next;
      },
      clearTimeout: (id: number) => timers.delete(id),
    },
  });
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  assert.ok(x.host.id("mcp-secret"));
  const calls = x.calls.length;
  now = 127;
  for (const timer of [...timers.values()]) timer();
  await flush();
  assert.ok(!text(x).includes(x.credential.token));
  assert.ok(text(x).includes(mcpMessages.en.credentialRetired));
  assert.equal(x.calls.length, calls);
  assert.equal(x.copied.length, 0);
  assert.equal(x.recoveries.at(-1), null);
});

test("copy cannot hand off a locally expired credential when browser timers are throttled", async (t) => {
  let wall = 0;
  class SleepClock extends Date {
    static now() {
      return wall;
    }
  }
  const x = setup({
    failAfterExecute: true,
    observedAt: "2098-12-31T23:59:59.997Z",
    globals: {
      performance: { now: () => 0 },
      Date: SleepClock,
      setTimeout: () => 1,
      clearTimeout: () => {},
    },
  });
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  assert.ok(x.host.id("mcp-secret"));
  wall = 127;
  await click(x.host.id("mcp-copy"));
  assert.ok(!text(x).includes(x.credential.token));
  assert.ok(text(x).includes(mcpMessages.en.credentialRetired));
  assert.equal(x.copied.length, 0);
  assert.equal(x.calls.filter((c) => c.action === "execute").length, 1);
});

test("new configuration requires choosing the connector scope again even when service names match", async (t) => {
  const opts = { inventoryVersion: 4 };
  const x = setup(opts);
  t.after(() => x.mounted.app.unmount());
  const choice = () =>
    x.host
      .nodes()
      .find((n) => n.type === "input" && n.props.type === "checkbox")!;
  await flush();
  await choice().props.onChange({ target: { checked: true } });
  await flush();
  assert.equal(choice().props.checked, true);

  // The same service label now names a different configuration.
  opts.inventoryVersion = 5;
  x.mounted.props.context = { ...x.mounted.props.context, configVersion: 5 };
  await flush();
  const form = x.host.nodes().find((n) => n.type === "form")!;
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(
    x.calls.some((c) => c.action === "preview"),
    false,
  );
  assert.equal(choice().props.checked, false);
});

test("confirmed null credential distinguishes an exact ended grant without a revoke detour", async (t) => {
  const x = setup({ nullCredential: true, issuedStatus: "expired" });
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  const ended =
    "The receipt is confirmed and the server shows that this grant has ended. No credential is available or will be reissued. If you still need access, start a new review.";
  assert.ok(text(x).includes(ended));
  assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-secret"));
  assert.ok(!text(x).includes(x.credential.token));
  assert.equal(x.recoveries.at(-1), null);
  const row = {
    id: grant,
    planId: x.plan.id,
    names: ["alpha"],
    expires: expiry,
    configVersion: 4,
    status: "expired",
  };
  for (const evidence of ["active", "wrong-scope", "changed-process"]) {
    x.setItems([
      evidence === "active"
        ? { ...row, status: "active" }
        : evidence === "wrong-scope"
          ? { ...row, names: ["beta"] }
          : row,
    ]);
    if (evidence === "changed-process") x.setPID("7".repeat(48));
    await click(x.host.id("mcp-refresh"));
    assert.ok(text(x).includes(mcpMessages.en.noCredential), evidence);
    assert.ok(!text(x).includes(ended), evidence);
  }
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list", "preview", "list", "execute", "list", "list", "list", "list"],
  );
});

test("mounted inventory dates the active observation and refresh shows revoked status without mutation", async () => {
  const observedAt = "2026-11-18T00:00:00Z";
  const active = {
    id: grant,
    planId: id,
    names: ["alpha"],
    expires: expiry,
    configVersion: 4,
    status: "active",
  };
  for (const locale of Object.keys(
    mcpMessages,
  ) as (keyof typeof mcpMessages)[]) {
    const x = setup({ locale, observedAt, items: [active] });
    try {
      await flush();
      const button = x.host.id("mcp-revoke-" + grant);
      const status = button.parent!.parent!.children[1];
      const rendered = status.children.map((n) => n.text ?? "").join("");
      assert.ok(rendered.includes(mcpMessages[locale].activeAtObservation));
      assert.notEqual(rendered.trim(), mcpMessages[locale].active);
      assert.equal(
        status.children.find((n) => n.type === "small")?.children[0]?.props
          .datetime,
        observedAt,
      );
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list"],
      );
      x.setItems([{ ...active, status: "revoked" }]);
      await click(x.host.id("mcp-refresh"));
      await flush();
      const revoked = x.host.id("mcp-revoke-" + grant);
      assert.ok(revoked.props.disabled);
      const ended = revoked.parent!.parent!.children[1];
      assert.equal(
        (ended.text ?? ended.children.map((n) => n.text ?? "").join("")).trim(),
        mcpMessages[locale].revoked,
      );
      assert.ok(!ended.children.some((n) => n.type === "small"));
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list", "list"],
      );
    } finally {
      x.mounted.app.unmount();
    }
  }
});

test("an unconfirmed same-grant revoke does not destroy its one-time credential", async (t) => {
  const x = setup();
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  const earlierCopy = x.host.id("mcp-copy");
  const before = x.calls.length;
  await click(x.host.id("mcp-revoke-" + grant));
  assert.ok(!x.host.nodes().some((n) => n.props.id === "mcp-secret"));
  await click(earlierCopy);
  assert.equal(x.copied.length, 0, "hidden credentials cannot be copied");
  const cancel = x.host
    .nodes()
    .find((n) => n.type === "button" && n.text?.includes("Cancel"));
  assert.ok(cancel);
  await click(cancel);
  assert.ok(
    x.host.nodes().some((n) => n.props.id === "mcp-secret"),
    "an unsent revoke must preserve the original usable credential",
  );
  await click(x.host.id("mcp-copy"));
  assert.equal(x.copied.length, 1);
  assert.equal(
    x.calls.length,
    before,
    "review, cancel and copying are all local here",
  );
});

for (const ending of [
  "confirmed",
  "lost",
  "expired",
  "identity",
  "replacement",
]) {
  test(
    "withheld credential observes the original revoke and authority: " + ending,
    async (t) => {
      let wall = 0;
      class ReviewClock extends Date {
        static now() {
          return wall;
        }
      }
      const x = setup({
        observedAt: "2098-12-31T23:59:59.997Z",
        revokeError: ending === "lost" ? "connection_unknown" : undefined,
        globals: {
          performance: { now: () => 0 },
          Date: ReviewClock,
          setTimeout: () => 1,
          clearTimeout: () => {},
        },
      });
      t.after(() => x.mounted.app.unmount());
      await review(x);
      await execute(x);
      const oldCopy = x.host.id("mcp-copy");
      if (ending === "replacement") {
        const a = {
          id: grant,
          planId: id,
          names: ["alpha"],
          expires: expiry,
          configVersion: 4,
          status: "active",
        };
        const b = {
          ...a,
          id: "7".repeat(48),
          planId: "6".repeat(48),
          names: ["beta"],
        };
        x.setItems([a, b]);
        await click(x.host.id("mcp-refresh"));
      }
      await click(x.host.id("mcp-revoke-" + grant));
      const reviewNode = x.host.id("mcp-review");
      const cancel = x.host
        .nodes()
        .find(
          (n) =>
            reviewNode.contains(n) &&
            n.type === "button" &&
            n.text?.includes("Cancel"),
        );
      const oldConfirm = x.host
        .nodes()
        .find(
          (n) =>
            reviewNode.contains(n) &&
            n.type === "button" &&
            n.props.class === "danger",
        );
      assert.ok(cancel && oldConfirm);
      assert.ok(
        !text(x).includes(x.credential.token),
        "the same-grant review withholds the credential",
      );
      const before = x.calls.length;
      if (ending === "confirmed" || ending === "lost") {
        await click(oldConfirm);
        const observed = x.calls.slice(before).map((entry) => entry.action);
        assert.deepEqual(
          observed,
          ending === "lost" ? ["list", "revoke"] : ["list", "revoke", "list"],
        );
        assert.equal(
          x.recoveries.at(-1)?.pending?.grant.id,
          ending === "lost" ? grant : undefined,
        );
      } else if (ending === "expired") {
        wall = 127; // Deliberately do not run the expiry timer before cancelling.
        await click(cancel);
        assert.equal(x.calls.length, before);
      } else if (ending === "identity") {
        x.mounted.props.context = {
          ...x.mounted.props.context,
          identityVersion: 2,
          session: "8".repeat(64),
        };
        await flush();
        await click(cancel);
        await click(oldConfirm);
        assert.ok(
          x.calls.slice(before).every((entry) => entry.action === "list"),
        );
      } else {
        await click(cancel);
        await click(x.host.id("mcp-revoke-" + "7".repeat(48)));
        await click(oldConfirm);
        assert.equal(
          x.calls.length,
          before,
          "a detached confirmation cannot revoke a different current grant",
        );
        assert.ok(text(x).includes("beta"));
        return;
      }
      assert.ok(!text(x).includes(x.credential.token));
      await click(oldCopy);
      assert.equal(x.copied.length, 0);
      assert.ok(!JSON.stringify(x.calls).includes(x.credential.token));
      assert.ok(!JSON.stringify(x.recoveries).includes(x.credential.token));
    },
  );
}

test("a delayed same-grant revoke preflight cannot submit after owner authority is withheld", async (t) => {
  const opts = { waitList: false };
  const x = setup(opts);
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  const oldCopy = x.host.id("mcp-copy");
  await click(x.host.id("mcp-revoke-" + grant));
  opts.waitList = true;
  const before = x.calls.length;
  const attempt = execute(x);
  await flush();
  assert.equal(x.calls.at(-1)?.action, "list");
  assert.ok(!text(x).includes(x.credential.token));
  x.mounted.props.blocked = true;
  await flush();
  x.mounted.props.blocked = false;
  opts.waitList = false;
  x.resolve();
  await attempt;
  await flush();
  assert.deepEqual(
    x.calls.slice(before).map((entry) => entry.action),
    ["list"],
  );
  assert.equal(x.recoveries.at(-1), null);
  assert.ok(!text(x).includes(x.credential.token));
  await click(oldCopy);
  assert.equal(x.copied.length, 0);
});

test("cancelling an unrelated revoke review preserves the current uncollected connector", async (t) => {
  const x = setup();
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  assert.ok(x.host.id("mcp-secret"));
  const alpha = {
    id: grant,
    planId: id,
    names: ["alpha"],
    expires: expiry,
    configVersion: 4,
    status: "active",
  };
  const beta = {
    ...alpha,
    id: "7".repeat(48),
    planId: "6".repeat(48),
    names: ["beta"],
  };
  x.setItems([alpha, beta]);
  await click(x.host.id("mcp-refresh"));
  assert.ok(x.host.id("mcp-secret"));
  const before = x.calls.length;
  await click(x.host.id("mcp-revoke-" + beta.id));
  const cancel = x.host
    .nodes()
    .find((n) => n.type === "button" && n.text?.includes("Cancel"));
  assert.ok(cancel);
  await click(cancel);
  assert.equal(
    x.calls.length,
    before,
    "opening and cancelling a review cannot revoke",
  );
  assert.ok(
    text(x).includes(x.credential.token),
    "the other approved connector is still collectable",
  );
  await click(x.host.id("mcp-copy"));
  assert.equal(x.copied.length, 1);
  assert.equal(
    x.calls.length,
    before,
    "copy is local and never issues a replacement",
  );
});

test("revoke confirmation names the exact grant when its visible scope matches a sibling", async (t) => {
  const first = {
    id: grant,
    planId: id,
    names: ["alpha"],
    expires: expiry,
    configVersion: 4,
    status: "active",
  };
  const second = {
    ...first,
    id: "7".repeat(48),
    planId: "6".repeat(48),
    expires: "2099-01-01T00:00:00.223456789Z",
  };
  const x = setup({ items: [first, second] });
  t.after(() => x.mounted.app.unmount());
  await flush();
  const reviewCodes = () => {
    const dialog = x.host.id("mcp-review");
    return x.host
      .nodes()
      .filter((n) => dialog.contains(n) && n.type === "code");
  };
  await click(x.host.id("mcp-revoke-" + first.id));
  assert.deepEqual(
    reviewCodes().map((n) => n.text),
    [first.id],
  );
  const dialog = x.host.id("mcp-review");
  const cancel = x.host
    .nodes()
    .find(
      (n) =>
        dialog.contains(n) && n.type === "button" && n.text?.includes("Cancel"),
    );
  assert.ok(cancel);
  await click(cancel);
  assert.equal(x.calls.filter((c) => c.action === "revoke").length, 0);
  await click(x.host.id("mcp-revoke-" + second.id));
  assert.deepEqual(
    reviewCodes().map((n) => n.text),
    [second.id],
  );
  await execute(x);
  assert.deepEqual(
    x.calls.filter((c) => c.action === "revoke").map((c) => c.body.grantId),
    [second.id],
  );
});

test("a sibling revoke preflight retires only a superseded uncollected connector, even without a later refresh", async (t) => {
  for (const evidence of [
    "revoked",
    "process-replaced",
    "read-only-restart",
    "config-changed",
    "both-ended",
    "active",
    "unreadable",
  ]) {
    await t.test(evidence, async (t) => {
      const opts = {
        revokeError: "connection_unknown",
        available: true,
        inventoryVersion: 4,
        listFailure: false,
      };
      const x = setup(opts);
      t.after(() => x.mounted.app.unmount());
      await review(x);
      await execute(x);
      const a = {
        id: grant,
        planId: id,
        names: ["alpha"],
        expires: expiry,
        configVersion: 4,
        status: "active",
      };
      const b = {
        ...a,
        id: "7".repeat(48),
        planId: "6".repeat(48),
        names: ["beta"],
      };
      x.setItems([a, b]);
      await click(x.host.id("mcp-refresh"));
      const copy = x.host.id("mcp-copy");
      await click(x.host.id("mcp-revoke-" + b.id));
      const before = x.calls.length;
      if (evidence === "process-replaced" || evidence === "read-only-restart") {
        opts.available = evidence !== "read-only-restart";
        x.setPID("8".repeat(48));
        x.setItems([]);
      } else if (evidence === "config-changed") {
        opts.inventoryVersion++;
        x.setItems([]);
      } else if (evidence === "unreadable") {
        opts.listFailure = true;
      } else if (evidence !== "active") {
        x.setItems([
          { ...a, status: "revoked" },
          evidence === "both-ended" ? { ...b, status: "revoked" } : b,
        ]);
      }
      await execute(x);
      const dispatched = evidence === "revoked" || evidence === "active";
      assert.deepEqual(
        x.calls.slice(before).map((c) => c.action),
        dispatched ? ["list", "revoke"] : ["list"],
      );
      if (dispatched) {
        assert.equal(x.calls.at(-1)?.body.grantId, b.id);
        assert.equal(x.recoveries.at(-1)?.pending?.grant.id, b.id);
        assert.ok(x.host.id("mcp-check"));
      } else assert.equal(x.recoveries.at(-1), null);
      const keep = evidence === "active" || evidence === "unreadable";
      assert.equal(text(x).includes(x.credential.token), keep);
      assert.equal(text(x).includes(mcpMessages.en.credentialRetired), !keep);
      await click(copy);
      assert.deepEqual(x.copied, keep ? [JSON.stringify(x.credential)] : []);
      if (dispatched) {
        await click(x.host.id("mcp-refresh"));
        assert.equal(x.recoveries.at(-1)?.pending?.grant.id, b.id);
        assert.equal(x.calls.at(-1)?.action, "list");
      }
      assert.equal(x.calls.length - before, dispatched ? 3 : 1);
      assert.ok(!JSON.stringify(x.calls).includes(x.credential.token));
      assert.ok(!JSON.stringify(x.recoveries).includes(x.credential.token));
    });
  }
});

test("native MCP inventory shows grant scopes only for the currently loaded owner configuration", async (t) => {
  const opts = { inventoryVersion: 4, listFailure: false };
  const x = setup(opts);
  t.after(() => x.mounted.app.unmount());
  const grantRow = (name: string, version: number) => ({
    id: grant,
    planId: id,
    names: [name],
    expires: expiry,
    configVersion: version,
    status: "active",
  });
  const exists = (id: string) => x.host.nodes().some((n) => n.props.id === id);
  x.setItems([grantRow("locally-confirmed-scope", 4)]);
  const read = () => click(x.host.id("mcp-refresh"));
  await flush();
  await read();
  assert.ok(text(x).includes("locally-confirmed-scope"));
  assert.ok(exists("mcp-inventory-observation"));
  for (const version of [3, 5]) {
    opts.inventoryVersion = version;
    x.setItems([grantRow("other-revision-scope", version)]);
    await read();
    assert.ok(
      !text(x).includes("other-revision-scope"),
      "neither older nor newer unconfirmed scope belongs to this inventory",
    );
    assert.ok(!exists("mcp-inventory-observation"));
    assert.ok(!exists("mcp-revoke-" + grant));
    assert.ok(text(x).includes(mcpMessages.en.notCurrent));
  }
  opts.inventoryVersion = 4;
  opts.listFailure = true;
  await read();
  assert.ok(text(x).includes(mcpMessages.en.inventoryFailed));
  assert.ok(!exists("mcp-revoke-" + grant));
  opts.listFailure = false;
  x.setItems([grantRow("fresh-current-scope", 4)]);
  await read();
  assert.ok(text(x).includes("fresh-current-scope"));
  assert.ok(exists("mcp-inventory-observation"));
  // Root can change the live login before updated props arrive at this tab.
  x.mounted.props.current = () => ({
    ...x.mounted.props.context,
    session: "2".repeat(64),
  });
  await flush();
  assert.ok(!text(x).includes("fresh-current-scope"));
  assert.ok(!exists("mcp-inventory-observation"));
  assert.ok(!exists("mcp-revoke-" + grant));
  assert.ok(x.calls.every((c) => c.action === "list"));
});

test("a mismatched native MCP snapshot and a stale end-tracking click cannot discard an unresolved grant", async (t) => {
  const opts = { lose: true, inventoryVersion: 4 };
  const x = setup(opts);
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  const end = () =>
    x.host.nodes().find((n) => n.props.id === "mcp-end-tracking");
  assert.ok(!end());
  x.setPID("9".repeat(48));
  x.setItems([]);
  await click(x.host.id("mcp-refresh"));
  const approved = end();
  assert.ok(
    approved,
    "matching configuration may show a read-only process-change acknowledgement",
  );
  const previous = x.recoveries.length;
  opts.inventoryVersion = 3;
  x.setPID("7".repeat(48));
  await click(x.host.id("mcp-refresh"));
  assert.ok(
    !end(),
    "different process in a stale revision is not accepted for recovery",
  );
  await approved.props.onClick();
  await flush();
  assert.equal(x.recoveries.length, previous);
  assert.ok(x.recoveries.at(-1).pending);
  assert.ok(x.host.id("mcp-check"));
  opts.inventoryVersion = 4;
  x.setPID("9".repeat(48));
  await click(x.host.id("mcp-refresh"));
  await click(end()!);
  assert.equal(x.recoveries.at(-1).pending, null);
  assert.equal(x.recoveries.at(-1).history.length, 1);
  assert.deepEqual(
    x.calls.map((c) => c.action),
    ["list", "preview", "list", "execute", "list", "list", "list"],
  );
});

test("returning to a visible page retires an expired native credential without waiting for a paused timer", async (t) => {
  for (const event of ["focus", "pageshow"] as const) {
    await t.test(event, async (t) => {
      let wall = 0;
      class ResumeClock extends Date {
        static now() {
          return wall;
        }
      }
      const lifecycle = new EventTarget();
      const browserWindow = Object.assign(lifecycle, {
        isSecureContext: true,
        location: {
          hostname: "management.test",
          origin: "http://management.test",
        },
        innerWidth: 390,
        innerHeight: 844,
      });
      const x = setup({
        failAfterExecute: true,
        observedAt: "2098-12-31T23:59:59.997Z",
        globals: {
          window: browserWindow,
          Date: ResumeClock,
          performance: { now: () => 0 },
          setTimeout: () => 1,
          clearTimeout: () => {},
        },
      });
      t.after(() => x.mounted.app.unmount());
      await review(x);
      await execute(x);
      assert.ok(x.host.id("mcp-secret"));
      const calls = x.calls.length;
      lifecycle.dispatchEvent(new Event(event));
      await flush();
      assert.ok(text(x).includes(x.credential.token));
      wall = 127;
      // Do not fire a timer or visibilitychange. The visible browser window returns.
      lifecycle.dispatchEvent(new Event(event));
      await flush();
      assert.ok(!text(x).includes(x.credential.token));
      assert.ok(text(x).includes(mcpMessages.en.credentialRetired));
      assert.equal(x.calls.length, calls);
      assert.equal(x.copied.length, 0);
    });
  }
});

test("a retired connector's original copy and clear controls cannot operate on a replacement", async (t) => {
  const second = {
    version: 1,
    endpoint: "http://127.0.0.1:16666/api/mcp/read",
    token: "e".repeat(64),
  };
  const x = setup({ secondCredential: second });
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  const copyOld = x.host.id("mcp-copy").props.onClick;
  const clearOld = x.host.id("mcp-clear").props.onClick;
  await click(x.host.id("mcp-clear"));
  const selection = x.host
    .nodes()
    .find((n) => n.type === "input" && n.props.type === "checkbox");
  assert.ok(selection);
  await selection.props.onChange({ target: { checked: false } });
  await review(x);
  await execute(x);
  assert.ok(text(x).includes(second.token));
  const calls = x.calls.length;
  await copyOld();
  await clearOld();
  await flush();
  assert.deepEqual(x.copied, []);
  assert.ok(text(x).includes(second.token));
  assert.equal(x.calls.length, calls);
  await click(x.host.id("mcp-copy"));
  assert.deepEqual(x.copied, [JSON.stringify(second)]);
});

test("resuming the owner window with unverified authority scrubs without publishing a new owner's notice", async (t) => {
  const lifecycle = new EventTarget();
  let live = true;
  const x = setup({
    globals: { window: lifecycle },
    liveAuthority: () => live,
  });
  t.after(() => x.mounted.app.unmount());
  await review(x);
  await execute(x);
  assert.ok(text(x).includes(x.credential.token));
  const calls = x.calls.length;
  live = false; // Live authority became unavailable before the prop snapshot settles.
  lifecycle.dispatchEvent(new Event("focus"));
  await flush();
  assert.ok(!text(x).includes(x.credential.token));
  assert.ok(!text(x).includes(mcpMessages.en.credentialRetired));
  assert.equal(x.calls.length, calls);
  assert.deepEqual(x.copied, []);
});

test("a terminal native grant can start a new exact-scope review without minting or expanding it", async (t) => {
  const original = {
    id: "7".repeat(48),
    planId: "8".repeat(48),
    configVersion: 4,
    names: ["alpha", "beta"],
    expires: expiry,
    status: "revoked",
  };
  for (const ending of [
    "current",
    "scope-changed",
    "disappeared",
    "new-process",
  ] as const) {
    await t.test(ending, async (t) => {
      const x = setup({ items: [original], planNames: ["alpha", "beta"] });
      t.after(() => x.mounted.app.unmount());
      await flush();
      await click(x.host.id("mcp-review-same-" + original.id));
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list", "preview"],
      );
      assert.deepEqual(JSON.parse(JSON.stringify(x.calls.at(-1)?.body)), {
        version: 4,
        names: original.names,
        ttlSeconds: 300,
        sourceGrantId: original.id,
      });
      assert.equal(x.recoveries.length, 0);
      assert.ok(!text(x).includes(x.credential.token));
      assert.ok(x.host.id("mcp-review"));
      if (ending === "scope-changed")
        x.setItems([{ ...original, names: ["alpha"] }]);
      if (ending === "disappeared") x.setItems([]);
      if (ending === "new-process") x.setPID("6".repeat(48));
      await execute(x);
      const mutation = x.calls.filter((c) => c.action === "execute");
      if (ending === "current") {
        assert.equal(mutation.length, 1);
        assert.equal(mutation[0].body.planId, x.plan.id);
        assert.notEqual(mutation[0].body.planId, original.planId);
        assert.ok(text(x).includes(x.credential.token));
      } else {
        assert.deepEqual(mutation, []);
        assert.ok(!text(x).includes(x.credential.token));
      }
      assert.equal(x.calls.filter((c) => c.action === "revoke").length, 0);
    });
  }
});

test("only exact current terminal service rows offer a same-scope review", async (t) => {
  const original = {
    id: "7".repeat(48),
    planId: "8".repeat(48),
    configVersion: 4,
    names: ["alpha"],
    expires: expiry,
  };
  for (const [name, input, visible] of [
    ["active", { ...original, status: "active" }, false],
    ["expired", { ...original, status: "expired" }, true],
    ["invalidated", { ...original, status: "invalidated" }, false],
    [
      "spent source",
      { ...original, status: "revoked", replacementStarted: true },
      false,
    ],
    [
      "old configuration",
      { ...original, status: "revoked", configVersion: 3 },
      false,
    ],
    [
      "missing service",
      { ...original, status: "revoked", names: ["gamma"] },
      false,
    ],
  ] as const) {
    await t.test(name, async (t) => {
      const x = setup({ items: [input] });
      t.after(() => x.mounted.app.unmount());
      await flush();
      const action = x.host
        .nodes()
        .find((n) => n.props.id === "mcp-review-same-" + original.id);
      assert.equal(!!action, visible);
      assert.deepEqual(
        x.calls.map((c) => c.action),
        ["list"],
      );
    });
  }
});
