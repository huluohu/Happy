import test from "node:test";
import assert from "node:assert/strict";
import { harness, click, flush } from "./auth-static-harness.ts";

test("first private CA status read may be unknown without a save in this session", async (t) => {
  let configured = 0;
  const calls: unknown[] = [];
  let outcome = "unknown";
  const h = harness(async (path, body) => {
    assert.equal(path, "http/tls/compose-pair-setup");
    assert.equal(
      body,
      undefined,
      "status refresh cannot submit a renewal command",
    );
    calls.push(path);
    if (outcome === "failure") throw Error("connection_unknown");
    return { phase: outcome };
  });
  const view = h.mount("ComposePairRenewalSetup.vue", {
    active: true,
    blocked: true,
    locale: "en",
    authority: "owner-1",
    onConfigured: () => configured++,
  });
  t.after(() => view.app.unmount());
  const button = () =>
    h.nodes().find((n) => n.props.id === "compose-renewal-status-refresh");
  const rendered = () =>
    h
      .nodes()
      .map((n) => n.text ?? "")
      .join(" ");
  await flush();
  assert.equal(calls.length, 1);
  assert.match(rendered(), /setup status could not be verified/i);
  assert.doesNotMatch(rendered(), /last save/i);
  assert.ok(
    button(),
    "the unconfirmed message must offer a real status refresh",
  );
  assert.equal(
    button()?.props.disabled,
    false,
    "management hold does not prevent readback",
  );
  outcome = "failure";
  await click(button()!);
  assert.match(rendered(), /setup status could not be verified/i);
  assert.doesNotMatch(rendered(), /last save/i);
  assert.ok(h.nodes().some((node) => node.props.role === "alert"));
  assert.equal(configured, 0);
  outcome = "configured";
  await click(button()!);
  assert.equal(configured, 1);
  assert.equal(button(), undefined);
  assert.equal(calls.length, 3);
});

test("losing the install response hides the setup form until a fresh status read", async (t) => {
  let configured = 0,
    reads = 0;
  const actions: string[] = [];
  const h = harness(async (path, body) => {
    assert.equal(path, "http/tls/compose-pair-setup");
    if (body === undefined)
      return { phase: ++reads === 1 ? "ready" : "configured" };
    actions.push(body.action);
    if (body.action === "preview")
      return {
        phase: "ready",
        review: {
          token: "d".repeat(48),
          listen: "127.0.0.1:18443",
          hosts: ["owned.test", "edge.owned.test"],
          leafSHA256: "b".repeat(64),
          directory: "",
          expires: "2030-01-01T00:00:00Z",
        },
      };
    assert.equal(body.action, "install");
    assert.equal(body.confirm, true);
    throw Error("connection_unknown");
  });
  const view = h.mount("ComposePairRenewalSetup.vue", {
    active: true,
    blocked: false,
    locale: "en",
    authority: "owner-1",
    onConfigured: () => configured++,
  });
  t.after(() => view.app.unmount());
  await flush();
  const input = h
    .nodes()
    .find((n) => n.type === "input" && n.props.type === "file");
  assert.ok(input);
  Object.assign(input, { files: [{ size: 2, text: async () => "{}" }] });
  const form = h.nodes().find((n) => n.type === "form");
  assert.ok(form);
  await form.props.onSubmit({ preventDefault() {} });
  await flush();
  const confirm = h
    .nodes()
    .find((n) => n.type === "button" && n.text?.trim() === "Confirm and save");
  assert.ok(confirm);
  await click(confirm);
  assert.ok(
    h.nodes().some((node) => node.text?.includes("last save is unconfirmed")),
  );
  assert.equal(configured, 0);
  assert.ok(
    !h.nodes().some((n) => n.type === "form"),
    "do not offer a second preview when the save is unknown",
  );
  await click(h.id("compose-renewal-status-refresh"));
  assert.equal(configured, 1);
  assert.equal(reads, 2);
  assert.deepEqual(actions, ["preview", "install"]);
});

test("first status failure offers a GET without suggesting a failed save", async (t) => {
  const calls: unknown[] = [];
  const h = harness(async (_, body) => {
    calls.push(body);
    if (calls.length === 1) throw Error("offline");
    return { phase: "ready" };
  });
  const view = h.mount("ComposePairRenewalSetup.vue", {
    active: true,
    blocked: true,
    locale: "en",
    authority: "owner-1",
  });
  t.after(() => view.app.unmount());
  await flush();
  assert.ok(h.nodes().some((n) => n.props.role === "alert"));
  assert.doesNotMatch(
    h
      .nodes()
      .map((n) => n.text)
      .join(" "),
    /last save/i,
  );
  await click(h.id("compose-renewal-status-refresh"));
  assert.deepEqual(calls, [undefined, undefined]);
  assert.ok(h.nodes().some((n) => n.type === "form"));
  assert.ok(!h.nodes().some((n) => n.props.role === "alert"));
});

for (const scenario of [
  "hold",
  "new owner",
  "sent",
  "sent then new owner",
  "lost authority",
] as const) {
  test("private CA setup is bound to fresh review: " + scenario, async (t) => {
    const sent = scenario.startsWith("sent");
    const switchOwner = scenario.endsWith("new owner");
    let configured = 0,
      queued = false,
      reads = 0;
    const actions: string[] = [];
    let release: (() => void) | undefined;
    const wait = () =>
      new Promise<void>((resolve) => {
        release = resolve;
      });
    const h = harness(
      async (path, body) => {
        assert.equal(path, "http/tls/compose-pair-setup");
        if (!body) {
          reads++;
          return {
            phase: reads > 1 && scenario === "sent" ? "configured" : "ready",
          };
        }
        actions.push(body.action);
        if (body.action === "preview")
          return {
            phase: "ready",
            review: {
              token: "a".repeat(48),
              hosts: ["owned.test"],
              listen: "127.0.0.1:18443",
              leafSHA256: "b".repeat(64),
              directory: "",
              expires: "2030-01-01T00:00:00Z",
            },
          };
        assert.equal(body.action, "install");
        if (sent) await wait();
        return { phase: "configured" };
      },
      async (action, current) => {
        if (queued) {
          queued = false;
          await wait();
        }
        if (current?.() === false) throw Error("authentication_superseded");
        return action();
      },
    );
    const view = h.mount("ComposePairRenewalSetup.vue", {
      active: true,
      blocked: false,
      locale: "en",
      authority: "owner-1",
      onConfigured: () => configured++,
    });
    t.after(() => view.app.unmount());
    await flush();
    const input = h
      .nodes()
      .find((n) => n.type === "input" && n.props.type === "file");
    assert.ok(input);
    Object.assign(input, { files: [{ size: 2, text: async () => "{}" }] });
    await h
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
    await flush();
    queued = !sent;
    const confirm = () =>
      h
        .nodes()
        .find(
          (n) => n.type === "button" && n.text?.trim() === "Confirm and save",
        );
    const pending = click(confirm()!);
    await flush();
    assert.ok(release);
    if (switchOwner) view.props.authority = "owner-2";
    else if (scenario === "lost authority") view.props.authority = "";
    else view.props.blocked = true;
    await flush();
    view.props.blocked = false;
    await flush();
    release();
    await pending;
    assert.equal(configured, 0);
    assert.ok(!confirm());
    if (scenario === "sent") {
      assert.ok(!h.nodes().some((n) => n.type === "form"));
      await click(h.id("compose-renewal-status-refresh"));
      assert.equal(configured, 1);
      assert.deepEqual(actions, ["preview", "install"]);
    } else {
      assert.deepEqual(actions, sent ? ["preview", "install"] : ["preview"]);
      const text = h
        .nodes()
        .map((n) => n.text)
        .join(" ");
      if (scenario === "hold") assert.match(text, /not submitted/);
      else assert.doesNotMatch(text, /not submitted|last save|old.test/);
      assert.equal(
        h.nodes().some((n) => n.type === "form"),
        scenario !== "lost authority",
      );
      assert.equal(reads, switchOwner ? 2 : 1);
    }
  });
}

test("TLS page renews setup authority and drops the old private CA review on account change", async (t) => {
  const actions: string[] = [];
  const h = harness(
    async (path, body) => {
      if (path === "http/tls")
        return {
          mode: "short-term-sealed-memory",
          version: 9,
          canManage: true,
          privateKeyMaxBytes: 4096,
          items: [],
        };
      assert.equal(path, "http/tls/compose-pair-setup");
      actions.push(body?.action ?? "read");
      if (!body) return { phase: "ready" };
      assert.equal(body.action, "preview");
      return {
        phase: "ready",
        review: {
          token: (actions.length === 2 ? "d" : "e").repeat(48),
          listen: "127.0.0.1:18443",
          hosts: [actions.length === 2 ? "old.test" : "new.test"],
          leafSHA256: "b".repeat(64),
          directory: "",
          expires: "2030-01-01T00:00:00Z",
        },
      };
    },
    undefined,
    { components: ["./ComposePairRenewalSetup.vue"] },
  );
  const v = h.mount("FrontendTLSView.vue", {
    state: {
      version: 9,
      identityVersion: 4,
      sessionStamp: "session",
      ownerStamp: "old-owner",
      canManageAccounts: true,
      writeBlocked: false,
      jobs: [],
      services: [],
    },
    locale: "en",
    active: true,
    blocked: false,
    recovery: null,
  });
  t.after(() => v.app.unmount());
  await flush();
  async function preview() {
    const field = h.id("compose-renewal-days").parent!.parent!;
    const file = h
      .nodes()
      .find((n) => n.props.type === "file" && n.parent?.parent === field);
    assert.ok(file);
    Object.assign(file, { files: [{ size: 2, text: async () => "{}" }] });
    await field.parent!.props.onSubmit({ preventDefault() {} });
    await flush();
  }
  await preview();
  const confirm = h
    .nodes()
    .find((n) => n.type === "button" && n.text?.trim() === "Confirm and save");
  assert.ok(confirm);
  v.props.state = { ...v.props.state, ownerStamp: "new-owner" };
  await flush();
  assert.ok(!h.nodes().some((n) => n.text?.includes("old.test")));
  await preview();
  assert.ok(h.nodes().some((n) => n.text?.includes("new.test")));
  await click(confirm);
  v.props.state = { ...v.props.state, sessionStamp: "" };
  await flush();
  assert.ok(
    !h
      .nodes()
      .some(
        (n) =>
          n.text?.includes("new.test") || n.props.id === "compose-pair-heading",
      ),
  );
  assert.deepEqual(actions, ["read", "preview", "read", "preview"]);
});

for (const scenario of [
  "issuer",
  "receiver",
  "queued",
  "late timer",
  "sent",
] as const) {
  test(
    "renewal setup has a bounded local review without replay: " + scenario,
    async (t) => {
      let elapsed = 0,
        configured = 0,
        queued = false;
      let wake: (() => void) | undefined, release: (() => void) | undefined;
      const wait = () =>
        new Promise<void>((resolve) => {
          release = resolve;
        });
      const actions: string[] = [];
      const receiver = scenario === "receiver";
      const preview = receiver ? "preview-receiver" : "preview";
      const start = Date.UTC(2026, 11, 12, 14);
      const h = harness(
        async (path, body) => {
          assert.equal(path, "http/tls/compose-pair-setup");
          if (!body) return { phase: "ready" };
          actions.push(body.action);
          if (body.action === preview)
            return {
              phase: "ready",
              review: {
                token: String(actions.length).repeat(48),
                listen: "127.0.0.1:18443",
                hosts: ["owned.test", "edge.owned.test"],
                leafSHA256: "a".repeat(64),
                directory: receiver ? "" : "https://issuer.test/acme",
                expires: new Date(start + elapsed + 180000).toISOString(),
              },
            };
          assert.equal(body.action, "install");
          assert.equal(body.token, String(actions.length - 1).repeat(48));
          assert.equal(body.confirm, true);
          if (scenario === "sent") await wait();
          return { phase: "configured" };
        },
        async (action, current) => {
          if (queued) {
            queued = false;
            await wait();
          }
          if (current?.() === false) throw Error("authentication_superseded");
          return action();
        },
        {
          globals: {
            performance: { now: () => elapsed },
            // The client is hours ahead or behind. Server timestamps are not local deadlines.
            Date: class extends Date {
              static now() {
                return start + (receiver ? -1 : 1) * 3600000 + elapsed;
              }
            },
            setTimeout(callback: () => void, delay: number) {
              assert.equal(delay, 180000);
              wake = callback;
              return 1;
            },
            clearTimeout() {
              wake = undefined;
            },
          },
        },
      );
      const view = h.mount("ComposePairRenewalSetup.vue", {
        active: true,
        blocked: false,
        locale: "en",
        authority: "owner",
        onConfigured: () => configured++,
      });
      t.after(() => view.app.unmount());
      await flush();
      const confirm = () =>
        h
          .nodes()
          .find(
            (n) => n.type === "button" && n.text?.trim() === "Confirm and save",
          );
      const file = () => h.nodes().find((n) => n.props.type === "file");
      const submit = async () => {
        assert.ok(file());
        Object.assign(file()!, {
          files: [{ size: 2, text: async () => "{}" }],
        });
        await h
          .nodes()
          .find((n) => n.type === "form")!
          .props.onSubmit({ preventDefault() {} });
        await flush();
      };
      if (receiver) {
        const checkbox = h.nodes().find((n) => n.props.type === "checkbox")!;
        checkbox.props["onUpdate:modelValue"](true);
        await flush();
      }
      await submit();
      const old = confirm();
      assert.ok(old);
      assert.deepEqual(actions, [preview]);
      if (scenario === "queued" || scenario === "sent") {
        queued = scenario === "queued";
        const result = click(old);
        await flush();
        assert.ok(release);
        elapsed = 180000;
        release();
        await result;
        if (scenario === "sent") {
          assert.equal(configured, 1);
          assert.deepEqual(actions, [preview, "install"]);
          return;
        }
      } else {
        elapsed = 180000;
        if (scenario === "late timer") await click(old);
        else wake?.();
      }
      await flush();
      assert.deepEqual(actions, [preview]);
      assert.equal(configured, 0);
      assert.ok(!confirm());
      const field = file();
      assert.ok(field && !("files" in field));
      assert.ok(h.nodes().some((n) => n.text?.includes("Save not submitted")));
      await submit();
      await click(old);
      assert.deepEqual(actions, [preview, preview]);
      await click(confirm()!);
      assert.equal(configured, 1);
      assert.deepEqual(actions, [preview, preview, "install"]);
    },
  );
}

for (const scenario of [
  "unavailable",
  "left during save",
  "left after loss",
  "changed owner",
  "ready again",
] as const) {
  test("private CA unresolved save: " + scenario, async (t) => {
    let next = "ready",
      configured = 0;
    let release: (() => void) | undefined;
    const calls: string[] = [];
    const h = harness(async (path, body) => {
      assert.equal(path, "http/tls/compose-pair-setup");
      calls.push(body?.action ?? "read");
      if (!body) {
        if (next === "offline") throw Error("connection_unknown");
        return { phase: next };
      }
      if (body.action === "preview")
        return {
          phase: "ready",
          review: {
            token: "d".repeat(48),
            listen: "127.0.0.1:18443",
            hosts: ["owned.test", "edge.owned.test"],
            leafSHA256: "b".repeat(64),
            directory: "https://ca.test/acme",
            expires: "2030-01-01T00:00:00Z",
          },
        };
      assert.equal(body.action, "install");
      assert.equal(body.confirm, true);
      if (scenario === "left during save") {
        await new Promise<void>((resolve) => {
          release = resolve;
        });
        return { phase: "configured" };
      }
      throw Error("connection_unknown");
    });
    const view = h.mount("ComposePairRenewalSetup.vue", {
      active: true,
      blocked: false,
      locale: "en",
      authority: "owner-1",
      onConfigured: () => configured++,
    });
    t.after(() => view.app.unmount());
    await flush();
    const form = () => h.nodes().find((n) => n.type === "form");
    const words = () =>
      h
        .nodes()
        .map((n) => n.text ?? "")
        .join(" ");
    const refresh = () => click(h.id("compose-renewal-status-refresh"));
    const input = h.nodes().find((n) => n.props.type === "file");
    assert.ok(input);
    Object.assign(input, { files: [{ size: 2, text: async () => "{}" }] });
    const account = h.nodes().find((n) => n.props.maxlength === "2048");
    assert.ok(account);
    account.props["onUpdate:modelValue"]("https://ca.test/acct/7");
    await flush();
    const original = form();
    assert.ok(original);
    await original.props.onSubmit({ preventDefault() {} });
    await flush();
    const confirm = h
      .nodes()
      .find(
        (n) => n.type === "button" && n.text?.trim() === "Confirm and save",
      );
    assert.ok(confirm);
    const saving = click(confirm);
    await flush();
    next = "unavailable";
    if (scenario.startsWith("left") || scenario === "changed owner") {
      view.props.active = false;
      await flush();
      if (scenario === "changed owner") {
        view.props.authority = "owner-2";
        await flush();
      }
      view.props.active = true;
      await flush();
    }
    release?.();
    await saving;
    assert.equal(configured, 0);
    assert.doesNotMatch(words(), /owned\.test|ca\.test/);
    if (scenario === "changed owner") {
      assert.doesNotMatch(words(), /last save/);
      assert.ok(
        !h.nodes().some((n) => n.props.id === "compose-renewal-status-refresh"),
      );
      assert.deepEqual(calls, ["read", "preview", "install", "read"]);
      return;
    }
    assert.match(words(), /last save is unconfirmed/);
    assert.deepEqual(calls, ["read", "preview", "install"]);
    for (const phase of ["unavailable", "offline", "unknown"]) {
      next = phase;
      await refresh();
      assert.match(words(), /last save is unconfirmed/);
      assert.equal(form(), undefined);
      assert.equal(configured, 0);
      await click(confirm);
      await original.props.onSubmit({ preventDefault() {} });
      await flush();
    }
    next = scenario === "ready again" ? "ready" : "configured";
    await refresh();
    assert.doesNotMatch(words(), /last save/);
    assert.equal(!!form(), next === "ready");
    if (next === "ready") {
      const fresh = h.nodes().find((n) => n.props.maxlength === "2048");
      assert.ok(fresh);
      assert.equal(fresh.props.value ?? "", "");
      assert.ok(
        !h.nodes().some((n) => n.props.type === "file" && "files" in n),
      );
    }
    assert.equal(configured, next === "configured" ? 1 : 0);
    assert.deepEqual(calls, [
      "read",
      "preview",
      "install",
      "read",
      "read",
      "read",
      "read",
    ]);
  });
}
