import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";

const actor = "a".repeat(64);
const planId = "1".repeat(48);
const digest = "d".repeat(64);
const fingerprint = "c".repeat(64);
const job = {
  id: "2".repeat(48),
  planId,
  operation: "identity.create",
  version: 3,
  digest,
  status: "succeeded",
};

async function setup(
  t: test.TestContext,
  reply: unknown,
  options: {
    disabled?: boolean;
    mismatch?: boolean;
    selections?: string[];
  } = {},
) {
  let version = 3;
  let delayed: Promise<void> | undefined;
  const calls: { path: string; body: unknown }[] = [];
  const tracked: string[] = [];
  const host = harness(async (path, body) => {
    calls.push({ path, body });
    if (path === "account/credential-preview") {
      const captured = version;
      await delayed;
      return {
        id: planId,
        actor,
        operation: "identity.create",
        version: captured,
        identityVersion: 4,
        passwordPolicy: fingerprint,
        digest,
        expires: new Date(Date.now() + 60_000).toISOString(),
        before: {
          id: "",
          username: "",
          displayName: "",
          role: "",
          scoped: false,
          serviceNames: [],
          disabled: false,
          deleted: false,
          revision: 0,
          authVersion: 0,
        },
        after: {
          id: "b".repeat(64),
          username: body.username,
          displayName: body.displayName,
          role: body.role,
          scoped: body.scoped,
          serviceNames: body.serviceNames,
          disabled: options.mismatch ? !body.disabled : body.disabled,
          deleted: false,
          revision: 1,
          authVersion: 1,
        },
      };
    }
    assert.equal(path, "account/credential-execute");
    return reply;
  });
  const view = host.mount("AccountCredentialView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    target: null,
    mode: "create",
    state: {
      version: 3,
      identityVersion: 4,
      writeBlocked: false,
      canManageAccounts: true,
      services: (options.selections ?? ["owned-one"]).map((name) => ({ name })),
      jobs: [],
    },
    accounts: {
      identityVersion: 4,
      canWriteCredentials: true,
      accounts: [],
      passwordPolicy: { fingerprint, source: "Owned fixture", license: "CC0" },
    },
    onReceipt: (receipt: string) => tracked.push(receipt),
    onUnauthorized: () =>
      assert.fail("creating another account must not sign out the owner"),
  });
  t.after(() => view.app.unmount());
  const prepare = async (username: string) => {
    await set(host.id("credential-username"), username);
    await set(host.id("credential-display-name"), "Synthetic selected account");
    await set(host.id("credential-current-password"), "owned existing secret");
    await set(
      host.id("credential-new-password"),
      "owned distinct account password",
    );
    await set(
      host.id("credential-confirm-password"),
      "owned distinct account password",
    );
    await host
      .nodes()
      .find((n) => n.type === "form")!
      .props.onSubmit({ preventDefault() {} });
    await flush();
  };
  await flush();
  await set(host.id("credential-role"), "owner");
  await set(
    host.id("credential-services"),
    options.selections ?? ["owned-one"],
  );
  if (options.disabled) await set(host.id("credential-create-disabled"), true);
  const beforeReview = host
    .nodes()
    .find((n) => n.props.id === "credential-discard-creation");
  await prepare("first-owned-account");
  if (!options.mismatch) assert.ok(host.id("credential-review"));
  const confirm = () =>
    click(
      host
        .nodes()
        .find((n) => n.type === "button" && n.text === messages.en.execute)!,
    );
  const observe = (jobs: unknown[]) => {
    view.props.state = { ...view.props.state, jobs };
  };
  const refreshServices = async (names: string[]) => {
    view.props.state = {
      ...view.props.state,
      version: ++version,
      services: names.map((name) => ({ name })),
    };
    await flush();
  };
  const pausePreview = () => {
    let resume!: () => void;
    delayed = new Promise<void>((resolve) => {
      resume = resolve;
    });
    return resume;
  };
  return {
    host,
    calls,
    tracked,
    beforeReview,
    confirm,
    observe,
    prepare,
    refreshServices,
    pausePreview,
  };
}

test("successful creation resets next account to a blank scoped viewer draft", async (t) => {
  const x = await setup(t, job);
  await x.confirm();
  await flush();
  assert.equal(x.host.id("credential-username").value, "");
  assert.equal(x.host.id("credential-display-name").value, "");
  assert.equal(x.host.id("credential-role").value, "viewer");
  assert.equal(x.host.id("credential-new-password").value, "");
  await x.prepare("second-owned-account");
  assert.deepEqual(
    x.calls.map((c) => c.path),
    [
      "account/credential-preview",
      "account/credential-execute",
      "account/credential-preview",
    ],
  );
  const next = x.calls.at(-1)!.body as {
    role: string;
    scoped: boolean;
    serviceNames: string[];
  };
  assert.equal(next.role, "viewer");
  assert.equal(next.scoped, true);
  assert.deepEqual(next.serviceNames, []);
});

test("same-plan wrong operation and altered digest do not settle creation or reset its draft", async (t) => {
  const x = await setup(t, { ...job, operation: "identity.password" });
  await x.confirm();
  await flush();
  assert.ok(x.host.id("credential-review"));
  assert.deepEqual(x.tracked, [planId]);
  assert.equal(x.host.id("credential-username").value, "first-owned-account");
  assert.equal(x.host.id("credential-role").value, "owner");
  x.observe([{ ...job, digest: "f".repeat(64) }]);
  await flush();
  assert.ok(x.host.id("credential-review"));
  x.observe([job, job]);
  await flush();
  assert.ok(x.host.id("credential-review"));
  assert.deepEqual(x.tracked, [planId]);
  x.observe([job]);
  await flush();
  assert.deepEqual(x.tracked, [planId, ""]);
  assert.equal(x.host.id("credential-username").value, "");
  assert.equal(x.host.id("credential-role").value, "viewer");
  assert.equal(
    x.calls.filter((c) => c.path === "account/credential-execute").length,
    1,
  );
});

test("a terminal failed creation leaves the reviewed metadata available for correction", async (t) => {
  const x = await setup(t, { ...job, status: "failed" });
  await x.confirm();
  await flush();
  assert.deepEqual(x.tracked, [planId, ""]);
  assert.equal(x.host.id("credential-username").value, "first-owned-account");
  assert.equal(x.host.id("credential-role").value, "owner");
  assert.equal(x.host.id("credential-new-password").value, "");
  assert.equal(
    x.calls.filter((c) => c.path === "account/credential-execute").length,
    1,
  );
});

test("creation can keep a scoped account disabled until a separate access review", async (t) => {
  const x = await setup(t, job, { disabled: true });
  assert.deepEqual(
    x.calls.map((c) => c.path),
    ["account/credential-preview"],
  );
  const initial = x.calls[0].body as {
    disabled: boolean;
    serviceNames: string[];
  };
  assert.equal(initial.disabled, true);
  assert.deepEqual([...initial.serviceNames], ["owned-one"]);
  assert.ok(
    x.host.nodes().some((n) => n.text?.includes(messages.en.accountDisabled)),
  );
  await x.confirm();
  await flush();
  await x.prepare("second-owned-account");
  const next = x.calls.at(-1)!.body as { disabled: boolean; role: string };
  assert.equal(next.disabled, false);
  assert.equal(next.role, "viewer");
});

test("creation refuses an enabled preview for a disabled draft", async (t) => {
  const x = await setup(t, job, { disabled: true, mismatch: true });
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "credential-review"),
    false,
  );
  assert.deepEqual(
    x.calls.map((c) => c.path),
    ["account/credential-preview"],
  );
});

for (const replacement of [false, true]) {
  test(
    "creation revisits a removed service without widening account access: " +
      (replacement ? "same name returns" : "empty catalogue"),
    async (t) => {
      const x = await setup(t, job, { disabled: true });
      await x.refreshServices([]);
      if (replacement) await x.refreshServices(["owned-one"]);
      await x.prepare("first-owned-account");
      assert.equal(
        x.calls.length,
        1,
        "no stale approval, even after the name reappears",
      );
      await click(x.host.id("credential-clear-removed"));
      assert.equal(x.host.id("credential-role").value, "owner");
      assert.equal(
        x.host.id("credential-username").value,
        "first-owned-account",
      );
      assert.equal(x.host.id("credential-current-password").value, "");
      assert.equal(x.host.id("credential-new-password").value, "");
      assert.equal(x.calls.length, 1, "clearing a stale choice is local");
      await x.prepare("first-owned-account");
      assert.ok(x.host.id("credential-review"));
      assert.deepEqual(
        x.calls.map((c) => c.path),
        ["account/credential-preview", "account/credential-preview"],
      );
      const updated = x.calls[1].body as {
        serviceNames: string[];
        scoped: boolean;
        disabled: boolean;
      };
      assert.equal(updated.scoped, true);
      assert.equal(updated.disabled, true);
      assert.deepEqual([...updated.serviceNames], []);
    },
  );
}

test("creation keeps a valid selection, requiring explicit reselection of a returned name", async (t) => {
  const x = await setup(t, job, { selections: ["owned-one", "owned-two"] });
  await x.refreshServices(["owned-two"]);
  await x.refreshServices(["owned-one", "owned-two"]);
  await click(x.host.id("credential-clear-removed"));
  await x.prepare("first-owned-account");
  const body = x.calls.at(-1)!.body as {
    serviceNames: string[];
    scoped: boolean;
  };
  assert.equal(body.scoped, true);
  assert.deepEqual([...body.serviceNames], ["owned-two"]);
  await x.refreshServices(["owned-two", "owned-one"]);
  await set(x.host.id("credential-services"), ["owned-one", "owned-two"]);
  await x.prepare("first-owned-account");
  const explicit = x.calls.at(-1)!.body as { serviceNames: string[] };
  assert.deepEqual([...explicit.serviceNames], ["owned-one", "owned-two"]);
  assert.ok(x.host.id("credential-review"));
  assert.equal(x.calls.length, 3);
});

test("a catalogue refresh never consumes an unresolved submitted creation", async (t) => {
  const x = await setup(t, { ...job, digest: "0".repeat(64) });
  await x.confirm();
  await x.refreshServices([]);
  assert.ok(x.host.id("credential-review"));
  assert.deepEqual(x.tracked, [planId]);
  x.observe([job]);
  await flush();
  assert.deepEqual(x.tracked, [planId, ""]);
  assert.equal(x.host.id("credential-username").value, "");
  assert.ok(
    !x.host.nodes().some((n) => n.props.id === "credential-clear-removed"),
  );
  assert.equal(x.calls.length, 2);
});

test("late creation preview cannot revive a removed service review", async (t) => {
  const x = await setup(t, job);
  await x.refreshServices(["owned-one", "owned-two"]);
  const resume = x.pausePreview();
  const pending = x.prepare("first-owned-account");
  for (let i = 0; i < 12 && x.calls.length < 2; i++) await flush();
  assert.equal(x.calls.length, 2);
  await x.refreshServices(["owned-two"]);
  await x.refreshServices(["owned-one", "owned-two"]);
  await click(x.host.id("credential-clear-removed"));
  resume();
  await pending;
  assert.ok(!x.host.nodes().some((n) => n.props.id === "credential-review"));
  await click(x.host.id("credential-clear-removed"));
  await set(x.host.id("credential-services"), ["owned-two"]);
  await x.prepare("first-owned-account");
  assert.ok(x.host.id("credential-review"));
  const request = x.calls.at(-1)!.body as { serviceNames: string[] };
  assert.deepEqual([...request.serviceNames], ["owned-two"]);
  assert.deepEqual(x.tracked, []);
});

for (const scenario of ["role", "removed", "secret"]) {
  test(
    "Administrator can explicitly discard a new account draft: " + scenario,
    async (t) => {
      const calls: string[] = [];
      let preview: Record<string, unknown> | undefined;
      const host = harness(
        async (path, body) => {
          calls.push(path);
          if (path === "account/list")
            return {
              identityVersion: 4,
              canWriteCredentials: true,
              passwordPolicy: {
                fingerprint,
                source: "Fixture",
                license: "CC0",
              },
              accounts: [
                {
                  id: actor,
                  username: "fixture-owner",
                  displayName: "Owner",
                  role: "owner",
                  scoped: false,
                  serviceNames: [],
                  disabled: false,
                  deleted: false,
                  revision: 1,
                  authVersion: 1,
                },
              ],
            };
          assert.equal(path, "account/credential-preview");
          preview = {
            role: body.role,
            disabled: body.disabled,
            scoped: body.scoped,
            names: [...body.serviceNames],
            username: body.username,
          };
          return {};
        },
        undefined,
        { components: ["./AccountCredentialView.vue"] },
      );
      const view = host.mount("AccountAccessView.vue", {
        locale: "en",
        active: true,
        blocked: false,
        state: {
          sessionStamp: "1".repeat(64),
          ownerStamp: "2".repeat(64),
          version: 3,
          identityVersion: 4,
          canManageAccounts: true,
          services: [{ name: "owned-one" }],
          jobs: [],
        },
      });
      t.after(() => view.app.unmount());
      const button = (text: string) =>
        host.nodes().find((n) => n.type === "button" && n.text === text)!;
      const present = (id: string) =>
        host.nodes().some((n) => n.props.id === id);
      const reset = "credential-discard-creation";
      await flush();
      await click(button(messages.en.accountCreate));
      assert.ok(!present(reset));
      if (scenario !== "secret") {
        await set(host.id("credential-username"), "first-owned-account");
        await set(host.id("credential-display-name"), "First account");
        await set(host.id("credential-role"), "owner");
        await set(host.id("credential-create-disabled"), true);
        await set(host.id("credential-services"), ["owned-one"]);
        if (scenario === "removed") {
          view.props.state.services = [];
          await flush();
          assert.ok(present("credential-clear-removed"));
        } else {
          const scope = host
            .nodes()
            .find(
              (n) =>
                n.type === "input" &&
                n.props.type === "checkbox" &&
                n.parent?.parent?.contains(host.id("credential-services")),
            );
          assert.ok(scope);
          await set(scope, false);
          await click(button(messages.en.accountAccessEdit));
          await click(button(messages.en.accountCreate));
          assert.equal(host.id("credential-role").value, "owner");
          assert.equal(
            host.id("credential-username").value,
            "first-owned-account",
          );
          assert.ok(!present("credential-services"));
        }
      }
      await set(
        host.id("credential-current-password"),
        "synthetic confirmation",
      );
      await set(host.id("credential-new-password"), "synthetic not used");
      await set(host.id("credential-confirm-password"), "synthetic not used");
      const old = host.id(reset);
      assert.equal(old.props.type, "button");
      const translations = new Set();
      for (const locale of [
        "zh-Hans",
        "zh-Hant",
        "lzh-Hant",
        "en",
        "fr",
        "eo",
      ]) {
        view.props.locale = locale;
        await flush();
        translations.add(host.id(reset).text);
      }
      assert.equal(translations.size, 6);
      await click(host.id(reset));
      assert.deepEqual(calls, ["account/list"]);
      assert.ok(!present(reset) && !present("credential-clear-removed"));
      assert.ok(present("credential-services"));
      for (const id of [
        "username",
        "display-name",
        "current-password",
        "new-password",
        "confirm-password",
      ])
        assert.equal(host.id("credential-" + id).value, "");
      assert.equal(host.id("credential-role").value, "viewer");
      await set(host.id("credential-username"), "next-owned-account");
      await click(old);
      assert.equal(host.id("credential-username").value, "next-owned-account");
      await set(host.id("credential-display-name"), "Next account");
      const form = host
        .nodes()
        .find(
          (n) =>
            n.type === "form" && n.contains(host.id("credential-username")),
        )!;
      await form.props.onSubmit({ preventDefault() {} });
      await flush();
      assert.deepEqual(calls, ["account/list"]);
      await set(host.id("credential-current-password"), "new synthetic proof");
      await set(host.id("credential-new-password"), "new synthetic fixture");
      await set(
        host.id("credential-confirm-password"),
        "new synthetic fixture",
      );
      await form.props.onSubmit({ preventDefault() {} });
      await flush();
      assert.deepEqual(preview, {
        role: "viewer",
        scoped: true,
        disabled: false,
        names: [],
        username: "next-owned-account",
      });
      assert.deepEqual(calls, ["account/list", "account/credential-preview"]);
    },
  );
}
test("Discard remains unavailable during review and outstanding creation", async (t) => {
  const x = await setup(t, { ...job, digest: "0".repeat(64) });
  const visible = () =>
    x.host.nodes().some((n) => n.props.id === "credential-discard-creation");
  assert.ok(x.beforeReview);
  assert.ok(!visible());
  await click(x.beforeReview);
  assert.ok(x.host.id("credential-review"));
  await x.confirm();
  await flush();
  assert.ok(!visible());
  await click(x.beforeReview);
  assert.ok(x.host.id("credential-review"));
  assert.deepEqual(x.tracked, [planId]);
  assert.equal(x.host.id("credential-username").value, "first-owned-account");
  x.observe([job]);
  await flush();
  assert.deepEqual(x.tracked, [planId, ""]);
  assert.ok(!visible());
});
