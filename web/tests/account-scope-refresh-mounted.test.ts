import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";

const owner = {
  id: "a".repeat(64),
  username: "fixture-owner",
  displayName: "Owned manager",
  role: "owner",
  scoped: false,
  serviceNames: [],
  disabled: false,
  deleted: false,
  revision: 1,
  authVersion: 1,
};
const target = {
  ...owner,
  id: "b".repeat(64),
  username: "fixture-target",
  displayName: "Owned target",
  role: "viewer",
  scoped: true,
  serviceNames: ["owned-keep", "owned-removed"],
};

class CancelError extends Error {
  get code() {
    return this.message;
  }
}
async function setup(
  t: test.TestContext,
  cancellation?: () => Promise<unknown>,
) {
  const cancellations: [string, string][] = [];
  const policy = "c".repeat(64);
  const requestedScopes: string[][] = [];
  const requestedRestrictions: boolean[] = [];
  let canonical = target;
  let revision = 3;
  let listFault: (() => unknown) | undefined;
  let holding = false;
  let release!: () => void;
  let executionCount = 0;
  let previewHold: Promise<void> | undefined;
  let executionHold: Promise<void> | undefined;
  let reviewed: typeof target | undefined;
  const host = harness(
    async (path, body) => {
      if (path === "account/list") {
        if (listFault) return listFault();
        if (holding) await new Promise<void>((resolve) => (release = resolve));
        return {
          identityVersion: revision,
          accounts: [owner, canonical],
          canWriteCredentials: !!cancellation,
          passwordPolicy: {
            fingerprint: policy,
            source: "Fixture",
            license: "CC0",
          },
        };
      }
      if (cancellation && path.endsWith("-cancel")) {
        cancellations.push([path, body.planId]);
        return cancellation();
      }
      if (cancellation && path === "account/credential-preview") {
        assert.equal(body.targetId, target.id);
        return {
          actor: owner.id,
          id: "3".repeat(48),
          operation: "identity.password",
          passwordPolicy: policy,
          version: 7,
          identityVersion: revision,
          before: canonical,
          after: { ...canonical, revision: 2, authVersion: 2 },
          digest: "d".repeat(64),
          expires: new Date(Date.now() + 60000).toISOString(),
        };
      }
      if (path === "account/scope-execute") {
        assert.equal(body.planId, "1".repeat(48));
        assert.equal(body.confirm, true);
        assert.ok(reviewed);
        executionCount++;
        await executionHold;
        canonical = reviewed;
        revision++;
        return {
          id: "2".repeat(48),
          planId: body.planId,
          operation: "identity.scope",
          digest: "d".repeat(64),
          status: "succeeded",
          version: 7,
        };
      }
      assert.equal(path, "account/scope-preview");
      requestedScopes.push([...body.serviceNames]);
      requestedRestrictions.push(body.scoped);
      await previewHold;
      reviewed = {
        ...canonical,
        serviceNames: [...body.serviceNames],
        revision: canonical.revision + 1,
        authVersion: canonical.authVersion + 1,
      };
      return {
        actor: owner.id,
        id: "1".repeat(48),
        operation: "identity.scope",
        version: 7,
        identityVersion: revision,
        before: canonical,
        after: reviewed,
        digest: "d".repeat(64),
        expires: new Date(Date.now() + 120000).toISOString(),
      };
    },
    undefined,
    {
      components: ["./AccountCredentialView.vue"],
      api: { APIError: CancelError },
    },
  );
  const view = host.mount("AccountAccessView.vue", {
    active: true,
    blocked: false,
    locale: "en",
    state: {
      version: 7,
      identityVersion: revision,
      canManageAccounts: true,
      writeBlocked: false,
      services: ["owned-keep", "owned-removed", "owned-new"].map((name) => ({
        name,
      })),
      jobs: [],
    },
  });
  t.after(() => view.app.unmount());
  await flush();
  await click(
    host
      .nodes()
      .filter(
        (n) => n.type === "button" && n.props["aria-pressed"] !== undefined,
      )[1]!,
  );
  await click(
    host
      .nodes()
      .find(
        (n) => n.type === "button" && n.text === messages.en.accountScopeEdit,
      )!,
  );
  const change = async (next: typeof target, delay = false) => {
    holding = delay;
    canonical = next;
    view.props.state = { ...view.props.state, identityVersion: ++revision };
    await flush();
    return async () => {
      holding = false;
      release();
      await flush();
    };
  };
  const chooseScope = (values: string[]) =>
    set(host.id("access-services"), values);
  const submit = async () => {
    await set(host.id("access-password"), "owned synthetic proof");
    await host
      .nodes()
      .find((n) => n.type === "form" && n.parent?.props.class === "surface")!
      .props.onSubmit({ preventDefault() {} });
    await flush();
  };
  const confirm = () =>
    click(
      host
        .nodes()
        .find((n) => n.type === "button" && n.text === messages.en.execute)!,
    );
  return {
    host,
    view,
    cancellations,
    list: (reply?: () => unknown) => {
      listFault = reply;
    },
    reload: () =>
      click(
        host
          .nodes()
          .find((n) => n.type === "button" && n.text === messages.en.refresh)!,
      ),
    requestedScopes,
    requestedRestrictions,
    chooseScope,
    submit,
    change,
    confirm,
    executions: () => executionCount,
    pausePreview: () => {
      let resume!: () => void;
      previewHold = new Promise<void>((resolve) => {
        resume = resolve;
      });
      return resume;
    },
    pauseExecution: () => {
      let resume!: () => void;
      executionHold = new Promise<void>((resolve) => (resume = resolve));
      return resume;
    },
  };
}

test("a refreshed scope removal is never inherited into a later preview", async (t) => {
  const x = await setup(t);
  await x.chooseScope(["owned-keep", "owned-removed", "owned-new"]);
  const unblock = await x.change(
    {
      ...target,
      serviceNames: ["owned-keep"],
      revision: 2,
      authVersion: 2,
    },
    true,
  );
  await x.submit();
  assert.deepEqual(
    x.requestedScopes,
    [],
    "while the fresh account read is pending, no approval is prepared",
  );
  await unblock();
  assert.ok(
    x.host
      .nodes()
      .some(
        (n) =>
          n.props.role === "status" &&
          n.text?.includes("The unsaved settings were replaced"),
      ),
  );
  await x.submit();
  assert.equal(x.host.id("access-password").value, "");
  assert.deepEqual(
    x.requestedScopes,
    [],
    "the rebased draft equals the now-authoritative scope",
  );
  await x.chooseScope(["owned-keep", "owned-new"]);
  await x.submit();
  assert.deepEqual(x.requestedScopes, [["owned-keep", "owned-new"]]);
  const review = x.host.id("access-review");
  assert.ok(
    x.host
      .nodes()
      .some(
        (n) => review.contains(n) && n.text?.includes("owned-keep, owned-new"),
      ),
  );
  assert.ok(
    !x.host
      .nodes()
      .some((n) => review.contains(n) && n.text?.includes("owned-removed")),
  );
  await x.confirm();
  await flush();
  const row = x.host
    .nodes()
    .find(
      (n) =>
        n.type === "tr" &&
        n.children.some((cell) =>
          cell.children.some((child) => child.text === target.username),
        ),
    );
  assert.ok(
    row?.children.some((cell) => cell.text === "owned-keep, owned-new"),
  );
  assert.equal(x.executions(), 1);
  assert.equal(x.host.id("access-audit-receipt").text, "2".repeat(48));
});

test("an unrelated display-name refresh preserves an unsaved explicit scope selection", async (t) => {
  const x = await setup(t);
  await x.chooseScope(["owned-new"]);
  await x.change({
    ...target,
    displayName: "Fresh non-authority label",
    revision: 2,
  });
  await x.submit();
  assert.deepEqual(x.requestedScopes, [["owned-new"]]);
  assert.ok(x.host.id("access-review"));
});

test("same-version management session replacement discards an unsubmitted review", async (t) => {
  const x = await setup(t);
  await x.chooseScope(["owned-new"]);
  await x.submit();
  assert.ok(x.host.id("access-review"));
  x.view.props.state = {
    ...x.view.props.state,
    sessionStamp: "new-owned-session",
  };
  await flush();
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "access-review"),
    false,
  );
  assert.equal(x.executions(), 0);
});

test("the previous session's delayed receipt stays out of the refreshed account view", async (t) => {
  const x = await setup(t);
  await x.chooseScope(["owned-new"]);
  await x.submit();
  const resume = x.pauseExecution();
  const dispatched = x.confirm();
  await flush();
  assert.equal(x.executions(), 1);
  x.view.props.state = {
    ...x.view.props.state,
    sessionStamp: "other-owned-session",
  };
  await flush();
  resume();
  await dispatched;
  await flush();
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "access-audit-receipt"),
    false,
  );
  assert.equal(x.executions(), 1);
});

test("an empty catalogue permits explicit removal of obsolete selections without widening or applying access", async (t) => {
  const x = await setup(t);
  await set(x.host.id("access-password"), "local synthetic proof");
  x.view.props.state.services = [];
  await flush();
  const clear = x.host.id("access-clear-removed");
  assert.equal(x.host.id("access-password").value, "");
  await x.submit();
  assert.deepEqual(x.requestedScopes, []);
  await click(clear);
  assert.equal(x.host.id("access-password").value, "");
  assert.equal(x.executions(), 0);
  assert.deepEqual(x.requestedScopes, []);
  assert.ok(
    x.host
      .nodes()
      .some((n) => n.type === "td" && n.text === "owned-keep, owned-removed"),
  );
  await x.submit();
  assert.deepEqual(x.requestedScopes, [[]]);
  assert.deepEqual(x.requestedRestrictions, [true]);
  assert.equal(x.executions(), 0);
  const review = x.host.id("access-review");
  assert.ok(
    x.host
      .nodes()
      .some(
        (n) =>
          review.contains(n) && n.text === messages.en.accountAccessNoServices,
      ),
  );
});

test("a returning service cannot revive an existing-account draft or approval", async (t) => {
  const x = await setup(t);
  await x.chooseScope(["owned-keep", "owned-new"]);
  await x.submit();
  assert.ok(x.host.id("access-review"));
  const original = x.view.props.state.services;
  x.view.props.state.services = [
    { name: "owned-keep" },
    { name: "owned-removed" },
  ];
  await flush();
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "access-review"),
    false,
  );
  x.view.props.state.services = original;
  await flush();
  await x.submit();
  assert.equal(x.requestedScopes.length, 1);
  await click(x.host.id("access-clear-removed"));
  await x.submit();
  assert.deepEqual(x.requestedScopes, [
    ["owned-keep", "owned-new"],
    ["owned-keep"],
  ]);
  assert.deepEqual(x.requestedRestrictions, [true, true]);
  assert.equal(x.executions(), 0);
});
test("catalogue changes during an approved edit preserve its original decision", async (t) => {
  const x = await setup(t);
  await x.chooseScope(["owned-new"]);
  await x.submit();
  const resume = x.pauseExecution();
  const dispatched = x.confirm();
  await flush();
  x.view.props.state.services = [];
  await flush();
  assert.ok(x.host.id("access-review"));
  resume();
  await dispatched;
  await flush();
  assert.equal(x.host.id("access-audit-receipt").text, "2".repeat(48));
  assert.equal(x.executions(), 1);
});

test("late scope preview cannot revive a withdrawn service or clear newly removed names", async (t) => {
  const x = await setup(t);
  await x.chooseScope(["owned-keep", "owned-new"]);
  const resume = x.pausePreview();
  const pending = x.submit();
  await flush();
  assert.equal(x.requestedScopes.length, 1);
  x.view.props.state.services = [{ name: "owned-keep" }];
  await flush();
  resume();
  await pending;
  await flush();
  assert.equal(
    x.host.nodes().some((n) => n.props.id === "access-review"),
    false,
  );
  const old = x.host.id("access-clear-removed").props.onClick;
  x.view.props.state.services = [];
  await flush();
  await old();
  await flush();
  assert.ok(x.host.id("access-clear-removed"));
  assert.equal(x.executions(), 0);
});

for (const family of ["scope", "credential"] as const) {
  test(
    family +
      " review requires explicit resolution before changing account or editor",
    async (t) => {
      const outcomes = [
        new Error("plan_missing"),
        new CancelError("approval_consumed"),
        new CancelError("connection_unknown"),
        { ok: false },
        { ok: true, extra: true },
        family === "scope" ? { ok: true } : new CancelError("plan_missing"),
      ];
      const attempts = outcomes.length;
      const x = await setup(t, async () => {
        const outcome = outcomes.shift();
        if (outcome instanceof Error) throw outcome;
        return outcome;
      });
      const button = (text: string) =>
        x.host.nodes().find((n) => n.type === "button" && n.text === text)!;
      const otherAccount = button(messages.en.accountAccessEdit);
      if (family === "scope") {
        await x.chooseScope(["owned-new"]);
        await x.submit();
      } else {
        await click(button(messages.en.accountPasswordChange));
        await set(
          x.host.id("credential-current-password"),
          "original owned fixture",
        );
        await set(
          x.host.id("credential-new-password"),
          "replacement owned fixture",
        );
        await set(
          x.host.id("credential-confirm-password"),
          "replacement owned fixture",
        );
        await x.host
          .nodes()
          .find((n) => n.type === "form")!
          .props.onSubmit({ preventDefault() {} });
        await flush();
      }
      const review = family === "scope" ? "access-review" : "credential-review";
      assert.ok(x.host.id(review));
      for (const switcher of new Set([
        button(messages.en.accountCreate),
        button(messages.en.accountPasswordChange),
        button(messages.en.accountAccessEdit),
        otherAccount,
      ])) {
        assert.equal(switcher.props.disabled, true);
        await click(switcher);
        assert.ok(x.host.id(review));
      }
      assert.deepEqual(x.cancellations, []);
      for (let attempt = 1; attempt <= attempts; attempt++) {
        const cancel = button(messages.en.cancel);
        assert.equal(cancel.props.disabled, false);
        await click(cancel);
        assert.equal(x.cancellations.length, attempt);
        assert.deepEqual(x.cancellations.at(-1), [
          "account/" + family + "-cancel",
          (family === "scope" ? "1" : "3").repeat(48),
        ]);
        if (attempt < attempts) assert.ok(x.host.id(review));
      }
      assert.equal(
        x.host.nodes().some((n) => n.props.id === review),
        false,
      );
      assert.equal(otherAccount.props.disabled, false);
      await click(otherAccount);
      assert.equal(otherAccount.props["aria-pressed"], true);
      assert.equal(x.executions(), 0);
    },
  );
}
test("an old missing cancellation cannot update a replacement management context", async (t) => {
  let refuse!: (e: Error) => void;
  const x = await setup(
    t,
    () =>
      new Promise((_, reject) => {
        refuse = reject;
      }),
  );
  await x.chooseScope(["owned-new"]);
  await x.submit();
  const pending = click(
    x.host
      .nodes()
      .find((n) => n.type === "button" && n.text === messages.en.cancel)!,
  );
  await flush();
  x.view.props.state = {
    ...x.view.props.state,
    ownerStamp: "different-owned-manager",
  };
  await flush();
  refuse(new CancelError("plan_missing"));
  await pending;
  assert.equal(
    x.host.nodes().some((n) => n.props.role === "alert"),
    false,
  );
  assert.equal(x.executions(), 0);
  assert.equal(x.cancellations.length, 1);
});

for (const fault of ["offline", "older", "newer", "empty", "broken"]) {
  test(
    "A failed account list pauses scope edits until a matching refresh: " +
      fault,
    async (t) => {
      const x = await setup(t);
      await x.chooseScope(["owned-new"]);
      await set(x.host.id("access-password"), "discarded fixture proof");
      const form = x.host.nodes().find((n) => n.type === "form")!;
      x.list(() => {
        if (fault === "offline") throw Error("offline");
        return {
          accounts:
            fault === "empty"
              ? []
              : fault === "broken"
                ? [owner, owner]
                : [owner, target],
          identityVersion: fault === "older" ? 2 : fault === "newer" ? 4 : 3,
        };
      });
      await x.reload();
      await form.props.onSubmit({ preventDefault() {} });
      await flush();
      assert.deepEqual(x.requestedScopes, []);
      assert.ok(x.host.nodes().some((n) => n.props.role === "alert"));
      assert.ok(
        x.host
          .nodes()
          .filter(
            (n) =>
              n.type === "button" && n.text === messages.en.accountAccessEdit,
          )
          .every((n) => n.props.disabled),
      );
      x.list();
      await x.reload();
      if (fault === "newer") {
        // A returning v3 list must not revive editing after we observed v4.
        await form.props.onSubmit({ preventDefault() {} });
        await flush();
        assert.deepEqual(x.requestedScopes, []);
        assert.ok(x.host.id("access-services").parent?.props.disabled);
        await x.change(target);
      }
      assert.equal(x.host.id("access-password").value, "");
      await x.submit();
      assert.deepEqual(x.requestedScopes, [["owned-new"]]);
      assert.equal(x.executions(), 0);
    },
  );
}
test("A failed list invalidates an unsubmitted scope confirmation, never replaying it after refresh", async (t) => {
  const x = await setup(t);
  await x.chooseScope(["owned-new"]);
  await x.submit();
  const old = x.host
    .nodes()
    .find((n) => n.type === "button" && n.text === messages.en.execute)!;
  x.list(() => {
    throw Error("offline");
  });
  await x.reload();
  await click(old);
  assert.equal(x.executions(), 0);
  x.list();
  await x.reload();
  assert.ok(!x.host.nodes().some((n) => n.props.id === "access-review"));
  await click(old);
  assert.equal(x.executions(), 0);
});
test("Account list failure retires unsubmitted reauthentication but preserves the selected target", async (t) => {
  const x = await setup(t, async () => ({ ok: true }));
  await click(
    x.host
      .nodes()
      .find(
        (n) =>
          n.type === "button" && n.text === messages.en.accountPasswordChange,
      )!,
  );
  await set(x.host.id("credential-current-password"), "owned fixture proof");
  x.list(() => {
    throw Error("offline");
  });
  await x.reload();
  assert.ok(
    !x.host.nodes().some((n) => n.props.id === "credential-current-password"),
  );
  x.list();
  await x.reload();
  assert.equal(x.host.id("credential-current-password").value, "");
  assert.ok(
    x.host.nodes().some((n) => n.type === "code" && n.text === target.username),
  );
  assert.equal(x.executions(), 0);
});
test("A late failed list cannot suspend a fresh manager's account table", async (t) => {
  const x = await setup(t);
  const old = Promise.withResolvers<unknown>();
  x.list(() => old.promise);
  const pending = x.reload();
  await flush();
  x.list();
  x.view.props.state = { ...x.view.props.state, ownerStamp: "new-manager" };
  await flush();
  old.reject(Error("offline"));
  await pending;
  assert.ok(!x.host.nodes().some((n) => n.props.role === "alert"));
  assert.ok(
    x.host
      .nodes()
      .some(
        (n) =>
          n.type === "button" &&
          n.text === messages.en.accountAccessEdit &&
          !n.props.disabled,
      ),
  );
  assert.equal(x.executions(), 0);
});

test("An unavailable list cannot drop an already submitted scope receipt or replay it when the list recovers", async (t) => {
  const x = await setup(t);
  await x.chooseScope(["owned-new"]);
  await x.submit();
  const resolve = x.pauseExecution();
  const sent = x.confirm();
  await flush();
  assert.equal(x.executions(), 1);
  x.list(() => {
    throw Error("offline");
  });
  x.view.props.state.version++;
  await flush();
  assert.ok(x.host.id("access-review"));
  resolve();
  await sent;
  await flush();
  assert.equal(x.host.id("access-audit-receipt").text, "2".repeat(48));
  assert.ok(!x.host.nodes().some((n) => n.props.id === "access-review"));
  x.list();
  x.view.props.state.identityVersion = 4;
  await flush();
  assert.equal(x.host.id("access-audit-receipt").text, "2".repeat(48));
  assert.equal(x.executions(), 1);
  assert.deepEqual(x.requestedScopes, [["owned-new"]]);
});
test("A newer read-only list must rebase a draft when its matching state arrives", async (t) => {
  const x = await setup(t);
  await x.chooseScope(["owned-new"]);
  const changed = {
    ...target,
    serviceNames: ["owned-keep"],
    revision: 2,
    authVersion: 2,
  };
  x.list(() => ({ identityVersion: 4, accounts: [owner, changed] }));
  await x.reload();
  assert.ok(
    x.host.nodes().some((n) => n.type === "td" && n.text === "owned-keep"),
  );
  assert.ok(x.host.id("access-services").parent?.props.disabled);
  x.list();
  await x.change(changed);
  await x.submit();
  assert.deepEqual(x.requestedScopes, []);
  assert.equal(x.executions(), 0);
});

for (const field of ["ownerStamp", "sessionStamp"]) {
  test(
    "Highest seen account list revision is private to the current " + field,
    async (t) => {
      const x = await setup(t);
      await x.chooseScope(["owned-new"]);
      x.list(() => ({ identityVersion: 4, accounts: [owner, target] }));
      await x.reload();
      assert.ok(x.host.id("access-services").parent?.props.disabled);
      const old = Promise.withResolvers<unknown>();
      x.list(() => old.promise);
      const late = x.reload();
      await flush();
      x.list();
      x.view.props.state = { ...x.view.props.state, [field]: "b".repeat(64) };
      await flush();
      old.resolve({ identityVersion: 5, accounts: [owner, target] });
      await late;
      await x.reload();
      assert.ok(!x.host.nodes().some((n) => n.props.role === "alert"));
      const first = x.host
        .nodes()
        .find(
          (n) =>
            n.type === "button" && n.text === messages.en.accountAccessEdit,
        )!;
      assert.equal(first.props.disabled, false);
      assert.equal(first.props["aria-pressed"], true);
      assert.ok(!x.host.nodes().some((n) => n.props.id === "access-services"));
      assert.deepEqual(x.requestedScopes, []);
    },
  );
}
