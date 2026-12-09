import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";
import type { ProfileState } from "../src/profile-model.ts";

test("Refresh can resolve a lost rename from its unique own-profile receipt without relying on aggregate jobs", async (t) => {
  const account = {
    id: "a".repeat(64),
    username: "owned-viewer",
    displayName: "Original owned viewer",
    role: "viewer",
    scoped: true,
    serviceNames: ["owned-service"],
    disabled: false,
    deleted: false,
    revision: 1,
    authVersion: 1,
  };
  const after = {
    ...account,
    displayName: "Confirmed personal name",
    revision: 2,
  };
  const id = "1".repeat(48);
  const job = {
    id: "2".repeat(48),
    planId: id,
    status: "succeeded",
    at: new Date().toISOString(),
  };
  let state: ProfileState = {
    username: account.username,
    displayName: account.displayName,
    revision: 1,
    identityVersion: 3,
    jobs: [],
    more: false,
  };
  const requests: string[] = [];
  const tracked: string[] = [];
  let drop!: () => void;
  let holdRead = false;
  let releaseRead!: (snapshot: ProfileState) => void;
  class FixtureAPIError extends Error {
    readonly code = "connection_unknown";
  }
  const host = harness(
    async (path) => {
      requests.push(path);
      if (path === "account/profile") {
        if (holdRead)
          return new Promise<ProfileState>((resolve) => {
            releaseRead = resolve;
          });
        return state;
      }
      if (path === "account/profile-preview")
        return {
          id,
          actor: account.id,
          operation: "identity.profile",
          version: 7,
          identityVersion: 3,
          before: account,
          after,
          digest: "c".repeat(64),
          expires: new Date(Date.now() + 60_000).toISOString(),
        };
      assert.equal(path, "account/profile-execute");
      return new Promise((_resolve, reject) => {
        drop = () => reject(new FixtureAPIError());
      });
    },
    undefined,
    { api: { APIError: FixtureAPIError } },
  );
  const view = host.mount("ProfileView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    state: {
      version: 7,
      identityVersion: 3,
      canEditProfile: true,
      canManageAccounts: false,
      sessionStamp: "a".repeat(64),
      jobs: [],
    },
    onReceipt: (receipt: string) => tracked.push(receipt),
  });
  t.after(() => view.app.unmount());
  const named = (text: string) =>
    host.nodes().find((n) => n.type === "button" && n.text === text)!;
  const review = () =>
    host.nodes().some((n) => n.props.id === "profile-review");
  await flush();
  await set(host.id("profile-name"), after.displayName);
  await set(host.id("profile-password"), "synthetic owned reauthentication");
  await host
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.ok(review());
  const confirmation = click(named(messages.en.execute));
  await flush();
  drop();
  await confirmation;
  await flush();
  assert.deepEqual(tracked, [id]);
  assert.ok(review());
  // An aggregate hit can request a self-profile read but must not settle alone.
  view.props.state = { ...view.props.state, jobs: [job] };
  await flush();
  assert.ok(review());
  assert.deepEqual(tracked, [id]);
  state = {
    ...state,
    displayName: after.displayName,
    revision: 2,
    identityVersion: 4,
    jobs: [{ ...job, planId: "3".repeat(48) }],
  };
  await click(named(messages.en.refresh));
  assert.ok(review());
  state = { ...state, jobs: [job, job] };
  await click(named(messages.en.refresh));
  assert.ok(review());
  assert.deepEqual(tracked, [id]);
  state = { ...state, jobs: [job] };
  holdRead = true;
  const previousRead = click(named(messages.en.refresh));
  await flush();
  view.props.state = {
    ...view.props.state,
    sessionStamp: "b".repeat(64),
  };
  await flush();
  holdRead = false;
  releaseRead(state);
  await previousRead;
  await flush();
  assert.ok(
    review(),
    "a prior-session response is not current receipt evidence",
  );
  assert.deepEqual(tracked, [id]);
  await click(named(messages.en.refresh));
  assert.equal(review(), false);
  assert.deepEqual(tracked, [id, ""]);
  assert.equal(host.id("profile-name").value, after.displayName);
  assert.ok(
    host
      .nodes()
      .some(
        (n) => n.props.role === "status" && n.text === messages.en.succeeded,
      ),
  );
  assert.equal(
    requests.filter((path) => path === "account/profile-execute").length,
    1,
  );
});
