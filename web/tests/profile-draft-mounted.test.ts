import assert from "node:assert/strict";
import test from "node:test";
import { click, flush, harness, set } from "./auth-static-harness.ts";

test("discard self-profile draft restores the latest verified name and clears the unapplied password locally", async (t) => {
  const calls: string[] = [];
  let saved = "Existing 演示名";
  let identityVersion = 3;
  const host = harness(async (path) => {
    calls.push(path);
    assert.equal(
      path,
      "account/profile",
      "local draft discard must never write",
    );
    return {
      username: "owned-viewer",
      displayName: saved,
      revision: identityVersion - 2,
      identityVersion,
      jobs: [],
      more: false,
    };
  });
  const view = host.mount("ProfileView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    state: { version: 2, identityVersion, canEditProfile: true },
  });
  t.after(() => view.app.unmount());
  const reread = async (name: string) => {
    saved = name;
    view.props.state = {
      ...view.props.state,
      identityVersion: ++identityVersion,
    };
    await flush();
  };
  await flush();
  assert.equal(host.id("profile-name").value, saved);
  await set(host.id("profile-name"), "Unsubmitted name");
  await reread("Latest 已保存");
  assert.equal(host.id("profile-name").value, "Unsubmitted name");
  await set(host.id("profile-password"), "owned proof only");
  const button = host.id("profile-discard-draft");
  button.focus();
  const before = calls.slice();
  await click(button);
  assert.equal(host.id("profile-name").value, "Latest 已保存");
  assert.equal(host.id("profile-password").value, "");
  assert.equal(host.focused, "profile-name");
  assert.deepEqual(calls, before);
  assert.equal(
    host.nodes().some((n) => n.props.id === "profile-discard-draft"),
    false,
  );
  await reread("A later saved name");
  assert.equal(host.id("profile-name").value, "A later saved name");
});

test("returning after identity changes reads the current profile rather than keeping a disabled stale form", async (t) => {
  const calls: string[] = [];
  let current = 3;
  const host = harness(async (path) => {
    calls.push(path);
    assert.equal(path, "account/profile");
    return {
      username: "owned-viewer",
      displayName: "Saved " + current,
      revision: current - 2,
      identityVersion: current,
      jobs: [],
      more: false,
    };
  });
  const view = host.mount("ProfileView.vue", {
    locale: "en",
    active: true,
    blocked: false,
    state: { version: 2, identityVersion: current, canEditProfile: true },
  });
  t.after(() => view.app.unmount());
  const changeOffPage = async () => {
    view.props.active = false;
    await flush();
    view.props.state = { ...view.props.state, identityVersion: ++current };
    await flush();
    assert.equal(calls.length, current - 3, "no hidden traffic");
    view.props.active = true;
    await flush();
    assert.equal(calls.length, current - 2);
    assert.equal(
      host.nodes().find((n) => n.type === "fieldset")?.props.disabled,
      false,
    );
  };
  await flush();
  assert.equal(host.id("profile-name").value, "Saved 3");
  await changeOffPage();
  assert.equal(host.id("profile-name").value, "Saved 4");
  await set(host.id("profile-name"), "My draft");
  await set(host.id("profile-password"), "discarded proof");
  await changeOffPage();
  assert.equal(host.id("profile-name").value, "My draft");
  assert.equal(host.id("profile-password").value, "");
  await host
    .nodes()
    .find((n) => n.type === "form")!
    .props.onSubmit({ preventDefault() {} });
  await flush();
  assert.equal(
    calls.length,
    3,
    "the previous identity proof cannot authorize this draft",
  );
  await click(host.id("profile-discard-draft"));
  assert.equal(host.id("profile-name").value, "Saved 5");
  assert.deepEqual(calls, Array(3).fill("account/profile"));
});

test("unchanged return reuses a draft; logout retires a pending read before a different account mounts", async (t) => {
  const calls: string[] = [];
  const snapshot = (username: string, identityVersion: number) => ({
    username,
    displayName: username + " saved",
    revision: 1,
    identityVersion,
    jobs: [],
    more: false,
  });
  let release!: () => void;
  let who = "first-user";
  const host = harness(async (path) => {
    calls.push(path);
    assert.equal(path, "account/profile");
    if (calls.length === 2)
      return new Promise((resolve) => {
        release = () => resolve(snapshot("first-user", 4));
      });
    return snapshot(who, 3);
  });
  const mount = () =>
    host.mount("ProfileView.vue", {
      locale: "en",
      active: true,
      blocked: false,
      state: {
        canEditProfile: true,
        version: 2,
        identityVersion: 3,
        sessionStamp: who,
      },
    });
  const first = mount();
  await flush();
  await set(host.id("profile-name"), "uncommitted");
  first.props.active = false;
  await flush();
  first.props.active = true;
  await flush();
  assert.equal(host.id("profile-name").value, "uncommitted");
  assert.equal(calls.length, 1);
  first.props.active = false;
  await flush();
  first.props.state = { ...first.props.state, identityVersion: 4 };
  await flush();
  first.props.active = true;
  await flush();
  assert.equal(calls.length, 2);
  assert.equal(
    host.nodes().find((n) => n.type === "fieldset")?.props.disabled,
    true,
  );
  first.app.unmount();
  who = "second-user";
  const second = mount();
  t.after(() => second.app.unmount());
  await flush();
  release();
  await flush();
  assert.equal(host.id("profile-name").value, "second-user saved");
  assert.equal(host.id("profile-password").value, "");
  assert.deepEqual(calls, Array(3).fill("account/profile"));
});
