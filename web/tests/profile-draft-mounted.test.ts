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
