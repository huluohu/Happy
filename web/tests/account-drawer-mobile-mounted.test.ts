/* eslint-disable @typescript-eslint/no-explicit-any -- Vue host nodes provide a controlled mobile DOM. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";

async function mobile(t: test.TestContext) {
  const style = { overflow: "auto" };
  const calls: string[] = [];
  const stamp = "a".repeat(64);
  let escape: any;
  const doc = {
    body: { style },
    activeElement: null,
    documentElement: { style: { setProperty() {} } },
    getElementById: () => null,
    querySelector: () => null,
    addEventListener(name: string, cb: any, capture: boolean) {
      if (name === "keydown" && capture) escape = cb;
    },
    removeEventListener() {},
  };
  const h = harness(
    async (path) => {
      calls.push(path);
      if (path === "auth/mode") return { kind: "local-account" };
      if (path === "state")
        return {
          sessionStamp: stamp,
          ownerStamp: "b".repeat(64),
          identityVersion: 2,
          version: 1,
          appliedVersion: 1,
          canEditProfile: true,
          services: [],
          snapshots: [],
          jobs: [],
          audit: [],
          runtime: {},
        };
      if (path === "account/me")
        return {
          identity: {
            label: "Alex",
            role: "owner",
            kind: "local-account",
            username: "alex",
            scoped: false,
          },
          capabilities: {
            profileEdit: true,
            accountsManage: true,
            sessionsManage: true,
          },
          session: {
            stamp,
            expiresAt: new Date(Date.now() + 60000).toISOString(),
          },
        };
      throw new Error("unexpected request " + path);
    },
    undefined,
    {
      components: [
        "./NavigationShell.vue",
        "./NavigationIcon.vue",
        "./AccountMenu.vue",
      ],
      expose: ["prefs", "busy", "tab", "fileView", "fileDiscardResult"],
      globals: {
        document: doc,
        HTMLElement: { [Symbol.hasInstance]: () => true },
        window: {
          location: {
            origin: "http://management.test",
            hostname: "management.test",
          },
          innerHeight: 760,
          innerWidth: 390,
          matchMedia: () => ({
            matches: true,
            addEventListener() {},
            removeEventListener() {},
          }),
          addEventListener() {},
          removeEventListener() {},
        },
      },
    },
  );
  const items = () => h.nodes().filter((n) => n.props.role === "menuitem");
  h.component("AccountMenu.vue").updated = () => {
    const popup: any = h.nodes().find((n) => n.props.id === "account-popover");
    if (popup)
      Object.assign(popup, {
        querySelectorAll: items,
        scrollHeight: 290,
        offsetHeight: 290,
        clientHeight: 290,
      });
  };
  const v = h.mount("App.vue");
  t.after(() => v.app.unmount());
  await flush();
  const r = v.exposed.value.testState;
  r.prefs.locale = "en";
  r.tab.value = "files";
  await flush();
  const drawer: any = h.id("main-navigation");
  const main: any = h.nodes().find((n) => n.type === "main");
  main.inert = false;
  main.classList = { contains: () => false };
  drawer.parentElement = { children: [drawer, main] };
  const trigger = h
    .nodes()
    .find((n) => n.props["aria-controls"] === "main-navigation")!;
  const focus = trigger.focus;
  let restored = 0;
  trigger.focus = () => {
    restored++;
    focus();
  };
  const account: any = h.id("account-trigger");
  account.getBoundingClientRect = () => ({ top: 680, bottom: 730, right: 315 });
  const open = async () => {
    await click(trigger);
    assert.equal(style.overflow, "hidden");
    assert.equal(main.inert, true);
    await click(account);
    assert.ok(items().length > 0);
  };
  const press = async (label: string) => {
    const button = items().find(
      (n) =>
        n.children.some((c) => c.text?.trim() === label) ||
        n.text?.trim() === label,
    );
    assert.ok(button, label);
    await click(button);
  };
  return {
    h,
    r,
    calls,
    restored: () => restored,
    style,
    main,
    trigger,
    account,
    open,
    press,
    escape: () =>
      escape({
        key: "Escape",
        preventDefault() {},
        stopImmediatePropagation() {},
      }),
  };
}

for (const action of ["profile", "signOut"] as const)
  test(
    "mobile account drawer releases a pending file confirmation before " +
      action,
    async (t) => {
      const x = await mobile(t);
      let id = 0;
      const observed: unknown[] = [];
      x.r.fileView.value.requestDiscard = (request: number) => {
        id = request;
        observed.push(x.style.overflow, x.main.inert);
        return true;
      };
      await x.open();
      await x.press(messages.en[action]);
      assert.ok(id > 0);
      assert.deepEqual(observed, ["auto", false]);
      assert.equal(x.restored(), 1);
      assert.equal(x.trigger.props["aria-expanded"], false);
      assert.equal(x.r.tab.value, "files");
      x.r.fileDiscardResult("keep", id);
      await flush();
      assert.equal(x.r.tab.value, "files");
      assert.equal(x.calls.includes("logout"), false);
    },
  );

test("current destination also dismisses the account drawer", async (t) => {
  const x = await mobile(t);
  x.r.tab.value = "settings";
  await flush();
  await x.open();
  await x.press(messages.en.accountPreferences);
  assert.equal(x.r.tab.value, "settings");
  assert.equal(x.trigger.props["aria-expanded"], false);
  assert.equal(x.main.inert, false);
  assert.equal(x.style.overflow, "auto");
});

test("session details, back, disabled signout and Escape stay in the drawer", async (t) => {
  const x = await mobile(t);
  x.r.busy.value = true;
  await x.open();
  await x.press(messages.en.signOut);
  assert.equal(x.calls.includes("logout"), false);
  assert.equal(x.account.props["aria-expanded"], true);
  await x.press(messages.en.accountCurrentSession);
  assert.equal(x.h.id("account-popover").props.role, "dialog");
  assert.equal(x.main.inert, true);
  await click(x.h.nodes().find((n) => n.text === messages.en.accountBack)!);
  assert.equal(x.account.props["aria-expanded"], true);
  x.escape();
  await flush();
  assert.equal(x.account.props["aria-expanded"], false);
  assert.equal(x.h.focused, "account-trigger");
  assert.equal(x.trigger.props["aria-expanded"], true);
  assert.equal(x.main.inert, true);
  assert.equal(x.style.overflow, "hidden");
  assert.equal(x.restored(), 0);
});

test("session list waits for an explicit discard and continues to the selected destination", async (t) => {
  const x = await mobile(t);
  let id = 0;
  x.r.fileView.value.requestDiscard = (request: number) => {
    if (id) return false;
    id = request;
    return true;
  };
  await x.open();
  await x.press(messages.en.accountCurrentSession);
  await click(
    x.h
      .nodes()
      .find(
        (n) =>
          n.props.class === "account-back" && n.text === messages.en.sessions,
      )!,
  );
  assert.ok(id > 0);
  assert.equal(x.r.tab.value, "files");
  assert.equal(x.main.inert, false);
  assert.equal(x.style.overflow, "auto");
  x.r.fileDiscardResult("discard", id);
  await flush();
  assert.equal(x.r.tab.value, "sessions");
  assert.equal(x.calls.includes("logout"), false);
});
