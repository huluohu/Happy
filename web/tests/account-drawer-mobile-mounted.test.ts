/* eslint-disable @typescript-eslint/no-explicit-any -- Vue host nodes provide a controlled mobile DOM. */
import test from "node:test";
import assert from "node:assert/strict";
import { harness, flush, click } from "./auth-static-harness.ts";
import { messages } from "../src/locales.ts";

async function mobile(
  t: test.TestContext,
  variant:
    | "owner"
    | "viewer"
    | "writeBlocked"
    | "unverified"
    | "bootstrap" = "owner",
) {
  const style = { overflow: "auto" };
  const calls: string[] = [];
  let stamp = "a".repeat(64);
  let owner = "b".repeat(64);
  let signedOut = false;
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
      if (path === "logout") {
        signedOut = true;
        return {};
      }
      if (path === "state" && signedOut) throw new Error("logged out");
      if (path === "state")
        return {
          sessionStamp: stamp,
          ownerStamp: owner,
          identityVersion: 2,
          schema: 27,
          writeBlocked: variant === "writeBlocked",
          version: 1,
          appliedVersion: 1,
          canEditProfile: true,
          services: [],
          snapshots: [],
          jobs: [],
          audit: [],
          runtime: {},
        };
      if (path === "account/me") {
        if (variant === "unverified") throw new Error("not verified");
        return {
          identity: {
            label: "Alex",
            role: variant === "viewer" ? "viewer" : "owner",
            kind: variant === "bootstrap" ? "bootstrap-token" : "local-account",
            username: variant === "bootstrap" ? "" : "alex",
            scoped: false,
          },
          capabilities: {
            profileEdit: variant !== "bootstrap",
            accountsManage: variant === "owner",
            sessionsManage: variant !== "bootstrap",
          },
          session: {
            stamp,
            expiresAt: new Date(Date.now() + 60000).toISOString(),
          },
        };
      }
      throw new Error("unexpected request " + path);
    },
    undefined,
    {
      components: [
        "./NavigationShell.vue",
        "./NavigationIcon.vue",
        "./AccountMenu.vue",
        "./PasskeyManagement.vue",
      ],
      imports: {
        "./passkey-api": {
          passkeyRequest: async (action: string, body: unknown) => {
            if (action === "mode") return { available: true };
            calls.push("passkey/" + action);
            assert.equal(action, "devices", "menu may only read own inventory");
            assert.equal(body, undefined);
            return {
              available: true,
              version: 1,
              identityVersion: 2,
              origin: "https://management.test",
              rpId: "management.test",
              devices: [],
            };
          },
        },
      },
      expose: [
        "prefs",
        "busy",
        "tab",
        "fileView",
        "fileDiscardResult",
        "refresh",
      ],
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
    items,
    async replaceAccount() {
      stamp = "f".repeat(64);
      owner = "e".repeat(64);
      await r.refresh();
      await flush();
    },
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

for (const variant of [
  "owner",
  "viewer",
  "writeBlocked",
  "unverified",
  "bootstrap",
] as const) {
  test(
    "current account menu exposes only existing self passkey management: " +
      variant,
    async (t) => {
      const x = await mobile(t, variant);
      await x.open();
      const text = (n: ReturnType<typeof x.items>[number]) =>
        n.children.map((c) => c.text).join("") + (n.text ?? "");
      const entry = x
        .items()
        .find((n) => text(n).trim() === messages.en.navPasskey);
      if (variant !== "owner" && variant !== "viewer") {
        assert.ok(!entry);
        assert.equal(x.r.tab.value, "files");
        assert.ok(!x.calls.some((action) => action.startsWith("passkey")));
        return;
      }
      assert.ok(entry);
      assert.equal(
        x.items().some((n) => text(n).trim() === messages.en.accounts),
        variant === "owner",
      );
      await click(entry);
      await flush();
      assert.equal(x.r.tab.value, "passkey");
      assert.equal(x.main.inert, false);
      assert.ok(x.h.id("passkey-heading"));
      assert.deepEqual(
        x.calls.filter((name) => name.startsWith("passkey/")),
        ["passkey/devices"],
      );
    },
  );
}

for (const action of ["replace", "logout"] as const) {
  test("old self passkey menu entry expires on " + action, async (t) => {
    const x = await mobile(t);
    await x.open();
    const stale = x
      .items()
      .find((n) =>
        n.children.some((c) => c.text?.trim() === messages.en.navPasskey),
      )!;
    assert.ok(stale);
    if (action === "logout") {
      x.r.tab.value = "overview";
      await flush();
      await click(x.account);
      await x.press(messages.en.signOut);
      await flush();
      assert.equal(x.calls.filter((name) => name === "logout").length, 1);
      assert.ok(!x.h.nodes().some((n) => n.props.id === "account-trigger"));
    } else {
      await x.replaceAccount();
      assert.equal(x.calls.filter((name) => name === "account/me").length, 2);
      assert.notEqual(x.h.id("account-trigger"), x.account);
    }
    await click(stale);
    await flush();
    assert.notEqual(x.r.tab.value, "passkey");
    assert.ok(!x.calls.some((name) => name.startsWith("passkey")));
  });
}
