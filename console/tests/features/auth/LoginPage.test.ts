import { afterEach, describe, expect, it, vi } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import LoginPage from "../../../src/features/auth/LoginPage.vue";
import { useSession } from "../../../src/app/session";
import {
  profile,
  publicSettings,
  render,
  sentTo,
  serveRoutes,
} from "../../support/harness";

async function show(table: Record<string, unknown> = {}, path = "/login") {
  const fetchMock = serveRoutes({
    "/api/auth/mode": { kind: "local-account" },
    "/api/settings/public": publicSettings,
    "/api/account/me": { status: 401 },
    "/api/login": { ok: true },
    ...table,
  });
  const { wrapper, router } = await render(LoginPage, path);
  await useSession().load();
  return { wrapper, router, fetchMock };
}

async function signIn(
  wrapper: VueWrapper,
  username = "admin",
  password = "violet lantern river stone",
) {
  await wrapper.get("input[name='username']").setValue(username);
  await wrapper.get("input[name='password']").setValue(password);
  await wrapper.get("form").trigger("submit");
  await flushPromises();
}

describe("the sign-in page", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("names the instance and asks for an account", async () => {
    const { wrapper } = await show();
    expect(wrapper.get("h1").text()).toBe("登录");
    expect(wrapper.text()).toContain("Happy");
    expect(wrapper.get('[type="submit"]').text()).toBe("登录");
    expect(
      wrapper.get("input[name='password']").attributes("autocomplete"),
    ).toBe("current-password");
    expect(wrapper.text()).toContain("保持登录 30 天");
  });

  it("signs in and goes back to the page that asked", async () => {
    const { wrapper, router, fetchMock } = await show(
      { "/api/account/me": profile },
      "/login?redirect=/system/members",
    );
    await signIn(wrapper);
    expect(sentTo(fetchMock, "/api/login")).toEqual({
      username: "admin",
      password: "violet lantern river stone",
    });
    expect(router.currentRoute.value.fullPath).toBe("/system/members");
  });

  it("asks to be kept signed in only when the box is ticked", async () => {
    const { wrapper, fetchMock } = await show({ "/api/account/me": profile });
    await wrapper.get("input[name='remember']").setValue(true);
    await signIn(wrapper);
    expect(sentTo(fetchMock, "/api/login")).toEqual({
      username: "admin",
      password: "violet lantern river stone",
      remember: true,
    });
  });

  it("asks the instance again before signing in when the page has been open a while", async () => {
    const { wrapper, fetchMock } = await show({ "/api/account/me": profile });
    useSession().modeReadAt = Date.now() - 10 * 60_000;
    const before = fetchMock.mock.calls.length;
    await signIn(wrapper);
    const since = fetchMock.mock.calls
      .slice(before)
      .map(([url]) => String(url));
    const asked = since.findIndex((url) => url.includes("/api/auth/mode"));
    expect(asked).toBeGreaterThanOrEqual(0);
    expect(asked).toBeLessThan(
      since.findIndex((url) => url.includes("/api/login")),
    );
  });

  it("says one thing for a wrong username or password, and clears the password", async () => {
    const { wrapper, router } = await show({ "/api/login": { status: 401 } });
    await signIn(wrapper, "admin", "wrong synthetic password");
    expect(wrapper.get('[role="alert"]').text()).toBe(
      "用户名或密码不对，请检查后重试。",
    );
    expect(
      (wrapper.get("input[name='password']").element as HTMLInputElement).value,
    ).toBe("");
    expect(router.currentRoute.value.fullPath).toBe("/login");
    await signIn(wrapper, "nobody-here", "violet lantern river stone");
    expect(wrapper.get('[role="alert"]').text()).toBe(
      "用户名或密码不对，请检查后重试。",
    );
  });

  it("says when there were too many attempts", async () => {
    const { wrapper } = await show({
      "/api/login": { status: 429, body: { code: "rate_limited" } },
    });
    await signIn(wrapper);
    expect(wrapper.get('[role="alert"]').text()).toBe(
      "尝试次数太多，请一分钟后再试。",
    );
  });

  it("does not send an empty form", async () => {
    const { wrapper, fetchMock } = await show();
    await wrapper.get("form").trigger("submit");
    expect(sentTo(fetchMock, "/api/login")).toBeUndefined();
    expect(wrapper.findAll('[aria-invalid="true"]')).toHaveLength(2);
  });

  it("points the forgetful at the reset command, hidden until asked", async () => {
    const { wrapper } = await show();
    const forgot = wrapper.get("details");
    expect(forgot.get("summary").text()).toContain("忘记密码？");
    // The commands name the real tool; nothing here pretends to reset anything.
    expect(forgot.text()).toContain(
      "docker exec -it <容器名> happy account reset-password",
    );
    expect(forgot.text()).toContain("sudo happy account reset-password");
    // Closed to start; opening reveals them.
    expect(forgot.find(".body").isVisible()).toBe(false);
    await forgot.find("summary").trigger("click");
    expect(forgot.find(".body").isVisible()).toBe(true);
  });

  it("explains why the reader landed here", async () => {
    const { wrapper } = await show({}, "/login?reason=session-ended");
    expect(wrapper.text()).toContain("登录状态已结束，请重新登录。");
  });
});

// The two other ways in, beside the password.
describe("the other ways in", () => {
  afterEach(() => vi.unstubAllGlobals());

  const held = {
    id: "Y3JlZA",
    rawId: new Uint8Array([0x63, 0x72, 0x65, 0x64]).buffer,
    type: "public-key",
    authenticatorAttachment: "platform",
    getClientExtensionResults: () => ({}),
    response: {
      clientDataJSON: new Uint8Array([1]).buffer,
      authenticatorData: new Uint8Array([2]).buffer,
      signature: new Uint8Array([3]).buffer,
      userHandle: null,
    },
  };

  function browser(get: () => Promise<unknown>) {
    vi.stubGlobal("PublicKeyCredential", class {});
    Object.defineProperty(navigator, "credentials", {
      value: { create: vi.fn(), get: vi.fn(get) },
      configurable: true,
    });
  }

  const offered = {
    "/api/account/me": profile,
    "/api/passkey/mode": { available: true },
    "/api/passkey/login-begin": {
      id: "a".repeat(48),
      options: {
        publicKey: {
          challenge: "AQID",
          rpId: "localhost",
          allowCredentials: [],
        },
      },
    },
    "/api/passkey/login-finish": { ok: true },
    "/api/oidc/providers": [
      { providerID: "work-id", issuer: "https://id.example.com/" },
    ],
    "/api/oidc/begin": {
      url: "https://id.example.com/authorize?state=s1",
      state: "s1",
    },
  };

  const wayIn = (wrapper: VueWrapper, words: string) =>
    wrapper.findAll("button").find((button) => button.text().includes(words));

  it("offers neither while the browser cannot hold a passkey and no provider is listed", async () => {
    const { wrapper } = await show();
    await flushPromises();
    expect(wayIn(wrapper, "Passkey")).toBeUndefined();
    expect(wrapper.text()).not.toContain("或");
  });

  it("asks for the username before it asks the browser", async () => {
    browser(async () => held);
    const { wrapper, fetchMock } = await show(offered);
    await flushPromises();
    await wayIn(wrapper, "使用 Passkey")!.trigger("click");
    await flushPromises();
    expect(wrapper.text()).toContain("请先填写用户名。");
    expect(sentTo(fetchMock, "/api/passkey/login-begin")).toBeUndefined();
  });

  it("signs in with a passkey the browser holds", async () => {
    browser(async () => held);
    const { wrapper, router, fetchMock } = await show(
      offered,
      "/login?redirect=/system/passkey",
    );
    await flushPromises();
    await wrapper.get("input[name='username']").setValue("admin");
    await wayIn(wrapper, "使用 Passkey")!.trigger("click");
    await flushPromises();
    expect(sentTo(fetchMock, "/api/passkey/login-begin")).toEqual({
      username: "admin",
    });
    expect(sentTo(fetchMock, "/api/passkey/login-finish")).toMatchObject({
      attemptId: "a".repeat(48),
      response: { response: { signature: "Aw" } },
    });
    expect(router.currentRoute.value.fullPath).toBe("/system/passkey");
  });

  it("leaves for the provider the reader picks", async () => {
    const assign = vi
      .spyOn(window.location, "assign")
      .mockImplementation(() => undefined);
    const { wrapper, fetchMock } = await show(offered);
    await flushPromises();
    await wayIn(wrapper, "使用 work-id 继续")!.trigger("click");
    await flushPromises();
    expect(sentTo(fetchMock, "/api/oidc/begin")).toEqual({
      providerId: "work-id",
    });
    expect(assign).toHaveBeenCalledWith(
      "https://id.example.com/authorize?state=s1",
    );
    assign.mockRestore();
  });
});
