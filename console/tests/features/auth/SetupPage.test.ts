import { afterEach, describe, expect, it, vi } from "vitest";
import { flushPromises, type VueWrapper } from "@vue/test-utils";
import SetupPage from "../../../src/features/auth/SetupPage.vue";
import { parsePublicSettings, useSession } from "../../../src/app/session";
import {
  profile,
  publicSettings,
  render,
  sentTo,
  serveRoutes,
} from "../../support/harness";

const password = "violet lantern river stone";

async function show(table: Record<string, unknown> = {}, path = "/setup") {
  const fetchMock = serveRoutes({
    "/api/auth/mode": { kind: "setup" },
    "/api/settings/public": publicSettings,
    "/api/setup": { ok: true },
    "/api/account/me": profile,
    ...table,
  });
  const { wrapper, router } = await render(SetupPage, path);
  useSession().settings = parsePublicSettings(publicSettings);
  return { wrapper, router, fetchMock };
}

async function fill(wrapper: VueWrapper, values: Record<string, string>) {
  for (const [name, value] of Object.entries(values))
    await wrapper.get(`input[name="${name}"]`).setValue(value);
}

const complete = {
  username: "admin",
  displayName: "管理员",
  password,
  confirm: password,
};

describe("the setup page", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("says what it is and what anyone could do here", async () => {
    const { wrapper } = await show();
    expect(wrapper.get("h1").text()).toBe("初始化设置");
    expect(wrapper.text()).toContain("首次使用");
    expect(wrapper.text()).toContain("能打开这个地址的人都可以完成初始化");
    expect(wrapper.get('[type="submit"]').text()).toBe("完成设置并进入");
    expect(
      wrapper.get("input[name='password']").attributes("autocomplete"),
    ).toBe("new-password");
  });

  it("creates the owner and goes straight in", async () => {
    const { wrapper, router, fetchMock } = await show();
    await fill(wrapper, complete);
    await wrapper.get("form").trigger("submit");
    await flushPromises();
    expect(sentTo(fetchMock, "/api/setup")).toEqual({
      username: "admin",
      displayName: "管理员",
      password,
      confirm: password,
    });
    expect(router.currentRoute.value.fullPath).toBe("/overview");
    expect(useSession().signedIn).toBe(true);
  });

  it("does not send when the two passwords differ", async () => {
    const { wrapper, fetchMock } = await show();
    await fill(wrapper, { ...complete, confirm: `${password}!` });
    await wrapper.get("form").trigger("submit");
    await flushPromises();
    expect(sentTo(fetchMock, "/api/setup")).toBeUndefined();
    expect(wrapper.text()).toContain("两次输入的密码不一致");
  });

  it("does not send a password shorter than the instance asks, and says how long", async () => {
    const { wrapper, fetchMock } = await show();
    await fill(wrapper, { ...complete, password: "short", confirm: "short" });
    await wrapper.get("form").trigger("submit");
    await flushPromises();
    expect(sentTo(fetchMock, "/api/setup")).toBeUndefined();
    expect(wrapper.text()).toContain("密码太短，至少需要 12 个字符。");
  });

  it("does not send a username the server would refuse", async () => {
    const { wrapper, fetchMock } = await show();
    await fill(wrapper, { ...complete, username: "Alice" });
    await wrapper.get("form").trigger("submit");
    await flushPromises();
    expect(sentTo(fetchMock, "/api/setup")).toBeUndefined();
    expect(wrapper.text()).toContain("用户名不符合要求");
    expect(
      wrapper.get("input[name='username']").attributes("aria-invalid"),
    ).toBe("true");
  });

  it("shows a refusal under the field it concerns", async () => {
    const { wrapper } = await show({
      "/api/setup": { status: 400, body: { code: "password_blocked" } },
    });
    await fill(wrapper, complete);
    await wrapper.get("form").trigger("submit");
    await flushPromises();
    expect(wrapper.text()).toContain("这个密码太常见");
    expect(
      wrapper.get("input[name='password']").attributes("aria-invalid"),
    ).toBe("true");
  });

  it("goes to sign-in, with a word, when setup was finished already", async () => {
    const { wrapper, router } = await show({ "/api/setup": { status: 404 } });
    await fill(wrapper, complete);
    await wrapper.get("form").trigger("submit");
    await flushPromises();
    expect(router.currentRoute.value.fullPath).toBe(
      "/login?reason=already-set-up",
    );
  });

  it("says when the instance cannot be reached", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("Failed to fetch");
      }),
    );
    const { wrapper } = await render(SetupPage, "/setup");
    useSession().settings = parsePublicSettings(publicSettings);
    await fill(wrapper, complete);
    await wrapper.get("form").trigger("submit");
    await flushPromises();
    expect(wrapper.get('[role="alert"]').text()).toBe(
      "无法连接到大喜，请检查网络后重试。",
    );
  });

  it("shows and hides the password on request", async () => {
    const { wrapper } = await show();
    expect(wrapper.get("input[name='password']").attributes("type")).toBe(
      "password",
    );
    await wrapper.get('[aria-label="显示密码"]').trigger("click");
    expect(wrapper.get("input[name='password']").attributes("type")).toBe(
      "text",
    );
    expect(wrapper.find('[aria-label="隐藏密码"]').exists()).toBe(true);
  });
});
