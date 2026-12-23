import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import MembersPage from "../../../src/features/accounts/MembersPage.vue";
import { render, sentTo, signedInFetch } from "../../support/harness";

// What the members endpoint answers with one owner and nothing else.
const admin = {
  id: "a".repeat(64),
  username: "admin",
  displayName: "admin",
  role: "owner",
  scoped: false,
  serviceNames: [],
  disabled: false,
  revision: 1,
};
const list = {
  canWriteCredentials: true,
  passwordPolicy: { fingerprint: "f".repeat(64), source: "s", license: "l" },
  accounts: [admin],
  identityVersion: 7,
};
const plan = { id: "p-1", operation: "create", identityVersion: 7 };

const queries: QueryClientConfig = {
  defaultOptions: {
    queries: { retry: false, refetchOnWindowFocus: false, gcTime: Infinity },
  },
};

async function show(table: Record<string, unknown> = {}) {
  const fetchMock = signedInFetch();
  Object.assign(fetchMock.table, { "GET /api/account/list": list, ...table });
  const { wrapper } = await render(MembersPage, "/system/members", [
    [VueQueryPlugin, queries] as unknown as Plugin,
  ]);
  await flushPromises();
  await flushPromises();
  return { wrapper, fetchMock };
}

// The dialog's fields, by the names the browser hands the password manager.
function fill(
  wrapper: Awaited<ReturnType<typeof show>>["wrapper"],
  name: string,
  value: string,
) {
  return wrapper.get(`input[name="${name}"]`).setValue(value);
}

describe("the members page", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("creates a read-only member with the owner's password, then closes and refreshes", async () => {
    const { wrapper, fetchMock } = await show({
      "POST /api/account/credential-preview": plan,
      "POST /api/account/credential-execute": { ok: true },
    });
    await wrapper.get('[data-testid="open-create"]').trigger("click");
    await fill(wrapper, "new-username", "bob");
    await fill(wrapper, "new-display-name", "Bob");
    await fill(wrapper, "new-password", "calm meadow lantern stone");
    await fill(wrapper, "new-confirm", "calm meadow lantern stone");
    await fill(wrapper, "your-password", "quiet amber harbor lands");
    await wrapper.get("form").trigger("submit");
    await flushPromises();
    await flushPromises();

    // The server decides from this body alone: the member starts read-only,
    // and every plan re-asks for the caller's own password.
    expect(sentTo(fetchMock, "/api/account/credential-preview")).toEqual({
      operation: "create",
      username: "bob",
      displayName: "Bob",
      role: "viewer",
      scoped: false,
      serviceNames: [],
      disabled: false,
      currentPassword: "quiet amber harbor lands",
      newPassword: "calm meadow lantern stone",
      confirmPassword: "calm meadow lantern stone",
    });
    expect(sentTo(fetchMock, "/api/account/credential-execute")).toEqual({
      planId: "p-1",
      key: "p-1-console",
      confirm: true,
    });
    expect(wrapper.find('input[name="new-username"]').exists()).toBe(false);
  });

  it("keeps the dialog open and says what is wrong when the server refuses", async () => {
    const { wrapper } = await show({
      "POST /api/account/credential-preview": {
        status: 400,
        body: { code: "username_exists" },
      },
    });
    await wrapper.get('[data-testid="open-create"]').trigger("click");
    await fill(wrapper, "new-username", "admin");
    await fill(wrapper, "new-password", "calm meadow lantern stone");
    await fill(wrapper, "new-confirm", "calm meadow lantern stone");
    await fill(wrapper, "your-password", "quiet amber harbor lands");
    await wrapper.get("form").trigger("submit");
    await flushPromises();
    await flushPromises();

    expect(wrapper.find('input[name="new-username"]').exists()).toBe(true);
    expect(wrapper.text()).toContain("这个用户名已经被占用了。");
  });

  it("changes access only with the owner's own password", async () => {
    const { wrapper, fetchMock } = await show({
      "POST /api/account/access-preview": {
        id: "p-2",
        operation: "access",
        identityVersion: 7,
      },
      "POST /api/account/access-execute": { ok: true },
    });
    await wrapper
      .findAll("button")
      .find((b) => b.text() === "停用")!
      .trigger("click");
    await flushPromises();

    // Without the password nothing is sent, and the dialog asks for it.
    await wrapper
      .findAll("button")
      .find((b) => b.text() === "确认")!
      .trigger("click");
    await flushPromises();
    expect(sentTo(fetchMock, "/api/account/access-preview")).toBeUndefined();
    expect(wrapper.text()).toContain("请输入你的当前口令。");

    await fill(wrapper, "your-password", "quiet amber harbor lands");
    await wrapper
      .findAll("button")
      .find((b) => b.text() === "确认")!
      .trigger("click");
    await flushPromises();
    await flushPromises();
    expect(sentTo(fetchMock, "/api/account/access-preview")).toEqual({
      operation: "access",
      targetId: admin.id,
      role: "viewer",
      disabled: true,
      currentPassword: "quiet amber harbor lands",
    });
    expect(sentTo(fetchMock, "/api/account/access-execute")).toEqual({
      planId: "p-2",
      key: "p-2-console",
      confirm: true,
    });
  });
});
