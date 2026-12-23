import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import SessionsPage from "../../../src/features/accounts/SessionsPage.vue";
import { render, sentTo, signedInFetch } from "../../support/harness";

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
const subject = {
  account: admin,
  sessions: [
    {
      id: "1".repeat(48),
      current: true,
      createdAt: "2026-12-23T09:00:00Z",
      expiresAt: "2026-12-23T21:00:00Z",
    },
    {
      id: "2".repeat(48),
      current: false,
      createdAt: "2026-12-20T09:00:00Z",
      expiresAt: "2027-01-19T09:00:00Z",
    },
  ],
  identityVersion: 7,
  jobs: [],
  more: false,
};
const plan = { id: "p-3", operation: "sessions-selective", identityVersion: 7 };

const queries: QueryClientConfig = {
  defaultOptions: {
    queries: { retry: false, refetchOnWindowFocus: false, gcTime: Infinity },
  },
};

async function show(table: Record<string, unknown> = {}) {
  const fetchMock = signedInFetch();
  Object.assign(fetchMock.table, {
    "GET /api/account/sessions": subject,
    ...table,
  });
  // No member in the route means the signed-in member's own sessions.
  const { wrapper } = await render(SessionsPage, "/system/sessions", [
    [VueQueryPlugin, queries] as unknown as Plugin,
  ]);
  await flushPromises();
  await flushPromises();
  return { wrapper, fetchMock };
}

async function confirm(wrapper: Awaited<ReturnType<typeof show>>["wrapper"]) {
  await wrapper
    .findAll("button")
    .find(
      (b) => b.text() === "下线" && b.classes().includes("linkbtn") === false,
    )!
    .trigger("click");
  await flushPromises();
}

describe("the sessions page", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("signs one session out with the caller's password", async () => {
    const { wrapper, fetchMock } = await show({
      "POST /api/account/sessions-selective-preview": plan,
      "POST /api/account/sessions-selective-execute": { ok: true },
    });
    await wrapper.get("button.linkbtn").trigger("click");
    await flushPromises();

    await confirm(wrapper);
    expect(
      sentTo(fetchMock, "/api/account/sessions-selective-preview"),
    ).toBeUndefined();
    expect(wrapper.text()).toContain("请输入你的当前口令。");

    await wrapper
      .get('input[name="your-password"]')
      .setValue("quiet amber harbor lands");
    await confirm(wrapper);
    await flushPromises();
    expect(
      sentTo(fetchMock, "/api/account/sessions-selective-preview"),
    ).toEqual({
      operation: "sessions-selective",
      targetId: admin.id,
      mode: "one",
      sessionId: "2".repeat(48),
      currentPassword: "quiet amber harbor lands",
    });
    expect(
      sentTo(fetchMock, "/api/account/sessions-selective-execute"),
    ).toEqual({ planId: "p-3", key: "p-3-console", confirm: true });
  });

  it("offers signing the others out through the same password dialog", async () => {
    const { wrapper, fetchMock } = await show({
      "POST /api/account/sessions-selective-preview": plan,
      "POST /api/account/sessions-selective-execute": { ok: true },
    });
    await wrapper
      .findAll("button")
      .find((b) => b.text() === "下线其它会话")!
      .trigger("click");
    await flushPromises();
    expect(wrapper.text()).toContain("那些会话都要重新登录。");

    await wrapper
      .get('input[name="your-password"]')
      .setValue("quiet amber harbor lands");
    await confirm(wrapper);
    await flushPromises();
    await flushPromises();
    expect(
      sentTo(fetchMock, "/api/account/sessions-selective-preview"),
    ).toEqual({
      operation: "sessions-selective",
      targetId: admin.id,
      mode: "others",
      currentPassword: "quiet amber harbor lands",
    });
  });
});
