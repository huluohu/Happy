import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createPinia, setActivePinia } from "pinia";
import type { Plugin } from "vue";
import { flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import SettingsPage from "../../../src/features/settings/SettingsPage.vue";
import { useSession } from "../../../src/app/session";
import {
  publicSettings,
  render,
  sentTo,
  signedInFetch,
} from "../../support/harness";

const queries: QueryClientConfig = {
  defaultOptions: {
    queries: { retry: false, refetchOnWindowFocus: false, gcTime: Infinity },
  },
};

async function show(next: Record<string, unknown> = {}) {
  const fetchMock = signedInFetch();
  Object.assign(fetchMock.table, {
    "GET /api/settings": publicSettings,
    "PUT /api/settings": next.instanceName ? next : publicSettings,
    ...next,
  });
  const { wrapper } = await render(SettingsPage, "/system/settings", [
    [VueQueryPlugin, queries] as unknown as Plugin,
  ]);
  // The sidebar and the look read the instance through the session store.
  await useSession().load();
  await flushPromises();
  return { wrapper, fetchMock };
}

describe("the settings page", () => {
  beforeEach(() => {
    setActivePinia(createPinia());
  });
  afterEach(() => {
    delete document.documentElement.dataset.mode;
    vi.unstubAllGlobals();
  });

  it("saves what the form holds, and the instance follows at once", async () => {
    const saved = {
      ...publicSettings,
      instanceName: "home-server",
      appearance: { theme: "dark", brand: "jize" },
    };
    const { wrapper, fetchMock } = await show({
      "GET /api/settings": saved,
      "PUT /api/settings": saved,
      "/api/settings/public": saved,
    });
    await wrapper.get('input[name="instance-name"]').setValue("home-server");
    await wrapper.get('select[name="theme"]').setValue("dark");
    await wrapper
      .findAll("button")
      .find((b) => b.text() === "保存设置")!
      .trigger("click");
    await flushPromises();
    await flushPromises();

    expect(sentTo(fetchMock, "/api/settings", "PUT")).toEqual(saved);
    expect(wrapper.text()).toContain("已保存。");
    // The store holds the new name, and the look switched without a reload.
    expect(useSession().instanceName).toBe("home-server");
    expect(document.documentElement.dataset.mode).toBe("dark");
  });

  it("refuses a name that is too long instead of asking the server", async () => {
    const { wrapper, fetchMock } = await show();
    await wrapper.get('input[name="instance-name"]').setValue("x".repeat(41));
    await wrapper
      .findAll("button")
      .find((b) => b.text() === "保存设置")!
      .trigger("click");
    await flushPromises();
    expect(sentTo(fetchMock, "/api/settings", "PUT")).toBeUndefined();
  });
});
