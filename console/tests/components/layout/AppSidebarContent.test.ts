import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createPinia, setActivePinia } from "pinia";
import { flushPromises, DOMWrapper } from "@vue/test-utils";
import { i18n } from "../../../src/app/i18n";
import { navigation } from "../../../src/app/navigation";
import { useSession } from "../../../src/app/session";
import AppSidebarContent from "../../../src/components/layout/AppSidebarContent.vue";
import { publicSettings, render, signedInFetch } from "../../support/harness";

async function show(table: Record<string, unknown> = {}, path = "/overview") {
  const fetchMock = signedInFetch();
  Object.assign(fetchMock.table, table);
  const { wrapper, router } = await render(AppSidebarContent, path);
  await useSession().load();
  await flushPromises();
  return { wrapper, router, fetchMock };
}

function groupButton(
  wrapper: Awaited<ReturnType<typeof show>>["wrapper"],
  name: string,
) {
  return wrapper
    .findAll("button")
    .find((button) => button.text().startsWith(name))!;
}

function namedLink(
  wrapper: Awaited<ReturnType<typeof show>>["wrapper"],
  name: string,
) {
  return wrapper.findAll("a").find((link) => link.text().includes(name))!;
}

describe("the sidebar", () => {
  beforeEach(() => {
    setActivePinia(createPinia());
    localStorage.clear();
  });
  afterEach(() => vi.unstubAllGlobals());

  it("is the main navigation and opens with the overview", async () => {
    const { wrapper } = await show();
    const nav = wrapper.get("nav");
    expect(nav.attributes("aria-label")).toBe("主导航");
    const overview = nav.findAll("a").find((link) => link.text() === "总览")!;
    expect(overview.attributes("href")).toBe("/overview");
    expect(overview.attributes("aria-current")).toBe("page");
    expect(wrapper.text()).toContain("Happy");
  });

  it("names the instance, and shows who is signed in with their role", async () => {
    const { wrapper } = await show();
    expect(wrapper.text()).toContain("管理员");
    // Sign-out lives in the account menu now.
    expect(wrapper.find('[aria-label="退出"]').exists()).toBe(false);
    expect(wrapper.find('[aria-label="账户菜单"]').exists()).toBe(true);
  });

  it("names the instance under the brand once it has a name of its own", async () => {
    // "Happy" is the brand's own name, already above: it is not said twice.
    const { wrapper } = await show();
    expect(wrapper.text().match(/Happy/g)).toHaveLength(1);
    setActivePinia(createPinia());
    const named = await show({
      "/api/settings/public": {
        ...publicSettings,
        instanceName: "home-server",
      },
    });
    expect(named.wrapper.text()).toContain("home-server");
  });

  it("lists every group closed, and opens one on request", async () => {
    const { wrapper } = await show();
    for (const group of navigation) {
      const button = groupButton(wrapper, groupLabel(group.key));
      expect(button.attributes("aria-expanded"), group.key).toBe("false");
      for (const entry of group.entries) {
        // The entry exists in the navigation but is not shown while its group is closed.
        expect(
          namedLink(wrapper, entryName(entry.key)).isVisible(),
          entry.key,
        ).toBe(false);
      }
    }
    const system = groupButton(wrapper, "系统");
    await system.trigger("click");
    expect(system.attributes("aria-expanded")).toBe("true");
    const history = namedLink(wrapper, "作业与审计");
    expect(history.attributes("href")).toBe("/legacy/");
    expect(history.isVisible()).toBe(true);
    // A reader who cannot see the link is told where it leads.
    expect(history.text()).toContain("在旧版控制台中打开");
    const network = groupButton(wrapper, "网络");
    expect(network.attributes("aria-expanded")).toBe("false");
    expect(namedLink(wrapper, "端口转发").isVisible()).toBe(false);
  });

  it("remembers which groups were left open", async () => {
    const { wrapper } = await show();
    await groupButton(wrapper, "文件").trigger("click");
    expect(
      JSON.parse(localStorage.getItem("happy.navigation.v1") ?? "{}"),
    ).toEqual({ files: false });
    expect(groupButton(wrapper, "文件").attributes("aria-expanded")).toBe(
      "true",
    );
    await groupButton(wrapper, "文件").trigger("click");
    expect(
      JSON.parse(localStorage.getItem("happy.navigation.v1") ?? "{}"),
    ).toEqual({ files: true });
  });

  it("signs out from the account menu and returns to sign-in", async () => {
    const { wrapper, router, fetchMock } = await show({
      "/api/logout": { ok: true },
    });
    await wrapper.get('[aria-label="账户菜单"]').trigger("click");
    await flushPromises();
    // The menu renders through a portal, so its items live on the document.
    const item = [...document.querySelectorAll("button")].find((button) =>
      button.textContent?.includes("退出"),
    );
    expect(item, "the menu offers sign-out").toBeDefined();
    await new DOMWrapper(item).trigger("click");
    await flushPromises();
    const logout = fetchMock.mock.calls.find((call) =>
      String(call[0]).includes("/api/logout"),
    );
    expect(logout).toBeDefined();
    expect(router.currentRoute.value.fullPath).toBe("/login");
  });
});

// The sidebar words each entry and group from the messages.
function entryName(key: string): string {
  return i18n.global.t(`shell.nav.${key}`);
}

function groupLabel(key: string): string {
  return i18n.global.t(`shell.nav.group.${key}`);
}
