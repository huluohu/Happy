import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { DOMWrapper, flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import ForwardingPage from "../../../../src/features/network/ForwardingPage.vue";
import {
  publicSettings,
  render,
  serveRoutes,
  sentTo,
  type Server,
} from "../../../support/harness";

// What the services endpoint says for three forwarding rules and a website.
const nas = {
  kind: "tcp",
  name: "nas",
  listen: "127.0.0.1:18110",
  target: "127.0.0.1:19110",
  enabled: true,
};
const game = {
  kind: "udp",
  name: "game",
  listen: "127.0.0.1:18210",
  target: "127.0.0.1:19210",
  enabled: false,
};
const old = {
  name: "old",
  listen: "127.0.0.1:18310",
  target: "127.0.0.1:19310",
  enabled: true,
};
const site = {
  kind: "http",
  name: "site",
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  enabled: false,
};
const listing = (canWrite = true, extra: object[] = []) => ({
  version: 3,
  appliedVersion: 0,
  writeBlocked: false,
  canWrite,
  services: [nas, game, old, site, ...extra],
  runtime: { nas: "listening", old: "stopped" },
});
// A reply that carries a status of its own is wrapped, so the table does not
// take it for the HTTP status.
const job = (status: string) => ({
  status: 200,
  body: {
    id: "j-1",
    planId: "p-1",
    status,
    version: 4,
    at: "2026-12-24T10:00:01Z",
  },
});
const plan = (after: object, before: object | null = null) => ({
  id: "p-1",
  version: 4,
  before,
  after,
  expires: "2026-12-24T10:10:00Z",
});

async function show(extra: Server = {}, canWrite = true) {
  const server = serveRoutes({
    "/api/auth/mode": { kind: "local-account" },
    "/api/settings/public": publicSettings,
    "/api/account/me": {
      identity: {
        label: "admin",
        username: "admin",
        role: canWrite ? "owner" : "viewer",
        kind: "local-account",
        scoped: false,
      },
      session: {
        expiresAt: "2026-12-24T01:00:00Z",
        stamp: "a".repeat(64),
        ownerStamp: "b".repeat(64),
      },
      capabilities: {
        profileEdit: canWrite,
        accountsManage: canWrite,
        sessionsManage: true,
      },
    },
    "/api/services": listing(canWrite),
    ...extra,
  });
  const queries: QueryClientConfig = {
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: Infinity },
    },
  };
  const { wrapper } = await render(ForwardingPage, "/network/forwarding", [
    [VueQueryPlugin, queries] as unknown as Plugin,
  ]);
  await flushPromises();
  await flushPromises();
  return { wrapper, server };
}

type Page = Awaited<ReturnType<typeof show>>["wrapper"];
// What a dialog shows lives at the end of the document, outside the page.
const dialog = () => {
  const element = document.body.querySelector('[role="dialog"]');
  return element ? new DOMWrapper(element) : null;
};
// A rule's name is the first thing in its cell; on a phone the route follows it.
const names = (page: Page) =>
  page
    .findAll("tbody tr")
    .map((row) => row.get("td").element.firstElementChild?.textContent?.trim());
const button = (
  scope: { findAll(selector: string): DOMWrapper<Element>[] },
  text: string,
) => scope.findAll("button").find((item) => item.text() === text)!;
const field = (form: DOMWrapper<Element>, name: string) =>
  form.get(`[name="${name}"]`);
const asked = (
  server: Awaited<ReturnType<typeof show>>["server"],
  path: string,
) => server.mock.calls.some(([url]) => String(url).includes(path));

async function fill(form: DOMWrapper<Element>, values: Record<string, string>) {
  for (const [name, value] of Object.entries(values))
    await field(form, name).setValue(value);
  await form.get("form").trigger("submit");
  await flushPromises();
}

const newRule = {
  "forwarding-name": "web",
  "forwarding-listen-port": "18080",
  "forwarding-target-port": "8080",
};

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = "";
});

describe("the forwarding page", () => {
  it("lists the rules that forward ports, and how each is doing", async () => {
    const { wrapper } = await show();
    expect(names(wrapper)).toEqual(["nas", "game", "old"]);
    expect(
      wrapper
        .findAll("tbody tr")
        .map((row) => row.get("td:nth-child(5)").text()),
    ).toEqual(["运行中", "已停用", "未运行"]);
    expect(wrapper.get('[aria-label="端口转发"]').text()).toContain(
      "127.0.0.1:18110",
    );
    // A rule that should be running and is not is the one worth a look.
    const chips = wrapper
      .get('[aria-label="筛选"]')
      .findAll("button")
      .map((chip) => chip.text());
    expect(chips).toEqual(["全部", "运行中 1", "已停用 1", "需要处理 1"]);
  });

  it("narrows the table by state and by what is typed", async () => {
    const { wrapper } = await show();
    const chips = wrapper.get('[aria-label="筛选"]').findAll("button");
    await chips[2]!.trigger("click");
    expect(names(wrapper)).toEqual(["game"]);
    await wrapper.get('[name="forwarding-search"]').setValue("18110");
    expect(wrapper.text()).toContain("没有符合的转发规则");
    await chips[0]!.trigger("click");
    expect(names(wrapper)).toEqual(["nas"]);
  });

  it("lets a read-only member look, and offers nothing to change", async () => {
    const { wrapper } = await show({}, false);
    expect(wrapper.text()).toContain("你只能查看转发规则");
    expect(button(wrapper, "新建转发")).toBeUndefined();
    // Nothing in a row opens an editor; the switches are there, switched off.
    expect(wrapper.findAll("tbody button:not([role='switch'])")).toHaveLength(
      0,
    );
    expect(wrapper.get('[role="switch"]').attributes("disabled")).toBeDefined();
  });

  it("creates a rule through review, then reads the list again", async () => {
    const web = {
      kind: "tcp",
      name: "web",
      listen: "127.0.0.1:18080",
      target: "127.0.0.1:8080",
      enabled: false,
    };
    const { wrapper, server } = await show({
      "/api/preview": plan(web),
      "/api/execute": job("succeeded"),
    });
    await button(wrapper, "新建转发").trigger("click");
    await flushPromises();
    let form = dialog()!;
    expect(form.text()).toContain("新建端口转发");
    await fill(form, newRule);
    expect(sentTo(server, "/api/preview", "POST")).toEqual(web);
    form = dialog()!;
    expect(form.text()).toContain("新建这条转发？");
    expect(form.text()).toContain("127.0.0.1:18080");
    // The list is read again after the change; by then the rule is in it.
    server.table["/api/services"] = listing(true, [web]);
    await button(form, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(sentTo(server, "/api/execute", "POST")).toEqual({
      planId: "p-1",
      key: "p-1-console",
      confirm: true,
    });
    expect(dialog()).toBeNull();
    expect(wrapper.text()).toContain("已应用。");
    expect(names(wrapper)).toEqual(["nas", "game", "old", "web"]);
  });

  it("keeps the form, and says why, when the server refuses the rule", async () => {
    const { wrapper, server } = await show({
      "/api/preview": { status: 409, body: { code: "listen_conflict" } },
    });
    await button(wrapper, "新建转发").trigger("click");
    await flushPromises();
    await fill(dialog()!, newRule);
    const still = dialog()!;
    expect(still.text()).toContain(
      "这个监听地址和端口已被另一条启用的规则使用",
    );
    expect(
      (field(still, "forwarding-name").element as HTMLInputElement).value,
    ).toBe("web");
    expect(asked(server, "/api/execute")).toBe(false);
  });

  it("refuses a name another service has before it asks the server", async () => {
    const { wrapper, server } = await show();
    await button(wrapper, "新建转发").trigger("click");
    await flushPromises();
    await fill(dialog()!, { ...newRule, "forwarding-name": "site" });
    expect(dialog()!.text()).toContain("已有同名的服务");
    expect(asked(server, "/api/preview")).toBe(false);
  });

  it("opens a rule onto the deployment network through review", async () => {
    const lan = {
      kind: "tcp",
      name: "lan",
      listen: "192.168.31.158:18130",
      target: "192.168.31.9:19130",
      enabled: false,
      network: {
        mode: "private-v1",
        sourceCIDRs: ["192.168.31.0/24"],
        targetCIDR: "192.168.31.0/24",
      },
    };
    const { wrapper, server } = await show({
      "/api/services": { ...listing(), canConfigurePrivateNetwork: true },
      "/api/preview": plan(lan),
      "/api/execute": job("succeeded"),
    });
    await button(wrapper, "新建转发").trigger("click");
    await flushPromises();
    const form = dialog()!;
    // The loopback selects give way to typed private hosts.
    expect(form.find('[name="forwarding-listen-host"]').exists()).toBe(false);
    await form.find('[role="switch"]').trigger("click");
    await flushPromises();
    expect(form.text()).toContain("允许连接的来源网段");
    await fill(form, {
      "forwarding-name": "lan",
      "forwarding-listen-host": "192.168.31.158",
      "forwarding-listen-port": "18130",
      "forwarding-target-host": "192.168.31.9",
      "forwarding-target-port": "19130",
      "forwarding-sources": "192.168.31.0/24",
      "forwarding-network-target": "192.168.31.0/24",
    });
    expect(sentTo(server, "/api/preview", "POST")).toEqual(lan);
    const review = dialog()!;
    expect(review.text()).toContain("业务网络");
    expect(review.text()).toContain("192.168.31.0/24 → 192.168.31.0/24");
    server.table["/api/services"] = {
      ...listing(),
      canConfigurePrivateNetwork: true,
      services: [...listing().services, lan],
    };
    await button(review, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(wrapper.text()).toContain("已应用。");
  });

  it("does not offer the deployment network when the instance says it is taken", async () => {
    const { wrapper } = await show({
      "/api/services": { ...listing(), privateNetworkBlocked: true },
    });
    await button(wrapper, "新建转发").trigger("click");
    await flushPromises();
    const form = dialog()!;
    const change = form.find('[role="switch"]');
    expect(change.attributes("disabled")).toBeDefined();
    expect(form.text()).toContain("业务网络由部署侧管理");
  });

  it("switches a rule on through the same review", async () => {
    const on = { ...game, enabled: true };
    const { wrapper, server } = await show({
      "/api/preview": plan(on, game),
      "/api/execute": job("succeeded"),
    });
    await wrapper
      .get('[role="switch"][aria-label="启用 game"]')
      .trigger("click");
    await flushPromises();
    expect(sentTo(server, "/api/preview", "POST")).toEqual(on);
    const review = dialog()!;
    expect(review.text()).toContain("启用 game？");
    expect(review.text()).toContain("将开始在 127.0.0.1:18210 上监听");
    await button(review, "应用").trigger("click");
    await flushPromises();
    expect(wrapper.text()).toContain("已应用。");
  });

  it("says when the outcome is not known, instead of claiming success", async () => {
    const off = { ...nas, enabled: false };
    const { wrapper } = await show({
      "/api/preview": plan(off, nas),
      "/api/execute": job("unknown"),
    });
    await wrapper
      .get('[role="switch"][aria-label="启用 nas"]')
      .trigger("click");
    await flushPromises();
    const review = dialog()!;
    expect(review.text()).toContain("停用 nas？");
    await button(review, "应用").trigger("click");
    await flushPromises();
    expect(wrapper.text()).toContain("结果还不知道");
    expect(wrapper.text()).not.toContain("已应用。");
  });
});
