import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { DOMWrapper, flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import DdnsPage from "../../../../src/features/network/DdnsPage.vue";
import {
  publicSettings,
  render,
  serveRoutes,
  sentTo,
  type Server,
} from "../../../support/harness";

const home = {
  kind: "ddns",
  name: "home",
  enabled: true,
  listen: "",
  target: "",
  ddns: {
    provider: "fixture-v1",
    endpoint: "127.0.0.1:19080",
    domain: "home.example.com",
    ipv4: "203.0.113.7",
    ipv6: "",
    ttl: 300,
  },
};
const remote = {
  kind: "ddns",
  name: "remote",
  enabled: true,
  listen: "",
  target: "",
  cloudflareDNS: {
    provider: "cloudflare-v1",
    credentialRef: "home-token",
    zoneId: "a".repeat(32),
    recordId: "b".repeat(32),
    recordName: "remote.example.com",
    recordType: "A",
    content: "203.0.113.9",
  },
};
const listing = (canWrite = true) => ({
  version: 2,
  appliedVersion: 0,
  writeBlocked: false,
  canWrite,
  services: [home, remote],
  runtime: { home: "ddns_fixture_configured" },
});
const plan = (operation: string) => ({
  id: "p-1",
  operation,
  version: 2,
  before: home,
  after: home,
  expires: "2026-12-24T10:10:00Z",
});
const job = (status: string, code = "") => ({
  status: 200,
  body: {
    id: "j-1",
    planId: "p-1",
    status,
    code,
    version: 2,
    at: "2026-12-24T10:00:01Z",
  },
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
  const { wrapper } = await render(DdnsPage, "/network/ddns", [
    [VueQueryPlugin, queries] as unknown as Plugin,
  ]);
  await flushPromises();
  await flushPromises();
  return { wrapper, server };
}

type Page = Awaited<ReturnType<typeof show>>["wrapper"];
const dialog = () => {
  const element = document.body.querySelector('[role="dialog"]');
  return element ? new DOMWrapper(element) : null;
};
const names = (page: Page) =>
  page
    .findAll("tbody tr")
    .map((row) => row.get("td").element.firstElementChild?.textContent?.trim());
const button = (
  scope: { findAll(selector: string): DOMWrapper<Element>[] },
  text: string,
) => scope.findAll("button").find((item) => item.text().trim() === text)!;
const field = (form: DOMWrapper<Element>, name: string) =>
  form.get(`[name="${name}"]`);
const asked = (
  server: Awaited<ReturnType<typeof show>>["server"],
  path: string,
) => server.mock.calls.some(([url]) => String(url).includes(path));

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = "";
});

describe("the ddns page", () => {
  it("lists both providers' records with what they point at", async () => {
    const { wrapper } = await show();
    expect(names(wrapper)).toEqual(["home", "remote"]);
    const text = wrapper.get('[aria-label="DDNS"]').text();
    expect(text).toContain("home.example.com");
    expect(text).toContain("203.0.113.9");
    expect(
      wrapper
        .findAll("tbody tr")
        .map((row) => row.get("td:nth-child(2)").text()),
    ).toEqual(["本地测试", "Cloudflare"]);
  });

  it("creates a fixture record through review", async () => {
    const fresh = {
      kind: "ddns",
      name: "lab",
      enabled: false,
      ddns: {
        provider: "fixture-v1",
        endpoint: "127.0.0.1:19081",
        domain: "lab.example.com",
        ipv4: "203.0.113.10",
        ipv6: "",
        ttl: 300,
      },
    };
    const { wrapper, server } = await show({
      "/api/preview": {
        id: "p-1",
        version: 2,
        before: null,
        after: fresh,
        expires: "2026-12-24T10:10:00Z",
      },
    });
    await button(wrapper, "新建记录").trigger("click");
    await flushPromises();
    let form = dialog()!;
    expect(form.text()).toContain("新建 DNS 记录");
    await field(form, "ddns-name").setValue("lab");
    await field(form, "ddns-endpoint-port").setValue("19081");
    await field(form, "ddns-domain").setValue("lab.example.com");
    await field(form, "ddns-ipv4").setValue("203.0.113.10");
    await form.get("form").trigger("submit");
    await flushPromises();
    expect(sentTo(server, "/api/preview", "POST")).toEqual(fresh);
    form = dialog()!;
    expect(form.text()).toContain("新建这条记录？");
    server.table["/api/services"] = listing(true);
    // Applying is not part of this test; the review is what the form produced.
    await form
      .findAll("button")
      .find((item) => item.text() === "取消")!
      .trigger("click");
    await flushPromises();
    expect(asked(server, "/api/execute")).toBe(false);
  });

  it("refuses a fixture record with neither address before asking the server", async () => {
    const { wrapper, server } = await show();
    await button(wrapper, "新建记录").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await field(form, "ddns-name").setValue("lab");
    await field(form, "ddns-endpoint-port").setValue("19081");
    await field(form, "ddns-domain").setValue("lab.example.com");
    await form.get("form").trigger("submit");
    await flushPromises();
    expect(form.text()).toContain("IPv4 与 IPv6 至少填一个");
    expect(asked(server, "/api/preview")).toBe(false);
  });

  it("syncs an enabled fixture record, then offers the readback", async () => {
    const { wrapper, server } = await show({
      "/api/ddns/fixture-preview": plan("ddns.fixture_sync"),
      "/api/execute": job("succeeded"),
      "/api/ddns/verify-fixture": job("succeeded"),
    });
    await button(wrapper, "立即同步").trigger("click");
    await flushPromises();
    expect(sentTo(server, "/api/ddns/fixture-preview", "POST")).toEqual({
      name: "home",
    });
    // The scheduled check is a Cloudflare-only feature: the fixture row has none.
    const homeRow = wrapper.findAll("tbody tr")[0]!;
    expect(homeRow.text()).not.toContain("定时核对");
    const confirm = dialog()!;
    expect(confirm.text()).toContain("同步 home？");
    await confirm
      .findAll("button")
      .find((item) => item.text() === "同步")!
      .trigger("click");
    await flushPromises();
    await flushPromises();
    expect(sentTo(server, "/api/execute", "POST")).toEqual({
      planId: "p-1",
      key: "p-1-console",
      confirm: true,
    });
    expect(dialog()).toBeNull();
    expect(wrapper.text()).toContain("已同步");
    await button(wrapper, "核对").trigger("click");
    await flushPromises();
    expect(sentTo(server, "/api/ddns/verify-fixture", "POST")).toEqual({
      jobId: "j-1",
    });
    expect(wrapper.text()).toContain("提供方的记录与配置一致");
  });

  it("plans a cloudflare update only after the reader consents to the read", async () => {
    const review = {
      id: "p-2",
      service: "remote",
      expires: "2026-12-24T10:10:00Z",
      before: { content: "203.0.113.9" },
      after: { content: "203.0.113.9" },
      noOp: true,
    };
    const { wrapper, server } = await show({
      "/api/ddns/cloudflare/preview": { status: 200, body: review },
    });
    await button(wrapper, "立即更新").trigger("click");
    await flushPromises();
    expect(sentTo(server, "/api/ddns/cloudflare/preview", "POST")).toEqual({
      name: "remote",
      readConsent: true,
    });
    const confirm = dialog()!;
    expect(confirm.text()).toContain("记录已是 203.0.113.9");
    await expect(
      confirm
        .findAll("button")
        .find((item) => item.text() === "更新")!
        .attributes("disabled"),
    ).toBeDefined();
  });

  it("lets a read-only member look, and offers nothing to change", async () => {
    const { wrapper } = await show({}, false);
    expect(wrapper.text()).toContain("你只能查看 DNS 记录");
    expect(button(wrapper, "新建记录")).toBeUndefined();
    expect(button(wrapper, "立即同步")).toBeUndefined();
    expect(button(wrapper, "立即更新")).toBeUndefined();
    expect(wrapper.get('[role="switch"]').attributes("disabled")).toBeDefined();
  });
});
