import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { DOMWrapper, flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import WebServicesPage from "../../../../src/features/sites/WebServicesPage.vue";
import {
  publicSettings,
  render,
  serveRoutes,
  sentTo,
  type Server,
} from "../../../support/harness";

const nas = {
  kind: "http",
  name: "nas",
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  enabled: true,
  httpHost: "nas.example.com:18080",
  httpCORS: { origins: ["https://a.example.com"], methods: ["GET"] },
};
const docs = {
  kind: "static",
  name: "docs",
  listen: "127.0.0.1:18081",
  target: "",
  enabled: false,
  site: "docs",
};

const listing = (canWrite = true, services: object[] = [nas, docs]) => ({
  version: 4,
  appliedVersion: 0,
  writeBlocked: false,
  canWrite,
  privateNetworkBlocked: false,
  canConfigurePrivateNetwork: true,
  services,
  runtime: { nas: "listening" },
  httpDiagnostics: {
    nas: { code: "upstream_timeout", requests: 12, failures: 2 },
  },
});

const plan = (after: object, before: object | null = null) => ({
  id: "p-1",
  version: 5,
  before,
  after,
  expires: "2026-12-25T10:10:00Z",
});
const job = (status: string) => ({
  status: 200,
  body: {
    id: "j-1",
    planId: "p-1",
    status,
    version: 5,
    at: "2026-12-25T10:00:01Z",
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
        expiresAt: "2026-12-25T01:00:00Z",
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
  const { wrapper } = await render(WebServicesPage, "/sites/web", [
    [VueQueryPlugin, queries] as unknown as Plugin,
  ]);
  await flushPromises();
  await flushPromises();
  return { wrapper, server };
}

const dialog = () => {
  const element = document.body.querySelector('[role="dialog"]');
  return element ? new DOMWrapper(element) : null;
};
const button = (
  scope: { findAll(selector: string): DOMWrapper<Element>[] },
  text: string,
) => scope.findAll("button").find((item) => item.text().trim() === text)!;
const field = (form: DOMWrapper<Element>, name: string) =>
  form.get(`[name="${name}"]`);

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = "";
});

describe("the web services page", () => {
  it("lists the sites with their action, business host and what it keeps", async () => {
    const { wrapper } = await show();
    const table = wrapper.get('[aria-label="Web 服务"]');
    expect(table.text()).toContain("nas");
    expect(table.text()).toContain("反向代理");
    expect(table.text()).toContain("nas.example.com");
    expect(table.text()).toContain("保留: httpCORS");
    // The last observation is told in the interface's words.
    expect(table.text()).toContain("上游超时");
    expect(table.text()).toContain("静态站点");
  });

  it("creates a proxy service through review", async () => {
    const web = {
      kind: "http",
      name: "web",
      listen: "127.0.0.1:18090",
      target: "127.0.0.1:19090",
      enabled: false,
      httpHost: "web.example.com:18090",
      httpForwardHeaders: "strip",
    };
    const { wrapper, server } = await show({
      "/api/preview": plan(web),
      "/api/execute": job("succeeded"),
    });
    await button(wrapper, "新建 Web 服务").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await field(form, "site-name").setValue("web");
    await field(form, "site-listen-port").setValue("18090");
    await field(form, "site-target-port").setValue("19090");
    await field(form, "site-http-host").setValue("web.example.com");
    await form.get("form").trigger("submit");
    await flushPromises();
    await flushPromises();
    const sent = sentTo(server, "/api/preview", "POST") as Record<
      string,
      unknown
    >;
    expect(sent).toMatchObject({
      kind: "http",
      name: "web",
      listen: "127.0.0.1:18090",
      target: "127.0.0.1:19090",
      httpHost: "web.example.com:18090",
      httpAction: "proxy",
    });
    const review = Array.from(document.body.querySelectorAll('[role="dialog"]'))
      .map((element) => new DOMWrapper(element))
      .find((d) => d.text().includes("新建 web？"))!;
    expect(review.text()).toContain("web.example.com");
    await button(review, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(wrapper.text()).toContain("已应用。");
  });

  it("refuses a redirect onto its own listener before asking the server", async () => {
    const { wrapper, server } = await show();
    await button(wrapper, "新建 Web 服务").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await field(form, "site-name").setValue("away");
    await field(form, "site-listen-port").setValue("18090");
    await form
      .findAll("select")
      .find((select) =>
        select.findAll("option").some((o) => o.text() === "重定向"),
      )!
      .setValue("redirect");
    await field(form, "site-redirect-url").setValue(
      "https://away.example.com:18090/x",
    );
    await field(form, "site-redirect-host").setValue("away.example.com");
    await field(form, "site-redirect-port").setValue("18090");
    await form.get("form").trigger("submit");
    await flushPromises();
    expect(form.text()).toContain("重定向的目标端口不能与监听相同");
    expect(
      server.mock.calls.some(([url]) => String(url).includes("/api/preview")),
    ).toBe(false);
  });

  it("edits a text reply and says the CORS preset rides along", async () => {
    const textSite = {
      kind: "http",
      name: "notice",
      listen: "127.0.0.1:18082",
      target: "",
      enabled: false,
      httpAction: "text",
      httpText: { version: "constant-v1", status: 410, body: "gone" },
      httpCORS: { origins: ["https://a.example.com"], methods: ["GET"] },
    };
    const { wrapper, server } = await show({
      "/api/services": listing(true, [textSite]),
      "/api/preview": plan({
        ...textSite,
        httpText: { version: "constant-v1", status: 200, body: "hello" },
      }),
      "/api/execute": job("succeeded"),
    });
    await wrapper.find('[aria-label="编辑 notice"]').trigger("click");
    await flushPromises();
    const form = dialog()!;
    expect(form.text()).toContain("保留");
    expect(form.text()).toContain("httpCORS");
    await form
      .findAll("select")
      .find((select) =>
        select.findAll("option").some((o) => o.text() === "200"),
      )!
      .setValue("200");
    const body = form.get('textarea[name="site-text-body"]');
    await body.setValue("hello");
    await form.get("form").trigger("submit");
    await flushPromises();
    await flushPromises();
    expect(sentTo(server, "/api/preview", "POST")).toMatchObject({
      name: "notice",
      httpText: { version: "constant-v1", status: 200, body: "hello" },
    });
    await button(dialog()!, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(wrapper.text()).toContain("已应用。");
  });

  it("lets a read-only member look, and offers nothing", async () => {
    const { wrapper } = await show({}, false);
    expect(wrapper.text()).toContain("只能查看");
    expect(button(wrapper, "新建 Web 服务")).toBeUndefined();
  });
});
