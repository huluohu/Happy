import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { DOMWrapper, flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import CloudflareTunnelPage from "../../../../src/features/network/CloudflareTunnelPage.vue";
import {
  publicSettings,
  render,
  serveRoutes,
  sentTo,
  type Server,
} from "../../../support/harness";

const site = {
  kind: "http",
  name: "site",
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  enabled: true,
  httpHost: "nas.example.com",
};

const tunnelState = (services: object[] = [], componentAvailable = false) => ({
  version: 1,
  configVersion: 3,
  componentAvailable,
  component: {
    modified: false,
    version: "2026.11.0",
    sha256: "c".repeat(64),
    platform: "linux/amd64",
    sourceURL: "https://github.com/cloudflare/cloudflared",
    licenseURL: "https://example.com/LICENSE",
    liveQualified: false,
  },
  liveAvailable: componentAvailable,
  blockedReason: componentAvailable ? "" : "remote_origin_scope_unproven",
  services,
});
const tunnelService = {
  name: "edge",
  sourceService: "site",
  definition: {
    tunnelID: "a".repeat(8) + "-1234-4abc-8def-" + "9".repeat(12),
    hostname: "edge.example.com",
    origin: "http://127.0.0.1:18080",
    originHost: "nas.example.com",
  },
  revision: 2,
  runtime: "not_connected",
  blockedReason: "",
  planID: "",
  jobID: "",
  digest: "d".repeat(64),
};

async function show(
  extra: Server = {},
  canWrite = true,
  services: object[] = [site],
) {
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
    "/api/services": {
      version: 4,
      appliedVersion: 0,
      writeBlocked: false,
      canWrite,
      services,
      runtime: {},
    },
    "/api/cloudflared/status": tunnelState([], false),
    ...extra,
  });
  const queries: QueryClientConfig = {
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: Infinity },
    },
  };
  const { wrapper } = await render(
    CloudflareTunnelPage,
    "/network/cloudflare-tunnel",
    [[VueQueryPlugin, queries] as unknown as Plugin],
  );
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

describe("the tunnel page", () => {
  it("tells the truth about an absent component, and refuses to build a tunnel", async () => {
    const { wrapper } = await show();
    expect(wrapper.text()).toContain("隧道组件没有安装或没有通过启动核对");
    expect(wrapper.text()).toContain("还没有隧道服务。");
    expect(button(wrapper, "新建隧道").attributes("disabled")).toBeDefined();
  });

  it("lists the tunnel services with what they publish", async () => {
    const { wrapper } = await show({
      "/api/cloudflared/status": tunnelState([tunnelService], true),
    });
    expect(wrapper.text()).toContain("edge.example.com");
    expect(wrapper.get('[aria-label="隧道服务"]').text()).toContain("site");
    expect(wrapper.text()).toContain("已停用");
    // The tunnel ID is shortened, with the whole value on hover.
    expect(wrapper.text()).toContain("aaaaaaaa…9999");
    expect(wrapper.text()).not.toContain("9".repeat(12));
  });

  it("creates a tunnel service through review, deriving nothing client-side", async () => {
    const uuid = "a".repeat(8) + "-1234-4abc-8def-" + "9".repeat(12);
    const reviewBody = {
      id: "p-1",
      operation: "cloudflared.prepare",
      name: "edge",
      sourceService: "site",
      definition: {
        tunnelID: uuid,
        hostname: "edge.example.com",
        origin: "http://127.0.0.1:18080",
        originHost: "nas.example.com",
      },
      expires: "2026-12-24T10:10:00Z",
      digest: "d".repeat(64),
    };
    const { wrapper, server } = await show({
      "/api/cloudflared/status": tunnelState([], true),
      "/api/cloudflared/prepare/preview": { status: 200, body: reviewBody },
      "/api/cloudflared/prepare/execute": {
        status: 200,
        body: {
          id: "j-1",
          planId: "p-1",
          status: "succeeded",
          version: 4,
          at: "2026-12-24T10:00:01Z",
        },
      },
    });
    await button(wrapper, "新建隧道").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await field(form, "tunnel-name").setValue("edge");
    await field(form, "tunnel-source").setValue("site");
    await field(form, "tunnel-id").setValue(uuid);
    await field(form, "tunnel-hostname").setValue("edge.example.com");
    // The source dropdown carries only qualifying HTTP services.
    const options = field(form, "tunnel-source")
      .findAll("option")
      .map((o) => o.text());
    expect(options.some((o) => o.startsWith("site · nas.example.com"))).toBe(
      true,
    );
    await form.get("form").trigger("submit");
    await flushPromises();
    await flushPromises();
    expect(sentTo(server, "/api/cloudflared/prepare/preview", "POST")).toEqual({
      name: "edge",
      version: 4,
      sourceService: "site",
      tunnelID: uuid,
      hostname: "edge.example.com",
    });
    // The review opens above the editor, which keeps the draft for further edits.
    // Both dialogs teleport to the body, outside the wrapper's root.
    const review = Array.from(document.body.querySelectorAll('[role="dialog"]'))
      .map((element) => new DOMWrapper(element))
      .find((d) => d.text().includes("新建这个隧道？"))!;
    expect(review.text()).toContain("edge.example.com");
    await button(review, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    await flushPromises();
    await flushPromises();
    await flushPromises();
    expect(sentTo(server, "/api/cloudflared/prepare/execute", "POST")).toEqual({
      planId: "p-1",
      key: expect.stringMatching(/^k-[0-9a-f]{32}$/),
      confirm: true,
    });
    expect(wrapper.text()).toContain("已应用。");
    expect(dialog()).toBeNull();
  });

  it("keeps the form and says why when the server refuses the tunnel", async () => {
    const uuid = "a".repeat(8) + "-1234-4abc-8def-" + "9".repeat(12);
    const { wrapper, server } = await show({
      "/api/cloudflared/status": tunnelState([], true),
      "/api/cloudflared/prepare/preview": {
        status: 503,
        body: { code: "cloudflared_credentials_unavailable" },
      },
    });
    await button(wrapper, "新建隧道").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await field(form, "tunnel-name").setValue("edge");
    await field(form, "tunnel-source").setValue("site");
    await field(form, "tunnel-id").setValue(uuid);
    await field(form, "tunnel-hostname").setValue("edge.example.com");
    await form.get("form").trigger("submit");
    await flushPromises();
    expect(form.text()).toContain("这台机器上没有这个隧道的凭据");
    expect((field(form, "tunnel-name").element as HTMLInputElement).value).toBe(
      "edge",
    );
    expect(
      server.mock.calls.some(([url]) =>
        String(url).includes("prepare/execute"),
      ),
    ).toBe(false);
  });

  it("refuses a malformed tunnel ID and hostname before asking the server", async () => {
    const { wrapper, server } = await show({
      "/api/cloudflared/status": tunnelState([], true),
    });
    await button(wrapper, "新建隧道").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await field(form, "tunnel-name").setValue("edge");
    await field(form, "tunnel-id").setValue("not-a-uuid");
    await field(form, "tunnel-hostname").setValue("192.168.0.1");
    await form.get("form").trigger("submit");
    await flushPromises();
    const text = form.text();
    expect(text).toContain("隧道 ID 须是全零以外的标准 UUID");
    expect(text).toContain("发布域名须是不少于两段的小写字母、数字与连字符");
    expect(
      server.mock.calls.some(([url]) =>
        String(url).includes("prepare/preview"),
      ),
    ).toBe(false);
  });

  it("lets a read-only member look, and offers nothing to build", async () => {
    const { wrapper } = await show({}, false);
    expect(wrapper.text()).toContain("你只能查看隧道；新建需要管理员。");
    expect(button(wrapper, "新建隧道")).toBeUndefined();
  });
});
