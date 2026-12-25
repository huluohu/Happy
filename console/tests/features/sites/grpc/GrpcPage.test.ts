import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { DOMWrapper, flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import GrpcPage from "../../../../src/features/sites/GrpcPage.vue";
import {
  publicSettings,
  render,
  serveRoutes,
  sentTo,
  type Server,
} from "../../../support/harness";

const api = {
  kind: "grpc",
  name: "api",
  listen: "127.0.0.1:18443",
  target: "127.0.0.1:19443",
  enabled: true,
  grpc: {
    version: "loopback-h2-v1",
    maxRPCSeconds: 60,
    maxConcurrentRPCs: 8,
    serverName: "api.example.com",
    serviceRoutes: [
      {
        service: "pkg.List",
        target: "127.0.0.1:19443",
        serverName: "api.example.com",
      },
    ],
  },
};

const listing = (canWrite = true) => ({
  version: 4,
  appliedVersion: 0,
  writeBlocked: false,
  canWrite,
  services: [api],
  runtime: { api: "listening" },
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
  const { wrapper } = await render(GrpcPage, "/sites/grpc", [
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

describe("the gRPC page", () => {
  it("lists the proxies with their kind, routes and health answer", async () => {
    const { wrapper } = await show({
      "/api/grpc/upstream-health": {
        status: 403,
        body: { code: "forbidden" },
      },
    });
    const table = wrapper.get('[aria-label="gRPC 反向代理"]');
    expect(table.text()).toContain("api");
    expect(table.text()).toContain("回环上游");
    expect(table.text()).toContain("1 路由");
    // The probe refuses on a plain-HTTP instance and the refusal is told.
    await button(table, "探活").trigger("click");
    await flushPromises();
    expect(wrapper.text()).toContain("探活只对 HTTPS 下的管理员开放。");
  });

  it("creates a proxy through review", async () => {
    const created = {
      ...api,
      name: "billing",
      listen: "127.0.0.1:18444",
      target: "127.0.0.1:19444",
    };
    const { wrapper, server } = await show({
      "/api/preview": {
        status: 200,
        body: {
          id: "p-1",
          version: 5,
          before: null,
          after: created,
          expires: "2026-12-25T10:10:00Z",
        },
      },
      "/api/execute": {
        status: 200,
        body: {
          id: "j-1",
          planId: "p-1",
          status: "succeeded",
          version: 5,
          at: "2026-12-25T10:00:01Z",
        },
      },
    });
    await button(wrapper, "新建 gRPC 代理").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await field(form, "grpc-name").setValue("billing");
    await field(form, "grpc-listen-port").setValue("18444");
    await field(form, "grpc-target-port").setValue("19444");
    await field(form, "grpc-server-name").setValue("api.example.com");
    await form.get("form").trigger("submit");
    await flushPromises();
    await flushPromises();
    const sent = sentTo(server, "/api/preview", "POST") as Record<
      string,
      unknown
    >;
    expect(sent).toMatchObject({
      kind: "grpc",
      name: "billing",
      listen: "127.0.0.1:18444",
      target: "127.0.0.1:19444",
    });
    const grpc = sent.grpc as Record<string, unknown>;
    expect(grpc).toMatchObject({
      serverName: "api.example.com",
      maxRPCSeconds: 60,
    });
    expect("serviceRoutes" in grpc).toBe(false);
    const review = dialog()!;
    expect(review.text()).toContain("新建 billing？");
    await button(review, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(wrapper.text()).toContain("已应用。");
  });

  it("lets a read-only member look, and offers nothing", async () => {
    const { wrapper } = await show({}, false);
    expect(wrapper.text()).toContain("只能查看");
    expect(button(wrapper, "新建 gRPC 代理")).toBeUndefined();
  });
});
