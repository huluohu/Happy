import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import OverviewPage from "../../../src/features/overview/OverviewPage.vue";
import { publicSettings, render, serveRoutes } from "../../support/harness";

// What the overview endpoint answers for two services and three jobs, one of
// them the setup itself and two with their operation redacted, as the state
// endpoint has always redacted configuration jobs.
const serverSays = {
  observedAt: "2026-12-23T17:16:00+08:00",
  publicAddress: "",
  services: [
    {
      name: "archive-link",
      kind: "tcp",
      enabled: false,
      runtime: "stopped",
      needsAttention: false,
    },
    {
      name: "nas-remote",
      kind: "tcp",
      enabled: true,
      runtime: "listening",
      needsAttention: false,
    },
  ],
  jobs: [
    {
      id: "j-3",
      operation: "",
      status: "succeeded",
      at: "2026-12-23T17:13:00+08:00",
      serviceName: "nas-remote",
    },
    {
      id: "j-2",
      operation: "",
      status: "succeeded",
      at: "2026-12-23T17:12:00+08:00",
      serviceName: "archive-link",
    },
    {
      id: "j-1",
      operation: "identity.setup",
      status: "succeeded",
      at: "2026-12-23T16:35:00+08:00",
      serviceName: "",
    },
  ],
  attention: [] as unknown[],
  counts: { services: 2, running: 1, failedJobs: 0, todayJobs: 3 },
};

async function show() {
  serveRoutes({
    "/api/auth/mode": { kind: "local-account" },
    "/api/settings/public": publicSettings,
    "/api/account/me": {
      identity: {
        label: "admin",
        username: "admin",
        role: "owner",
        kind: "local-account",
        scoped: false,
      },
      session: {
        expiresAt: "2026-12-24T01:00:00Z",
        stamp: "a".repeat(64),
        ownerStamp: "b".repeat(64),
      },
      capabilities: {
        profileEdit: true,
        accountsManage: true,
        sessionsManage: true,
      },
    },
    "/api/overview": serverSays,
  });
  const queries: QueryClientConfig = {
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: Infinity },
    },
  };
  const { wrapper } = await render(OverviewPage, "/overview", [
    [VueQueryPlugin, queries] as unknown as Plugin,
  ]);
  await flushPromises();
  await flushPromises();
  return wrapper;
}

describe("the overview page", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("renders the figures, both tables and the quiet right column from what the server sent", async () => {
    const page = await show();
    expect(page.text()).toContain("最后检查");

    const kpis = page.get(".kpis");
    expect(kpis.element.children.length).toBe(3);
    expect(kpis.text()).toContain("1/ 2");
    expect(kpis.text()).toContain("尚未检测");

    const services = page.get('table[aria-label="服务状态"]');
    const serviceRows = services.findAll("tbody tr");
    expect(serviceRows.length).toBe(2);
    expect(serviceRows[0].text()).toContain("archive-link");
    expect(serviceRows[1].text()).toContain("运行中");

    const jobs = page.get('table[aria-label="最近作业"]');
    const jobRows = jobs.findAll("tbody tr");
    expect(jobRows.length).toBe(3);
    // Configuration jobs arrive with their operation redacted: a dash, not a lie.
    expect(jobRows[0].text()).toContain("—");
    expect(jobRows[2].text()).toContain("账户");
    expect(jobRows[2].text()).toContain("setup");

    expect(page.text()).toContain("没有需要处理的事。");
  });
});
