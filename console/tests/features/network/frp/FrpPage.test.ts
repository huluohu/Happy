import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { DOMWrapper, flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import FrpPage from "../../../../src/features/network/FrpPage.vue";
import {
  publicSettings,
  render,
  serveRoutes,
  sentTo,
  type Server,
} from "../../../support/harness";

const revision = "a".repeat(32);
const other = "b".repeat(32);

const roleView = (state: string, extra: object = {}) => ({
  state,
  revision,
  relayIP: "10.77.0.2",
  relayPort: 17441,
  ...extra,
});

const services = [
  {
    kind: "tcp",
    name: "nas",
    listen: "127.0.0.1:18110",
    target: "127.0.0.1:19110",
    enabled: true,
  },
];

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
    "/api/services": {
      version: 1,
      appliedVersion: 0,
      writeBlocked: false,
      canWrite,
      services,
      runtime: {},
    },
    "/api/frp-peer/status": {
      enabled: true,
      relay: "running",
      connector: "starting",
      visitor: "probe-match",
    },
    "/api/frp-local/status": { enabled: false, running: false },
    "/api/frp-peer/relay": roleView("running", { serviceName: "nas" }),
    "/api/frp-peer/relay-secondary": {
      status: 404,
      body: { code: "frp_visitor_unavailable" },
    },
    "/api/frp-peer/connector": roleView("stopped"),
    "/api/frp-peer/connector-secondary": {
      status: 404,
      body: { code: "frp_visitor_unavailable" },
    },
    "/api/frp-peer/visitor": roleView("stopped", {
      visitorPort: 17444,
      readiness: "probe-match",
    }),
    "/api/frp-peer/visitor-secondary": {
      status: 404,
      body: { code: "frp_visitor_unavailable" },
    },
    "/api/frp-peer/named-pair": {
      port: 17450,
      version: 6,
      services: [
        { slot: "a", host: "a.example", state: "running", revision },
        { slot: "b", host: "b.example", state: "stopped", revision: other },
      ],
    },
    "/api/frp-peer/managed-stcp": {
      status: "bound",
      service: "nas",
      otherService: "nas-b",
      port: 17460,
      version: 3,
      digest: "d".repeat(64),
    },
    "/api/frp-peer/ordinary-tcp": [
      {
        id: "nas",
        label: "NAS",
        revision,
        state: "stopped",
        relayPort: 17471,
        targetPort: 19090,
      },
    ],
    "/api/frp-peer/ordinary-tcp/config": {
      available: true,
      blocked: false,
      revision,
      grants: [{ id: "nas", relayPort: 17471, targetPort: 19090 }],
      rows: [{ id: "nas", grant: "nas", label: "NAS", busy: false }],
    },
    ...extra,
  });
  const queries: QueryClientConfig = {
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: Infinity },
    },
  };
  const { wrapper } = await render(FrpPage, "/network/frp", [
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

describe("the FRP page", () => {
  it("shows the peer's three roles, the six managed roles and what each may do", async () => {
    const { wrapper } = await show();
    expect(wrapper.text()).toContain("中继端");
    expect(wrapper.text()).toContain("运行中");
    expect(wrapper.text()).toContain("可达");
    // A running relay is stopped, not started; a stopped connector offers both.
    const rowOf = (word: string) =>
      wrapper.findAll("tbody tr").find((row) => row.text().includes(word))!;
    const relayRow = rowOf("10.77.0.2:17441");
    expect(relayRow.text()).toContain("nas");
    expect(button(relayRow, "停止")).toBeDefined();
    expect(button(relayRow, "启动")).toBeUndefined();
    const connectorRow = wrapper.findAll("tbody tr")[2];
    expect(button(connectorRow, "启动")).toBeDefined();
    // An absent manager is told apart from a refusal.
    expect(wrapper.text()).toContain("这个实例没有配置这类接入。");
  });

  it("says a plain-HTTP instance is refused, instead of showing empty tables", async () => {
    const { wrapper } = await show({
      "/api/frp-peer/status": {
        status: 403,
        body: { code: "frp_visitor_forbidden" },
      },
      "/api/frp-peer/relay": {
        status: 403,
        body: { code: "frp_visitor_forbidden" },
      },
      "/api/frp-peer/relay-secondary": {
        status: 403,
        body: { code: "frp_visitor_forbidden" },
      },
      "/api/frp-peer/connector": {
        status: 403,
        body: { code: "frp_visitor_forbidden" },
      },
      "/api/frp-peer/connector-secondary": {
        status: 403,
        body: { code: "frp_visitor_forbidden" },
      },
      "/api/frp-peer/visitor": {
        status: 403,
        body: { code: "frp_visitor_forbidden" },
      },
      "/api/frp-peer/visitor-secondary": {
        status: 403,
        body: { code: "frp_visitor_forbidden" },
      },
    });
    expect(wrapper.text()).toContain("只在 HTTPS 下开放");
    expect(wrapper.text()).not.toContain("接入角色");
  });

  it("lets a viewer read that the page is not theirs", async () => {
    const { wrapper } = await show({}, false);
    expect(wrapper.text()).toContain("只对管理员开放");
  });

  it("saves a role's profile after the form's own checks", async () => {
    const { wrapper, server } = await show({
      "/api/frp-peer/connector": {
        status: 200,
        body: { state: "stopped", revision: "c".repeat(32) },
      },
    });
    const connectorRow = wrapper
      .findAll("tbody tr")
      .filter((row) => row.text().includes("连接端"))
      .find((row) => row.text().includes("已停止"))!;
    await button(connectorRow, "配置").trigger("click");
    await flushPromises();
    const form = dialog()!;
    // An empty form is refused before the server is asked.
    await form.get("form").trigger("submit");
    await flushPromises();
    const posts = () =>
      server.mock.calls.filter(
        ([url, init]) =>
          String(url).endsWith("/connector") && init?.method === "POST",
      );
    expect(posts()).toHaveLength(0);
    await field(form, "role-relay-ip").setValue("10.77.0.2");
    await field(form, "role-relay-port").setValue("17443");
    await field(form, "role-target-port").setValue("19090");
    await field(form, "role-ca").setValue("CA PEM");
    await field(form, "role-certificate").setValue("CERT PEM");
    await field(form, "role-private-key").setValue("KEY PEM");
    await field(form, "role-token").setValue("token-1");
    await field(form, "role-visitor-secret").setValue("secret-1");
    await form.get("form").trigger("submit");
    await flushPromises();
    await flushPromises();
    const saved = posts().map(
      ([, init]) => JSON.parse(String(init?.body)) as Record<string, unknown>,
    );
    expect(saved).toHaveLength(1);
    // The save binds to the revision the page read, here the stub's own.
    expect(saved[0]).toMatchObject({
      action: "save",
      revision: "c".repeat(32),
      confirm: true,
    });
    const profile = saved[0].profile as Record<string, unknown>;
    expect(profile).toMatchObject({
      relayIP: "10.77.0.2",
      relayPort: 17443,
      targetPort: 19090,
    });
    expect("secondServiceName" in profile).toBe(false);
    expect(wrapper.text()).toContain("连接端的配置已保存。");
  });

  it("stops a role only after the reader agrees, and reads the receipt", async () => {
    const { wrapper } = await show({
      // The receipt of a stop answers only the POST; the GET still says running.
      "POST /api/frp-peer/relay": {
        status: 200,
        body: {
          state: "stopped",
          revision: "c".repeat(32),
          stoppedFromRevision: revision,
        },
      },
    });
    const relayRow = wrapper
      .findAll("tbody tr")
      .find((row) => row.text().includes("10.77.0.2:17441"))!;
    await button(relayRow, "停止").trigger("click");
    await flushPromises();
    const box = dialog()!;
    expect(box.text()).toContain("停止中继端？");
    expect(box.text()).toContain("连接会断开");
    await button(box, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(wrapper.text()).toContain("中继端已停止。");
  });

  it("retires one named slot through the server's own preview", async () => {
    const { wrapper, server } = await show({
      "/api/frp-peer/named-pair": {
        status: 200,
        body: {
          port: 17450,
          version: 6,
          services: [
            { slot: "a", host: "a.example", state: "running", revision },
            { slot: "b", host: "b.example", state: "running", revision: other },
          ],
        },
      },
      "POST /api/frp-peer/named-pair": {
        status: 200,
        body: {
          status: "preview",
          preview: "A".repeat(26),
          host: "a.example",
          otherHost: "b.example",
        },
      },
    });
    const slotA = wrapper
      .findAll("tbody tr")
      .find((row) => row.text().includes("a.example"))!;
    await button(slotA, "停用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(sentTo(server, "/api/frp-peer/named-pair", "POST")).toMatchObject({
      action: "preview-retirement",
      slot: "a",
      version: 6,
    });
    const review = dialog()!;
    expect(review.text()).toContain("A · a.example");
    expect(review.text()).toContain("b.example");
    server.table["POST /api/frp-peer/named-pair"] = {
      status: 200,
      body: {
        status: "retired",
        slot: "a",
        host: "a.example",
        durable: true,
        drained: true,
        workerStopped: true,
        sameSiblingObserved: true,
      },
    };
    await button(review, "停用").trigger("click");
    await flushPromises();
    await flushPromises();
    const calls = server.mock.calls
      .filter(
        ([url, init]) =>
          String(url).includes("named-pair") && init?.method === "POST",
      )
      .map(
        ([, init]) => JSON.parse(String(init?.body)) as Record<string, unknown>,
      );
    expect(calls.at(-1)).toMatchObject({
      action: "retire",
      slot: "a",
      version: 0,
      confirm: true,
    });
  });

  it("starts an ordinary connector through the plan the server binds", async () => {
    const { wrapper, server } = await show({
      "POST /api/frp-peer/ordinary-tcp/preview": {
        status: 200,
        body: { id: "nas", revision, action: "start", plan: "p".repeat(32) },
      },
      "POST /api/frp-peer/ordinary-tcp": {
        status: 200,
        body: {
          id: "nas",
          label: "NAS",
          revision: "c".repeat(32),
          state: "starting",
          relayPort: 17471,
          targetPort: 19090,
        },
      },
    });
    const row = wrapper
      .findAll("tbody tr")
      .find((row) => row.text().includes("17471"))!;
    await button(row, "启动").trigger("click");
    await flushPromises();
    await flushPromises();
    const review = dialog()!;
    expect(review.text()).toContain("启动 nas？");
    await button(review, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    const commits = server.mock.calls.filter(
      ([url, init]) =>
        String(url).endsWith("/ordinary-tcp") && init?.method === "POST",
    );
    expect(commits).toHaveLength(1);
    expect(
      JSON.parse(String(commits[0][1]?.body)) as Record<string, unknown>,
    ).toMatchObject({
      id: "nas",
      revision,
      action: "start",
      plan: "p".repeat(32),
      confirm: true,
    });
    expect(wrapper.text()).toContain("NAS 已开始启动。");
  });

  it("adds an approved connector through the registry's plan", async () => {
    const { wrapper, server } = await show({
      "POST /api/frp-peer/ordinary-tcp/config/preview": {
        status: 200,
        body: {
          id: "web",
          grant: "nas",
          label: "Web",
          action: "add",
          revision,
          plan: "p".repeat(32),
        },
      },
      "POST /api/frp-peer/ordinary-tcp/config": {
        status: 200,
        body: {
          available: true,
          blocked: false,
          revision: "c".repeat(32),
          grants: [{ id: "nas", relayPort: 17471, targetPort: 19090 }],
          rows: [
            { id: "nas", grant: "nas", label: "NAS", busy: false },
            { id: "web", grant: "nas", label: "Web", busy: false },
          ],
        },
      },
    });
    await button(wrapper, "新建").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await field(form, "config-id").setValue("web");
    await field(form, "config-label").setValue("Web");
    await field(form, "config-grant").setValue("nas");
    await form.get("form").trigger("submit");
    await flushPromises();
    await flushPromises();
    const previews = server.mock.calls.filter(([url]) =>
      String(url).includes("config/preview"),
    );
    expect(previews.length).toBe(1);
    // The registry answers its current revision on the shared path; the
    // preview binds to whatever it read.
    expect(
      JSON.parse(String(previews[0][1]?.body)) as Record<string, unknown>,
    ).toMatchObject({ id: "web", grant: "nas", action: "add", revision });
    expect(wrapper.text()).toContain("连接端已新建。");
  });
});
