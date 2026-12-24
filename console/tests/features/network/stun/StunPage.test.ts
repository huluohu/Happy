import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { DOMWrapper, flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import StunPage from "../../../../src/features/network/StunPage.vue";
import {
  publicSettings,
  render,
  serveRoutes,
  sentTo,
  type Server,
} from "../../../support/harness";

const udp = {
  kind: "stun",
  name: "probe",
  enabled: true,
  listen: "",
  target: "",
  stun: { server: "127.0.0.1:16675", timeoutMs: 1500, attempts: 2 },
};
const tcp = {
  kind: "stun",
  name: "tcpprobe",
  enabled: false,
  listen: "",
  target: "",
  stun: {
    server: "[::1]:16676",
    transport: "tcp",
    timeoutMs: 800,
    attempts: 1,
  },
};
const listing = (canWrite = true) => ({
  version: 2,
  appliedVersion: 0,
  writeBlocked: false,
  canWrite,
  services: [udp, tcp],
  runtime: { probe: "stun_configured" },
});
const plan = (operation: string) => ({
  id: "p-1",
  operation,
  version: 2,
  before: udp,
  after: udp,
  expires: "2026-12-24T10:10:00Z",
});
const observation = (
  status: string,
  code = "",
  mapped = "203.0.113.7:51820",
) => ({
  status: 200,
  body: {
    id: "j-1",
    planId: "p-1",
    status,
    code,
    version: 2,
    at: "2026-12-24T10:00:01Z",
    stun: {
      scope: "loopback-only",
      server: "127.0.0.1:16675",
      transport: "udp",
      mapped,
      observedAt: "2026-12-24T10:00:01Z",
      attempts: 2,
    },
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
  const { wrapper } = await render(StunPage, "/network/stun", [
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
const names = (page: Awaited<ReturnType<typeof show>>["wrapper"]) =>
  page
    .findAll("tbody tr")
    .map((row) => row.get("td").element.firstElementChild?.textContent?.trim());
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

describe("the stun page", () => {
  it("lists the configurations with their server and transport", async () => {
    const { wrapper } = await show();
    expect(names(wrapper)).toEqual(["probe", "tcpprobe"]);
    const text = wrapper.get('[aria-label="STUN"]').text();
    expect(text).toContain("127.0.0.1:16675");
    expect(
      wrapper
        .findAll("tbody tr")
        .map((row) => row.get("td:nth-child(3)").text()),
    ).toEqual(["UDP", "TCP"]);
  });

  it("creates a configuration through review", async () => {
    const fresh = {
      kind: "stun",
      name: "second",
      enabled: false,
      stun: { server: "127.0.0.1:16677", timeoutMs: 1000, attempts: 1 },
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
    await button(wrapper, "新建配置").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await field(form, "stun-name").setValue("second");
    await field(form, "stun-port").setValue("16677");
    await field(form, "stun-timeout").setValue("1000");
    await form.get("form").trigger("submit");
    await flushPromises();
    expect(sentTo(server, "/api/preview", "POST")).toEqual(fresh);
    expect(dialog()!.text()).toContain("新建这条配置？");
  });

  it("probes an enabled configuration and reports the observed address", async () => {
    const { wrapper, server } = await show({
      "/api/stun/probe-preview": plan("stun.binding"),
      "/api/stun/probe-execute": observation("running"),
      "/api/stun/probe-result": observation("succeeded"),
    });
    await button(wrapper, "立即探测").trigger("click");
    await flushPromises();
    expect(sentTo(server, "/api/stun/probe-preview", "POST")).toEqual({
      name: "probe",
    });
    const confirm = dialog()!;
    expect(confirm.text()).toContain("向 127.0.0.1:16675（UDP）");
    await button(confirm, "探测").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(sentTo(server, "/api/stun/probe-execute", "POST")).toEqual({
      planId: "p-1",
      key: "p-1-console",
      confirm: true,
    });
    expect(sentTo(server, "/api/stun/probe-result", "POST")).toEqual({
      jobId: "j-1",
    });
    expect(dialog()).toBeNull();
    expect(wrapper.text()).toContain("本机在服务器的地址是 203.0.113.7:51820");
  });

  it("says when the mapping changed from this session's earlier probe", async () => {
    const first = observation("succeeded", "", "203.0.113.7:51820");
    const second = observation("succeeded", "", "198.51.100.4:51820");
    const { wrapper, server } = await show({
      "/api/stun/probe-preview": plan("stun.binding"),
      "/api/stun/probe-execute": first,
      "/api/stun/probe-result": first,
    });
    // The first probe of the session has nothing to compare with.
    await button(wrapper, "立即探测").trigger("click");
    await flushPromises();
    await button(dialog()!, "探测").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(wrapper.text()).toContain("本机在服务器的地址是 203.0.113.7:51820");
    // A second probe with a different mapping is compared with the first.
    server.table["/api/stun/probe-result"] = second;
    await button(wrapper, "立即探测").trigger("click");
    await flushPromises();
    await button(dialog()!, "探测").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(wrapper.text()).toContain(
      "地址变了：203.0.113.7:51820 → 198.51.100.4:51820",
    );
  });

  it("reports a refused probe in the server's own words", async () => {
    const { wrapper } = await show({
      "/api/stun/probe-preview": plan("stun.binding"),
      "/api/stun/probe-execute": observation("failed", "stun_timeout"),
      "/api/stun/probe-result": observation("failed", "stun_timeout"),
    });
    await button(wrapper, "立即探测").trigger("click");
    await flushPromises();
    await button(dialog()!, "探测").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(wrapper.text()).toContain("服务器没有应答");
  });

  it("lets a read-only member look, and offers nothing to change", async () => {
    const { wrapper } = await show({}, false);
    expect(wrapper.text()).toContain("你只能查看 STUN 配置");
    expect(button(wrapper, "新建配置")).toBeUndefined();
    expect(button(wrapper, "立即探测")).toBeUndefined();
    expect(wrapper.get('[role="switch"]').attributes("disabled")).toBeDefined();
  });
});
