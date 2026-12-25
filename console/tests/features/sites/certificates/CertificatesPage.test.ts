import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { DOMWrapper, flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import CertificatesPage from "../../../../src/features/sites/CertificatesPage.vue";
import {
  publicSettings,
  render,
  serveRoutes,
  sentTo,
  type Server,
} from "../../../support/harness";

const chain = {
  kind: "certificate",
  name: "nas",
  enabled: true,
  certificateSHA256: "a".repeat(60) + "9999",
};
const site = {
  kind: "http",
  name: "site",
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  enabled: false,
};

const listing = (canWrite = true, services: object[] = [chain, site]) => ({
  version: 4,
  appliedVersion: 0,
  writeBlocked: false,
  canWrite,
  privateNetworkBlocked: false,
  canConfigurePrivateNetwork: true,
  services,
  runtime: {},
});

const report = {
  sha256: "b".repeat(64),
  observedAt: "2026-12-25T00:00:00Z",
  certificates: [
    {
      sha256: "b".repeat(64),
      subject: "CN=nas.example.com",
      issuer: "CN=Happy",
      serial: "01",
      dnsNames: ["nas.example.com"],
      ipAddresses: [],
      signatureAlgorithm: "sha256WithRSAEncryption",
      publicKeyAlgorithm: "RSA",
      isCA: false,
      notBefore: "2026-01-01T00:00:00Z",
      notAfter: "2027-01-01T00:00:00Z",
      timeStatus: "valid",
    },
  ],
  hostnameStatus: "not_checked",
  chainStatus: "linked",
  currentlyValid: true,
};

const plan = (after: object) => ({
  id: "p-1",
  version: 4,
  before: null,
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
  const { wrapper } = await render(CertificatesPage, "/sites/certificates", [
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
const asked = (
  server: Awaited<ReturnType<typeof show>>["server"],
  path: string,
) => server.mock.calls.some(([url]) => String(url).includes(path));

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = "";
});

describe("the certificates page", () => {
  it("lists the deployed chains with a shortened fingerprint", async () => {
    const { wrapper } = await show();
    const table = wrapper.get('[aria-label="公开证书"]');
    expect(table.text()).toContain("nas");
    expect(table.text()).toContain("aaaaaaaaaaaa…9999");
    // The whole fingerprint is on hover, not in the text.
    expect(table.text()).not.toContain("a".repeat(20));
    // A certificate service is not a site, and the other kind is not shown.
    expect(table.text()).not.toContain("site");
  });

  it("deploys and stops a chain through review", async () => {
    const { wrapper, server } = await show({
      "/api/preview": plan({ ...chain, enabled: false }),
      "/api/execute": job("succeeded"),
    });
    await wrapper.get('[role="switch"]').trigger("click");
    await flushPromises();
    const review = dialog()!;
    expect(review.text()).toContain("停用 nas？");
    expect(review.text()).toContain("将停止对外发布。");
    await button(review, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(sentTo(server, "/api/execute", "POST")).toEqual({
      planId: "p-1",
      key: "p-1-console",
      confirm: true,
    });
    expect(wrapper.text()).toContain("已应用。");
  });

  it("refuses an import without material before asking the server", async () => {
    const { wrapper, server } = await show();
    await button(wrapper, "导入证书").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await field(form, "certificate-name").setValue("nas");
    await form.get("form").trigger("submit");
    await flushPromises();
    expect(form.text()).toContain("请先选择证书文件。");
    expect(asked(server, "certificates/preview")).toBe(false);
  });

  it("walks an import through inspect and review", async () => {
    const { wrapper, server } = await show({
      "/api/certificates/inspect": { status: 200, body: report },
      "/api/certificates/preview": {
        status: 200,
        body: plan({
          kind: "certificate",
          name: "nas",
          enabled: true,
          certificatePEM: "PEM",
          certificateSHA256: "b".repeat(64),
        }),
      },
      "/api/execute": job("succeeded"),
    });
    await button(wrapper, "导入证书").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await field(form, "certificate-name").setValue("nas");
    // Inspect without a chosen file is refused locally.
    await button(form, "核验").trigger("click");
    await flushPromises();
    expect(form.text()).toContain("请先选择证书文件。");
    expect(asked(server, "certificates/inspect")).toBe(false);
    // The material arrives the way a chosen file leaves it.
    const fileInput = field(form, "certificate-file");
    Object.defineProperty(fileInput.element, "files", {
      value: [new File(["PEM"], "nas.pem")],
    });
    await fileInput.trigger("change");
    await flushPromises();
    // With material the server's report shows, and saving goes through review.
    await button(form, "核验").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(form.text()).toContain("CN=nas.example.com");
    expect(asked(server, "certificates/inspect")).toBe(true);
    await form.get("form").trigger("submit");
    await flushPromises();
    await flushPromises();
    expect(sentTo(server, "/api/certificates/preview", "POST")).toEqual({
      name: "nas",
      pem: "PEM",
      enabled: true,
    });
    const review = Array.from(document.body.querySelectorAll('[role="dialog"]'))
      .map((element) => new DOMWrapper(element))
      .find((d) => d.text().includes("保存证书 nas？"))!;
    expect(review.text()).toContain("bbbbbbbbbbbb…bbbb");
    await button(review, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(wrapper.text()).toContain("已应用。");
  });

  it("lets a read-only member look, and offers nothing", async () => {
    const { wrapper } = await show({}, false);
    expect(wrapper.text()).toContain("只能查看");
    expect(button(wrapper, "导入证书")).toBeUndefined();
  });
});
