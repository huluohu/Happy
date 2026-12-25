import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { DOMWrapper, flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import VaultPage from "../../../../src/features/files/VaultPage.vue";
import {
  publicSettings,
  render,
  serveRoutes,
  sentTo,
  type Server,
} from "../../../support/harness";

const snapshot = {
  schema: 1,
  storeId: "s-" + "a".repeat(32),
  version: 7,
  blocked: false,
  observation: "o".repeat(64),
  items: [
    {
      id: "f-1",
      name: "backup.tar",
      bytes: 1024,
      sha256: "a".repeat(60) + "9999",
      revision: 3,
      trashed: false,
    },
    {
      id: "f-2",
      name: "old.txt",
      bytes: 12,
      sha256: "b".repeat(64),
      revision: 1,
      trashed: true,
    },
  ],
  stages: [],
  receipts: [],
  limits: {
    fileBytes: 104857600,
    ownerFiles: 64,
    payloadBytes: 65536,
    ownerReceipts: 256,
  },
};

const plan = (after: object) => ({
  id: "p-1",
  operation: "rename",
  storeId: "s-" + "a".repeat(32),
  identityVersion: 1,
  version: 7,
  before: snapshot.items[0],
  after,
  expiresAt: "2026-12-25T10:10:00Z",
  digest: "d".repeat(64),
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
    "/api/files": { status: 200, body: snapshot },
    "/api/services": {
      version: 4,
      appliedVersion: 0,
      writeBlocked: false,
      canWrite,
      privateNetworkBlocked: false,
      canConfigurePrivateNetwork: true,
      services: [],
      runtime: {},
      httpDiagnostics: {},
    },
    ...extra,
  });
  const queries: QueryClientConfig = {
    defaultOptions: {
      queries: { retry: false, refetchOnWindowFocus: false, gcTime: Infinity },
    },
  };
  const { wrapper } = await render(VaultPage, "/files/files", [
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

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = "";
});

describe("the vault page", () => {
  it("lists the kept files with a shortened fingerprint, trash behind a filter", async () => {
    const { wrapper } = await show();
    const table = wrapper.get('[aria-label="文件管理"]');
    expect(table.text()).toContain("backup.tar");
    expect(table.text()).toContain("aaaaaaaaaa…9999");
    // The trashed file waits behind its own filter.
    expect(table.text()).not.toContain("old.txt");
    expect(wrapper.text()).toContain("最多 64 个文件");
  });

  it("renames through review, then reads the receipt", async () => {
    const { wrapper, server } = await show({
      "/api/files/preview": {
        status: 200,
        body: plan({ ...snapshot.items[0], name: "kept.tar" }),
      },
      "/api/files/execute": {
        status: 200,
        body: {
          id: "r-1",
          planId: "p-1",
          operation: "rename",
          fileId: "f-1",
          after: { ...snapshot.items[0], name: "kept.tar" },
          status: "committed",
          recordedAt: "2026-12-25T10:00:01Z",
        },
      },
    });
    await button(wrapper, "改名").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await form.find('[name="vault-rename"]').setValue("kept.tar");
    await form.get("form").trigger("submit");
    await flushPromises();
    await flushPromises();
    expect(sentTo(server, "/api/files/preview", "POST")).toMatchObject({
      operation: "rename",
      fileId: "f-1",
      name: "kept.tar",
    });
    const review = Array.from(document.body.querySelectorAll('[role="dialog"]'))
      .map((element) => new DOMWrapper(element))
      .find((d) => d.text().includes("对 kept.tar 的改动"))!;
    expect(review.text()).toContain("kept.tar");
    await button(review, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(wrapper.text()).toContain("已应用。");
    expect(sentTo(server, "/api/files/execute", "POST")).toMatchObject({
      planId: "p-1",
    });
  });

  it("trashes through the same review", async () => {
    const { wrapper, server } = await show({
      "/api/files/preview": {
        status: 200,
        body: plan({ ...snapshot.items[0], trashed: true }),
      },
      "/api/files/execute": {
        status: 200,
        body: {
          id: "r-1",
          planId: "p-1",
          operation: "trash",
          fileId: "f-1",
          after: { ...snapshot.items[0], trashed: true },
          status: "committed",
          recordedAt: "2026-12-25T10:00:01Z",
        },
      },
    });
    await button(wrapper, "进纸篓").trigger("click");
    await flushPromises();
    await flushPromises();
    const review = Array.from(document.body.querySelectorAll('[role="dialog"]'))
      .map((element) => new DOMWrapper(element))
      .find((d) => d.text().includes("对 backup.tar 的改动"))!;
    expect(review.text()).toContain("纸篓");
    await button(review, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(sentTo(server, "/api/files/preview", "POST")).toMatchObject({
      operation: "trash",
      fileId: "f-1",
    });
    expect(wrapper.text()).toContain("已应用。");
  });

  it("lets a read-only member look, and offers nothing", async () => {
    const { wrapper } = await show({}, false);
    expect(wrapper.text()).toContain("只能查看");
    expect(button(wrapper, "上传文件")).toBeUndefined();
  });
});
