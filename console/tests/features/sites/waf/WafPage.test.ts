import { afterEach, describe, expect, it, vi } from "vitest";
import type { Plugin } from "vue";
import { DOMWrapper, flushPromises } from "@vue/test-utils";
import { VueQueryPlugin, type QueryClientConfig } from "@tanstack/vue-query";
import WafPage from "../../../../src/features/sites/WafPage.vue";
import {
  emptyPolicy,
  phasesFor,
  policyProblems,
  ruleProblem,
  wafProblem,
  type WAFPolicy,
} from "../../../../src/features/sites/waf/model";
import { ApiError } from "../../../../src/app/api";
import {
  publicSettings,
  render,
  serveRoutes,
  sentTo,
  type Server,
} from "../../../support/harness";

afterEach(() => vi.unstubAllGlobals());

describe("the policy's own checks", () => {
  it("gives each variable the phases the server allows", () => {
    expect(phasesFor("REQUEST_URI")).toEqual([1, 2]);
    expect(phasesFor("ARGS_POST")).toEqual([2]);
    expect(phasesFor("RESPONSE_BODY")).toEqual([4]);
  });

  it("refuses rules the matrix refuses", () => {
    expect(
      ruleProblem({
        id: 1000,
        phase: 1,
        variable: "ARGS",
        operator: "contains",
        pattern: "x",
      }),
    ).toBe("phase");
    expect(
      ruleProblem({
        id: 999,
        phase: 1,
        variable: "REQUEST_URI",
        operator: "contains",
        pattern: "x",
      }),
    ).toBe("id");
    expect(
      ruleProblem({
        id: 1001,
        phase: 1,
        variable: "REQUEST_URI",
        operator: "rx",
        pattern: "",
      }),
    ).toBe("pattern");
    expect(
      ruleProblem({
        id: 1001,
        phase: 1,
        variable: "REQUEST_URI",
        operator: "detectSQLi",
        pattern: "",
      }),
    ).toBeNull();
    expect(
      ruleProblem({
        id: 1001,
        phase: 1,
        variable: "REQUEST_URI",
        operator: "detectSQLi",
        pattern: "x",
      }),
    ).toBe("pattern");
    expect(
      ruleProblem({
        id: 1001,
        phase: 1,
        variable: "REQUEST_URI",
        operator: "contains",
        pattern: 'a"b',
      }),
    ).toBe("pattern");
  });

  it("refuses a policy with no rules, duplicates or a budget out of range", () => {
    expect(policyProblems(emptyPolicy())).toEqual(["rules"]);
    const one: WAFPolicy = {
      ...emptyPolicy(),
      rules: [
        {
          id: 1000,
          phase: 1,
          variable: "REQUEST_URI",
          operator: "contains",
          pattern: "x",
        },
      ],
    };
    expect(policyProblems(one)).toEqual([]);
    expect(policyProblems({ ...one, maxHeaderBytes: 8 })).toEqual(["budgets"]);
    expect(
      policyProblems({
        ...one,
        rules: [
          one.rules[0],
          {
            id: 1000,
            phase: 2,
            variable: "REQUEST_METHOD",
            operator: "streq",
            pattern: "POST",
          },
        ],
      }),
    ).toEqual(["rules"]);
  });
});

describe("what a refusal says", () => {
  it("names the codes the interface has words for", () => {
    expect(wafProblem(new ApiError(400, "waf_protocol_unsupported"))).toBe(
      "sites.waf.error.unsupported",
    );
    expect(wafProblem(new ApiError(403, "approval_binding"))).toBe(
      "sites.waf.error.approval",
    );
    expect(wafProblem(new Error("x"))).toBe("common.error.generic");
  });
});

// ---- the page ------------------------------------------------------------------

const nas = {
  kind: "http",
  name: "nas",
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  enabled: true,
};
const state = {
  service: "nas",
  version: 3,
  enabled: false,
  status: "unconfigured",
  digest: "c".repeat(64),
  revision: 0,
  restartLocked: false,
  ledgerRemaining: 8,
  requests: 0,
  blocked: 0,
  versions: [],
};

const listing = (canWrite = true) => ({
  version: 4,
  appliedVersion: 0,
  writeBlocked: false,
  canWrite,
  services: [nas],
  runtime: { nas: "listening" },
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
  const { wrapper } = await render(WafPage, "/sites/waf", [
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
  document.body.innerHTML = "";
});

describe("the WAF page", () => {
  it("reads a service's state and shows it truthfully", async () => {
    const { wrapper } = await show({
      "/api/http/waf": { status: 200, body: state },
    });
    await wrapper.find('[name="waf-service"]').setValue("nas");
    await flushPromises();
    await flushPromises();
    expect(wrapper.text()).toContain("未配置");
    expect(wrapper.text()).toContain("启用 WAF");
  });

  it("stages a policy, reviews it and binds it", async () => {
    const { wrapper, server } = await show({
      "/api/http/waf": { status: 200, body: state },
      "/api/http/waf/stage": {
        status: 200,
        body: {
          id: "st-1",
          service: "nas",
          version: 3,
          expires: "2026-12-25T10:12:00Z",
        },
      },
      "/api/http/waf/preview": {
        status: 200,
        body: {
          id: "p-1",
          expires: "2026-12-25T10:10:00Z",
          waf: {
            restartRestore: false,
            service: "nas",
            enabled: true,
            digest: "d".repeat(64),
            mode: "detect",
            rules: 1,
            exceptions: 0,
          },
        },
      },
      "/api/http/waf/execute": job(),
    });
    await wrapper.find('[name="waf-service"]').setValue("nas");
    await flushPromises();
    await flushPromises();
    await button(wrapper, "启用 WAF").trigger("click");
    await flushPromises();
    const form = dialog()!;
    await button(form, "加一条规则").trigger("click");
    await form.find('[name="waf-rule-pattern"]').setValue("admin");
    await button(form, "暂存并复核").trigger("click");
    await flushPromises();
    await flushPromises();
    const staged = sentTo(server, "/api/http/waf/stage", "POST") as Record<
      string,
      unknown
    >;
    expect(staged).toMatchObject({ service: "nas", version: 3 });
    const policy = staged.policy as WAFPolicy;
    expect(policy.rules).toHaveLength(1);
    expect(policy.rules[0]).toMatchObject({ id: 1000, phase: 1 });
    expect(policy.mode).toBe("detect");
    const review = dialog()!;
    expect(review.text()).toContain("为 nas 启用 WAF？");
    expect(review.text()).toContain("规则数: 1");
    await button(review, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(sentTo(server, "/api/http/waf/execute", "POST")).toEqual({
      planId: "p-1",
      key: "p-1-console",
      confirm: true,
    });
    expect(wrapper.text()).toContain("已应用。");
  });

  it("disables without staging anything", async () => {
    const { wrapper, server } = await show({
      "/api/http/waf": {
        status: 200,
        body: { ...state, enabled: true, status: "active", revision: 2 },
      },
      "/api/http/waf/preview": {
        status: 200,
        body: {
          id: "p-2",
          expires: "2026-12-25T10:10:00Z",
          waf: {
            restartRestore: false,
            service: "nas",
            enabled: false,
            digest: "d".repeat(64),
            mode: "detect",
            rules: 0,
            exceptions: 0,
          },
        },
      },
      "/api/http/waf/execute": job(),
    });
    await wrapper.find('[name="waf-service"]').setValue("nas");
    await flushPromises();
    await flushPromises();
    await button(wrapper, "停用").trigger("click");
    await flushPromises();
    await flushPromises();
    const sent = sentTo(server, "/api/http/waf/preview", "POST") as Record<
      string,
      unknown
    >;
    expect(sent).toMatchObject({ service: "nas", enabled: false });
    expect("stageId" in sent).toBe(false);
    await button(dialog()!, "应用").trigger("click");
    await flushPromises();
    await flushPromises();
    expect(wrapper.text()).toContain("已应用。");
  });

  it("lets a read-only member look, and offers nothing", async () => {
    const { wrapper } = await show({}, false);
    expect(wrapper.text()).toContain("只能查看");
    const input = wrapper.find('[name="waf-service"]');
    expect(input.attributes("disabled")).toBeDefined();
  });
});

function job() {
  return {
    status: 200,
    body: {
      id: "j-1",
      planId: "p-1",
      status: "succeeded",
      version: 5,
      at: "2026-12-25T10:00:01Z",
    },
  };
}
