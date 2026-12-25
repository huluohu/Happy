import { describe, expect, it, vi } from "vitest";
import { afterEach } from "vitest";
import {
  cancelService,
  executeService,
  parseServiceJob,
  parseServicePlan,
  parseServicesState,
  previewService,
  serviceProblem,
} from "../../../src/features/services/model";
import { ApiError } from "../../../src/app/api";
import { sentTo, serveRoutes } from "../../support/harness";

const relay = {
  kind: "tcp",
  name: "relay",
  listen: "127.0.0.1:18110",
  target: "127.0.0.1:19110",
  enabled: false,
};

const state = {
  version: 3,
  appliedVersion: 0,
  writeBlocked: false,
  canWrite: true,
  privateNetworkBlocked: false,
  canConfigurePrivateNetwork: true,
  services: [relay],
  runtime: { relay: "stopped" },
  httpDiagnostics: { site: { code: "upstream_timeout", failures: 2 } },
};

afterEach(() => vi.unstubAllGlobals());

describe("the service list", () => {
  it("reads what the server sends and keeps every field of a service", () => {
    expect(parseServicesState(state)).toEqual(state);
    // A deployment whose private network is spoken for says so; a list
    // without the flags is an older answer and means no to both.
    expect(
      parseServicesState({ ...state, privateNetworkBlocked: true }),
    ).toEqual({ ...state, privateNetworkBlocked: true });
    expect(
      parseServicesState({ ...state, canConfigurePrivateNetwork: false }),
    ).toEqual({ ...state, canConfigurePrivateNetwork: false });
    // A service's own fields are not interpreted: a page sends back what it did not edit.
    expect(
      parseServicesState({
        ...state,
        services: [{ ...relay, network: { mode: "private-v1" } }],
      }).services[0],
    ).toEqual({
      ...relay,
      network: { mode: "private-v1" },
    });
  });

  it("accepts an instance with nothing configured", () => {
    expect(
      parseServicesState({
        version: 0,
        appliedVersion: 0,
        writeBlocked: false,
        canWrite: false,
        services: [],
        runtime: {},
      }),
    ).toMatchObject({ services: [], runtime: {}, canWrite: false });
  });

  it("refuses a list it cannot trust", () => {
    for (const bad of [
      null,
      { ...state, canWrite: "yes" },
      { ...state, version: -1 },
      { ...state, services: [{ listen: "127.0.0.1:1" }] },
      { ...state, services: "relay" },
      { ...state, runtime: { relay: 3 } },
    ]) {
      expect(() => parseServicesState(bad)).toThrow("services_invalid");
    }
  });
});

describe("a reviewed change", () => {
  it("reads a plan to create and a plan to change", () => {
    const creating = {
      id: "p-1",
      version: 4,
      before: null,
      after: relay,
      expires: "2026-12-24T10:00:00Z",
    };
    expect(parseServicePlan(creating)).toEqual(creating);
    const changing = {
      ...creating,
      before: { ...relay, enabled: true },
      after: { ...relay, enabled: false },
    };
    expect(parseServicePlan(changing)).toEqual(changing);
    for (const bad of [
      null,
      { id: "p-1" },
      { ...creating, after: { name: "" } },
      { ...creating, before: "relay" },
    ]) {
      expect(() => parseServicePlan(bad)).toThrow("service_plan_invalid");
    }
  });

  it("sends the whole service to be reviewed, then commits the plan once", async () => {
    const server = serveRoutes({
      "/api/preview": {
        id: "p-1",
        version: 4,
        before: null,
        after: relay,
        expires: "2026-12-24T10:00:00Z",
      },
      // A reply with a `status` key of its own is wrapped, so the table does not mistake it for the HTTP status.
      "/api/execute": {
        status: 200,
        body: {
          id: "j-1",
          planId: "p-1",
          status: "succeeded",
          version: 4,
          at: "2026-12-24T10:00:01Z",
        },
      },
      "/api/cancel": { status: 200, body: { status: "cancelled" } },
    });
    const plan = await previewService(relay);
    expect(sentTo(server, "/api/preview", "POST")).toEqual(relay);
    const job = await executeService(plan);
    expect(sentTo(server, "/api/execute", "POST")).toEqual({
      planId: "p-1",
      key: "p-1-console",
      confirm: true,
    });
    expect(job).toEqual({
      id: "j-1",
      status: "succeeded",
      code: "",
      service: "",
      at: "2026-12-24T10:00:01Z",
    });
    await cancelService("p-1");
    expect(sentTo(server, "/api/cancel", "POST")).toEqual({ planId: "p-1" });
  });

  it("reads how a job ended, and refuses a status it does not know", () => {
    expect(
      parseServiceJob({
        id: "j-1",
        status: "failed",
        code: "listen_failed",
        service: "relay",
        at: "2026-12-24T10:00:01Z",
      }),
    ).toEqual({
      id: "j-1",
      status: "failed",
      code: "listen_failed",
      service: "relay",
      at: "2026-12-24T10:00:01Z",
    });
    for (const bad of [
      null,
      { id: "j-1", status: "done" },
      { id: "j-1", status: "succeeded", at: 3 },
    ]) {
      expect(() => parseServiceJob(bad)).toThrow("service_job_invalid");
    }
  });
});

describe("what a refused change says", () => {
  const refused = (code: string) => serviceProblem(new ApiError(409, code));

  it("names the reasons the page can act on", () => {
    expect(refused("invalid_spec")).toBe("services.error.invalid_spec");
    expect(refused("listen_conflict")).toBe("services.error.listen_conflict");
    expect(refused("forward_cycle")).toBe("services.error.forward_cycle");
    expect(refused("tcp_policy_change_requires_stop")).toBe(
      "services.error.tcp_policy_change_requires_stop",
    );
    expect(refused("management_target_denied")).toBe(
      "services.error.management_target_denied",
    );
    expect(refused("capacity")).toBe("services.error.capacity");
    expect(refused("approval_expired")).toBe("services.error.plan_expired");
    expect(refused("forbidden")).toBe("services.error.forbidden");
  });

  it("keeps to the shared words for busy, unreachable and unknown", () => {
    expect(refused("certificate_busy")).toBe("common.error.busy");
    expect(refused("rate_limited")).toBe("common.error.rate_limited");
    expect(refused("network_error")).toBe("common.error.network");
    expect(refused("something_new")).toBe("common.error.generic");
    expect(serviceProblem(new TypeError("not a response"))).toBe(
      "common.error.generic",
    );
  });
});
