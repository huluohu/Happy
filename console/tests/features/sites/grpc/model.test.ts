import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../../src/app/api";
import {
  draftProblems,
  grpcProblem,
  grpcServices,
  newGRPCDraft,
  payload,
  validUpstreamCIDR,
} from "../../../../src/features/sites/grpc/model";
import type { StoredSpec } from "../../../../src/features/services/model";

afterEach(() => vi.unstubAllGlobals());

const proxy = {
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

describe("the list", () => {
  it("is the grpc kinds alone, with their policy read whole", () => {
    const list = grpcServices({
      services: [
        proxy,
        {
          kind: "http",
          name: "site",
          listen: "127.0.0.1:18080",
          target: "127.0.0.1:19090",
          enabled: false,
        },
      ] as unknown as StoredSpec[],
    });
    expect(list.map((service) => service.name)).toEqual(["api"]);
    expect(list[0].grpc).toMatchObject({
      version: "loopback-h2-v1",
      serverName: "api.example.com",
    });
    expect(list[0].grpc.serviceRoutes).toHaveLength(1);
  });
});

describe("the form's own checks", () => {
  it("accepts canonical RFC1918 prefixes for the private upstream", () => {
    expect(validUpstreamCIDR("10.77.0.0/24")).toBe(true);
    expect(validUpstreamCIDR("192.168.31.0/24")).toBe(true);
    expect(validUpstreamCIDR("10.77.0.1/24")).toBe(false);
    expect(validUpstreamCIDR("10.77.0.0/16")).toBe(false);
    expect(validUpstreamCIDR("8.8.8.0/24")).toBe(false);
  });

  it("refuses a draft outside the server's ranges before it is asked", () => {
    const good: Parameters<typeof draftProblems>[0] = {
      ...newGRPCDraft(),
      name: "api",
      listenPort: "18443",
      targetPort: "19443",
      maxRPCSeconds: "60",
      maxConcurrentRPCs: "8",
      serverName: "api.example.com",
      primaryService: "pkg.Main",
      routes: [
        {
          service: "pkg.List",
          target: "127.0.0.1:19501",
          serverName: "api.example.com",
        },
      ],
    };
    expect(draftProblems(good, [])).toEqual({});
    expect(draftProblems({ ...good, maxRPCSeconds: "301" }, [])).toMatchObject({
      maxRPCSeconds: "range_invalid",
    });
    expect(
      draftProblems({ ...good, maxConcurrentRPCs: "17" }, []),
    ).toMatchObject({
      maxConcurrentRPCs: "range_invalid",
    });
    expect(
      draftProblems(
        {
          ...good,
          version: "private-upstream-h2-v1",
          upstreamCIDR: "10.0.0.0/8",
        },
        [],
      ),
    ).toMatchObject({ upstreamCIDR: "cidr_invalid" });
    expect(
      draftProblems(
        {
          ...good,
          routes: [
            { service: "bad name", target: "127.0.0.1:19443", serverName: "x" },
          ],
        },
        [],
      ),
    ).toMatchObject({ routes: "route_invalid" });
    expect(draftProblems({ ...good, targetPort: "18443" }, [])).toMatchObject({
      form: "same_endpoint",
    });
  });
});

describe("the payload", () => {
  it("sends only the fields the gRPC policy allows, with routes bound", () => {
    const draft = {
      ...newGRPCDraft(),
      name: "api",
      listenPort: "18443",
      targetPort: "19443",
      maxRPCSeconds: "60",
      maxConcurrentRPCs: "8",
      serverName: "api.example.com",
      rootPEM: "ROOT",
      frontendProtocol: true,
      httpHost: "api.example.com",
      primaryService: "pkg.Main",
      routes: [
        {
          service: "pkg.List",
          target: "127.0.0.1:19443",
          serverName: "api.example.com",
        },
      ],
    };
    const sent = payload(draft) as Record<string, unknown>;
    expect(Object.keys(sent).sort()).toEqual([
      "enabled",
      "frontendProtocol",
      "grpc",
      "httpHost",
      "kind",
      "listen",
      "name",
      "target",
    ]);
    const grpc = sent.grpc as Record<string, unknown>;
    expect(grpc).toMatchObject({
      version: "loopback-h2-v1",
      maxRPCSeconds: 60,
      serverName: "api.example.com",
      primaryService: "pkg.Main",
    });
    expect(sent.httpHost).toBe("api.example.com:18443");
  });

  it("omits the route binding when there are no routes", () => {
    const sent = payload(newGRPCDraft()) as Record<string, unknown>;
    const grpc = sent.grpc as Record<string, unknown>;
    expect("primaryService" in grpc).toBe(false);
    expect("serviceRoutes" in grpc).toBe(false);
  });
});

describe("what a refusal says", () => {
  it("names the codes the interface has words for", () => {
    expect(grpcProblem(new ApiError(400, "grpc_policy_invalid"))).toBe(
      "sites.grpc.error.invalid",
    );
    expect(grpcProblem(new ApiError(429, "grpc_health_busy"))).toBe(
      "common.error.busy",
    );
    expect(grpcProblem(new Error("x"))).toBe("common.error.generic");
  });
});
