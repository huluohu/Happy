import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../../../src/app/api";
import {
  fetchNamedPair,
  fetchOrdinary,
  fetchPeerStatus,
  fetchRoles,
  frpProblem,
  namedControl,
  ordinaryExecute,
  ordinaryPreview,
  parseManagedSTCP,
  parseNamedPair,
  parseOrdinaryConfig,
  parseOrdinaryTCP,
  parsePeerStatus,
  parseRoleView,
  parseSTCPPrepare,
  roleCommand,
  stcpAction,
} from "../../../../src/features/network/frp/model";

afterEach(() => vi.unstubAllGlobals());

const json =
  (value: unknown, status = 200) =>
  async () =>
    new Response(JSON.stringify(value), { status });

describe("the peer status", () => {
  it("is read as the four keys it is written with", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        json({
          enabled: true,
          relay: "running",
          connector: "",
          visitor: "probe-match",
        }),
      ),
    );
    await expect(fetchPeerStatus()).resolves.toEqual({
      enabled: true,
      relay: "running",
      connector: "",
      visitor: "probe-match",
    });
    expect(() => parsePeerStatus({ enabled: true })).toThrow(
      "frp_peer_status_invalid",
    );
  });
});

describe("a managed role", () => {
  it("reads the view the manager keeps, receipt fields included", () => {
    expect(
      parseRoleView({
        state: "running",
        revision: "a".repeat(32),
        relayIP: "10.77.0.2",
        relayPort: 17441,
        bindAddresses: ["10.77.0.2:17441"],
        serviceName: "nas",
      }),
    ).toMatchObject({ state: "running", serviceName: "nas" });
    expect(
      parseRoleView({
        state: "stopped",
        revision: "b".repeat(32),
        stoppedFromRevision: "c".repeat(32),
      }).stoppedFromRevision,
    ).toBe("c".repeat(32));
  });

  it("saves with the profile, and acts with the revision and no profile", async () => {
    const fetchMock = vi.fn(
      json({ state: "stopped", revision: "a".repeat(32) }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await roleCommand("relay", {
      action: "save",
      revision: "a".repeat(32),
      profile: {
        relayIP: "10.77.0.2",
        relayPort: 17441,
        ca: "CA",
        certificate: "CERT",
        privateKey: "KEY",
        token: "t",
        visitorSecret: "s",
        secondServiceName: "nas-b",
        secondServiceSecret: "s2",
      },
    });
    const [, saveInit] = fetchMock.mock.calls[0] as unknown as [
      string,
      RequestInit,
    ];
    const saveBody = JSON.parse(String(saveInit.body)) as Record<
      string,
      unknown
    >;
    expect(saveBody).toMatchObject({ action: "save", confirm: true });
    expect(
      (saveBody.profile as Record<string, unknown>).secondServiceSecret,
    ).toBe("s2");
    await roleCommand("visitor", { action: "stop", revision: "b".repeat(32) });
    const stopBody = JSON.parse(
      String(
        (fetchMock.mock.calls[1] as unknown as [string, RequestInit])[1].body,
      ),
    ) as Record<string, unknown>;
    expect(stopBody).toEqual({
      action: "stop",
      revision: "b".repeat(32),
      confirm: true,
    });
    expect("profile" in stopBody).toBe(false);
  });

  it("tells an absent manager from a refusal when all six are asked", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL) => {
        const path = String(input);
        if (path.endsWith("/relay"))
          return new Response(
            JSON.stringify({ state: "running", revision: "a".repeat(32) }),
            { status: 200 },
          );
        if (path.endsWith("/relay-secondary"))
          return new Response(
            JSON.stringify({ code: "frp_visitor_unavailable" }),
            { status: 404 },
          );
        return new Response(JSON.stringify({ code: "frp_visitor_forbidden" }), {
          status: 403,
        });
      }),
    );
    const answers = await fetchRoles();
    expect(answers.relay.view).toMatchObject({ state: "running" });
    expect(answers.relaySecondary.unconfigured).toBe(true);
    expect(answers.visitor.refused).toBe(true);
  });
});

describe("the named pair", () => {
  it("reads two slots in their order", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        json({
          port: 17450,
          version: 6,
          services: [
            {
              slot: "a",
              host: "a.example",
              state: "running",
              revision: "a".repeat(32),
            },
            { slot: "b", host: "b.example", state: "retired" },
          ],
        }),
      ),
    );
    await expect(fetchNamedPair()).resolves.toEqual({
      port: 17450,
      version: 6,
      services: [
        {
          slot: "a",
          host: "a.example",
          state: "running",
          revision: "a".repeat(32),
        },
        { slot: "b", host: "b.example", state: "retired", revision: undefined },
      ],
    });
    expect(() =>
      parseNamedPair({
        port: 17450,
        version: 6,
        services: [{ slot: "c", host: "x", state: "running" }],
      }),
    ).toThrow("frp_named_invalid");
  });

  it("sends the retirement preview and the confirmed retire as the server asks", async () => {
    const fetchMock = vi.fn(
      json({ status: "preview", preview: "A".repeat(26), host: "a.example" }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await namedControl({
      action: "preview-retirement",
      slot: "a",
      version: 6,
    });
    expect(
      JSON.parse(
        String(
          (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1].body,
        ),
      ),
    ).toEqual({ action: "preview-retirement", slot: "a", version: 6 });
    await namedControl({
      action: "retire",
      slot: "a",
      preview: "A".repeat(26),
      version: 0,
      confirm: true,
    });
    expect(
      JSON.parse(
        String(
          (fetchMock.mock.calls[1] as unknown as [string, RequestInit])[1].body,
        ),
      ),
    ).toEqual({
      action: "retire",
      slot: "a",
      preview: "A".repeat(26),
      version: 0,
      confirm: true,
    });
  });
});

describe("the managed STCP pair", () => {
  it("reads the owner ledger and the first-boot preparation apart", () => {
    expect(
      parseManagedSTCP({
        status: "bound",
        service: "nas",
        otherService: "nas-b",
        port: 17460,
        version: 3,
        digest: "d".repeat(64),
      }).service,
    ).toBe("nas");
    expect(
      parseSTCPPrepare({
        status: "prepare",
        pins: ["p1", "p2", "p3", "p4", "p5"],
      }).pins,
    ).toHaveLength(5);
  });

  it("runs a preview before the confirmed action", async () => {
    const fetchMock = vi.fn(json({ status: "preview", preview: "tok-1" }));
    vi.stubGlobal("fetch", fetchMock);
    await stcpAction({ action: "start" });
    expect(
      JSON.parse(
        String(
          (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1].body,
        ),
      ),
    ).toEqual({ action: "start" });
    await stcpAction({ action: "start", preview: "tok-1", confirm: true });
    expect(
      JSON.parse(
        String(
          (fetchMock.mock.calls[1] as unknown as [string, RequestInit])[1].body,
        ),
      ),
    ).toEqual({ action: "start", preview: "tok-1", confirm: true });
  });
});

describe("the ordinary TCP connectors", () => {
  it("reads the listing and refuses rows that carry receipt-only fields", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        json([
          {
            id: "nas",
            label: "NAS",
            revision: "a".repeat(32),
            state: "running",
            relayPort: 17471,
            targetPort: 19090,
          },
        ]),
      ),
    );
    await expect(fetchOrdinary()).resolves.toHaveLength(1);
    expect(() =>
      parseOrdinaryTCP({
        id: "nas",
        revision: "a".repeat(32),
        state: "running",
        relayPort: 17471,
        targetPort: 19090,
        stoppedFromRevision: "b".repeat(32),
      }),
    ).toThrow("frp_ordinary_invalid");
  });

  it("previews a stop and commits it with the plan", async () => {
    const fetchMock = vi.fn(
      async (_input: string | URL, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<
          string,
          unknown
        >;
        const receipt = {
          id: "nas",
          revision: "b".repeat(32),
          state: "stopping",
          relayPort: 17471,
          targetPort: 19090,
          stoppedFromRevision: "a".repeat(32),
          relayPortObservation: "unknown",
        };
        return new Response(
          JSON.stringify(
            body.plan
              ? receipt
              : {
                  id: "nas",
                  revision: "a".repeat(32),
                  action: "stop",
                  plan: "p".repeat(32),
                },
          ),
          { status: 200 },
        );
      },
    );
    vi.stubGlobal("fetch", fetchMock);
    const review = await ordinaryPreview({
      id: "nas",
      revision: "a".repeat(32),
      action: "stop",
    });
    expect(review.plan).toBe("p".repeat(32));
    expect(
      JSON.parse(
        String(
          (fetchMock.mock.calls[0] as unknown as [string, RequestInit])[1].body,
        ),
      ),
    ).toEqual({
      id: "nas",
      revision: "a".repeat(32),
      action: "stop",
      confirm: false,
    });
    await ordinaryExecute({
      id: "nas",
      revision: "a".repeat(32),
      action: "stop",
      plan: "p".repeat(32),
    });
    const committed = JSON.parse(
      String(
        (fetchMock.mock.calls[1] as unknown as [string, RequestInit])[1].body,
      ),
    ) as Record<string, unknown>;
    expect(committed).toMatchObject({ confirm: true, plan: "p".repeat(32) });
  });
});

describe("the registry of ordinary connectors", () => {
  it("reads the grants and rows, nulls included", () => {
    const view = parseOrdinaryConfig({
      available: true,
      blocked: false,
      revision: "a".repeat(32),
      grants: [{ id: "nas", relayPort: 17471, targetPort: 19090 }],
      rows: [{ id: "nas", grant: "nas", label: "NAS", busy: false }],
    });
    expect(view.grants).toHaveLength(1);
    expect(
      parseOrdinaryConfig({
        available: false,
        blocked: false,
        revision: "",
        grants: null,
        rows: null,
      }).rows,
    ).toBeNull();
  });
});

describe("what a refusal says", () => {
  it("names the codes the interface has words for", () => {
    expect(frpProblem(new ApiError(403, "frp_visitor_forbidden"))).toBe(
      "network.frp.error.forbidden",
    );
    expect(frpProblem(new ApiError(409, "frp_visitor_port_in_use"))).toBe(
      "network.frp.error.port_in_use",
    );
    expect(frpProblem(new ApiError(404, "frp_visitor_unavailable"))).toBe(
      "network.frp.error.unconfigured",
    );
    expect(frpProblem(new ApiError(409, "frp_managed_control_refused"))).toBe(
      "network.frp.error.control_refused",
    );
    expect(frpProblem(new ApiError(409, "frp_ordinary_stop_unconfirmed"))).toBe(
      "network.frp.error.outcome_unknown",
    );
    expect(frpProblem(new Error("x"))).toBe("common.error.generic");
  });
});
