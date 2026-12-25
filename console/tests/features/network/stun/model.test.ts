import { describe, expect, it } from "vitest";
import type { ServicesState } from "../../../../src/features/services/model";
import {
  changesOfStuns,
  draftOfStun,
  draftProblems,
  newStun,
  parseStun,
  payload,
  stuns,
} from "../../../../src/features/network/stun/model";

const udpStun = {
  kind: "stun",
  name: "probe",
  enabled: true,
  listen: "",
  target: "",
  stun: { server: "127.0.0.1:16675", timeoutMs: 1500, attempts: 2 },
};
const tcpStun = {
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

type AnySpec = Record<string, unknown> & { name: string };

function stateWith(...services: AnySpec[]): ServicesState {
  return {
    version: 1,
    appliedVersion: 0,
    writeBlocked: false,
    canWrite: true,
    privateNetworkBlocked: false,
    canConfigurePrivateNetwork: true,
    httpDiagnostics: {},
    services,
    runtime: { probe: "stun_configured" },
  };
}

describe("stun services", () => {
  it("are the stun services, with their transport", () => {
    const list = stuns(
      stateWith(udpStun, tcpStun, {
        kind: "tcp",
        name: "web",
        listen: "127.0.0.1:18080",
        target: "127.0.0.1:8080",
        enabled: false,
      }),
    );
    expect(list.map((s) => s.name)).toEqual(["probe", "tcpprobe"]);
    expect(list[0]).toMatchObject({
      transport: "udp",
      server: "127.0.0.1:16675",
      timeoutMs: 1500,
      attempts: 2,
    });
    expect(list[1]).toMatchObject({ transport: "tcp", attempts: 1 });
  });

  it("keep the stored service, so what this page does not edit survives", () => {
    const stored = parseStun(udpStun);
    const edited = payload(
      { ...draftOfStun(stored), timeoutMs: "900" },
      stored,
    );
    // UDP without an explicit transport keeps its omitted spelling (hash compatibility).
    expect(edited).toEqual({
      kind: "stun",
      name: "probe",
      enabled: true,
      listen: "",
      target: "",
      stun: { server: "127.0.0.1:16675", timeoutMs: 900, attempts: 2 },
    });
    const tcp = parseStun(tcpStun);
    expect(payload(draftOfStun(tcp), tcp)).toEqual(tcpStun);
  });

  it("refuse a stun service they cannot read", () => {
    expect(() => parseStun({ ...udpStun, enabled: "yes" })).toThrow(
      "stun_invalid",
    );
    expect(() =>
      parseStun({ kind: "stun", name: "x", enabled: false }),
    ).toThrow("stun_invalid");
    expect(() =>
      parseStun({ ...tcpStun, stun: { ...tcpStun.stun, attempts: 2 } }),
    ).toThrow("stun_invalid");
  });
});

describe("the stun form", () => {
  const management = "127.0.0.1:16666";
  const draft = {
    ...newStun(),
    name: "probe",
    port: "16675",
    timeoutMs: "1500",
    attempts: "2",
  };

  it("starts with the product's defaults", () => {
    expect(newStun()).toEqual({
      name: "",
      enabled: false,
      host: "127.0.0.1",
      port: "",
      transport: "udp",
      timeoutMs: "1500",
      attempts: "1",
    });
  });

  it("checks the fields the server would refuse", () => {
    expect(draftProblems(draft, [], management)).toEqual({});
    expect(
      draftProblems({ ...draft, name: "probe" }, ["probe"], management),
    ).toEqual({ name: "name_taken" });
    expect(draftProblems({ ...draft, port: "80" }, [], management)).toEqual({
      port: "port_invalid",
    });
    expect(draftProblems({ ...draft, port: "16666" }, [], management)).toEqual({
      port: "management_target",
    });
    expect(
      draftProblems({ ...draft, timeoutMs: "499" }, [], management),
    ).toEqual({ timeoutMs: "timeout_invalid" });
    expect(
      draftProblems({ ...draft, timeoutMs: "3001" }, [], management),
    ).toEqual({ timeoutMs: "timeout_invalid" });
    expect(draftProblems({ ...draft, attempts: "4" }, [], management)).toEqual({
      attempts: "attempts_invalid",
    });
    // TCP allows exactly one attempt.
    expect(
      draftProblems(
        { ...draft, transport: "tcp", attempts: "2" },
        [],
        management,
      ),
    ).toEqual({ attempts: "attempts_invalid" });
    expect(
      draftProblems(
        { ...draft, transport: "tcp", attempts: "1" },
        [],
        management,
      ),
    ).toEqual({});
    // The server may be this machine's other loopback address.
    expect(draftProblems({ ...draft, host: "::1" }, [], management)).toEqual(
      {},
    );
  });

  it("reads a service back into the form", () => {
    expect(draftOfStun(parseStun(udpStun))).toEqual({
      name: "probe",
      enabled: true,
      host: "127.0.0.1",
      port: "16675",
      transport: "udp",
      timeoutMs: "1500",
      attempts: "2",
    });
    expect(draftOfStun(parseStun(tcpStun))).toMatchObject({
      host: "::1",
      transport: "tcp",
      attempts: "1",
    });
  });
});

describe("what a stun change alters", () => {
  it("lists the fields that differ", () => {
    const before = parseStun(udpStun);
    const after = parseStun({
      ...udpStun,
      enabled: false,
      stun: { ...udpStun.stun, timeoutMs: 900 },
    });
    expect(changesOfStuns(before, after)).toEqual([
      { field: "timeoutMs", before: "1500", after: "900" },
      { field: "enabled", before: "on", after: "off" },
    ]);
    expect(
      changesOfStuns(null, parseStun(udpStun)).map((c) => c.field),
    ).toEqual([
      "name",
      "server",
      "transport",
      "timeoutMs",
      "attempts",
      "enabled",
    ]);
  });
});
