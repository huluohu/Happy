import { describe, expect, it } from "vitest";
import type { ServicesState } from "../../../../src/features/services/model";
import {
  changes,
  defaultLimits,
  draftOf,
  draftProblems,
  forwardings,
  newDraft,
  payload,
  parseForwarding,
} from "../../../../src/features/network/forwarding/model";

const relay = {
  kind: "tcp",
  name: "relay",
  listen: "127.0.0.1:18110",
  target: "127.0.0.1:19110",
  enabled: true,
};

describe("forwarding rules", () => {
  it("are the services that forward ports, and nothing else", () => {
    const state = {
      version: 1,
      appliedVersion: 0,
      writeBlocked: false,
      canWrite: true,
      runtime: { relay: "listening" },
      services: [
        relay,
        // A service from before kinds were written down is a TCP forward.
        {
          name: "old",
          listen: "127.0.0.1:18111",
          target: "127.0.0.1:19111",
          enabled: false,
        },
        {
          kind: "udp",
          name: "lookup",
          listen: "[::1]:18112",
          target: "[::1]:19112",
          enabled: true,
          udpIdleSeconds: 45,
          udpMaxSessions: 8,
        },
        {
          kind: "http",
          name: "site",
          listen: "127.0.0.1:18080",
          target: "127.0.0.1:19090",
          enabled: false,
        },
        {
          kind: "stun",
          name: "probe",
          listen: "",
          target: "",
          enabled: false,
          stun: { server: "stun.example:3478", timeoutMs: 1500, attempts: 2 },
        },
      ],
    } as unknown as ServicesState;
    const rules = forwardings(state);
    expect(rules.map((rule) => rule.name)).toEqual(["relay", "old", "lookup"]);
    expect(rules[0]).toMatchObject({
      protocol: "tcp",
      enabled: true,
      maxConnections: 0,
      idleSeconds: 0,
      network: null,
    });
    expect(rules[1].protocol).toBe("tcp");
    expect(rules[2]).toMatchObject({
      protocol: "udp",
      idleSeconds: 45,
      maxSessions: 8,
    });
  });

  it("keep the stored service, so what this page does not edit survives a change", () => {
    const withPolicy = {
      ...relay,
      network: {
        mode: "private-v1",
        sourceCIDRs: ["10.0.0.0/8"],
        targetCIDR: "10.0.0.0/8",
      },
    };
    const rule = parseForwarding(withPolicy);
    expect(rule.network).toEqual({
      sources: ["10.0.0.0/8"],
      target: "10.0.0.0/8",
    });
    const edited = payload({ ...draftOf(rule), enabled: false }, rule);
    expect(edited).toEqual({ ...withPolicy, enabled: false });
  });

  it("accept a private-network draft that names real networks, and refuse the rest", () => {
    const good: Parameters<typeof draftProblems>[0] = {
      ...newDraft(),
      name: "lan",
      listenHost: "192.168.31.158",
      listenPort: "18130",
      targetHost: "192.168.31.9",
      targetPort: "19130",
      private: true,
      sources: "192.168.31.0/24, 10.77.0.0/24",
      networkTarget: "192.168.31.0/24",
    };
    expect(draftProblems(good, [], "127.0.0.1:16667")).toEqual({});
    // A loopback host, a non-canonical prefix, a duplicate and a target
    // outside its network are all refused before the server is asked.
    expect(
      draftProblems({ ...good, listenHost: "127.0.0.1" }, [], "x"),
    ).toMatchObject({ listenHost: "private_host_invalid" });
    expect(
      draftProblems({ ...good, targetHost: "::1" }, [], "x"),
    ).toMatchObject({ targetHost: "private_host_invalid" });
    expect(
      draftProblems({ ...good, sources: "192.168.31.0/8" }, [], "x"),
    ).toMatchObject({ sources: "sources_invalid" });
    expect(
      draftProblems(
        { ...good, sources: "10.77.0.0/24, 10.77.0.0/24" },
        [],
        "x",
      ),
    ).toMatchObject({ sources: "sources_duplicate" });
    expect(
      draftProblems({ ...good, networkTarget: "10.77.0.0/24" }, [], "x"),
    ).toMatchObject({ networkTarget: "network_target_outside" });
  });

  it("send the private-network approval for review, and take it back off", () => {
    const on = payload({
      ...newDraft(),
      name: "lan",
      listenHost: "192.168.31.158",
      listenPort: "18130",
      targetHost: "192.168.31.9",
      targetPort: "19130",
      enabled: true,
      private: true,
      sources: "192.168.31.0/24",
      networkTarget: "192.168.31.0/24",
    });
    expect(on.network).toEqual({
      mode: "private-v1",
      sourceCIDRs: ["192.168.31.0/24"],
      targetCIDR: "192.168.31.0/24",
    });
    expect(on.listen).toBe("192.168.31.158:18130");
    const off = payload({
      ...newDraft(),
      name: "local",
      listenPort: "18131",
      targetPort: "19131",
      private: false,
      sources: "leftover",
      networkTarget: "leftover",
    });
    expect(off.network).toBeUndefined();
    // The change review reads the approval as one row.
    const before = parseForwarding(on);
    const after = parseForwarding({ ...on, network: undefined });
    expect(changes(before, after)).toMatchObject([{ field: "network" }]);
  });

  it("refuse a service of their kind that they cannot read", () => {
    expect(() =>
      parseForwarding({ name: "x", listen: "127.0.0.1:1", enabled: false }),
    ).toThrow("forwarding_invalid");
    expect(() => parseForwarding({ ...relay, enabled: "yes" })).toThrow(
      "forwarding_invalid",
    );
    expect(() =>
      parseForwarding({ ...relay, tcpMaxConnections: "many" }),
    ).toThrow("forwarding_invalid");
  });
});

describe("the form", () => {
  const management = "127.0.0.1:16666";
  const valid = {
    ...newDraft(),
    name: "web",
    listenPort: "18080",
    targetPort: "8080",
  };

  it("starts empty, with the product's defaults waiting in the fields", () => {
    expect(newDraft()).toEqual({
      name: "",
      protocol: "tcp",
      listenHost: "127.0.0.1",
      listenPort: "",
      targetHost: "127.0.0.1",
      targetPort: "",
      enabled: false,
      maxConnections: "",
      idleSeconds: "",
      maxSessions: "",
      private: false,
      sources: "",
      networkTarget: "",
    });
    expect(defaultLimits).toEqual({
      tcp: { maxConnections: 64, idleSeconds: 60 },
      udp: { idleSeconds: 30, maxSessions: 32 },
    });
  });

  it("finds what the server would refuse, field by field", () => {
    expect(draftProblems(valid, [], management)).toEqual({});
    expect(
      draftProblems({ ...valid, name: "web" }, ["web"], management),
    ).toEqual({ name: "name_taken" });
    for (const name of ["", "-web", "web.pipe", "a".repeat(49)]) {
      expect(draftProblems({ ...valid, name }, [], management)).toEqual({
        name: "name_invalid",
      });
    }
    expect(
      draftProblems({ ...valid, listenPort: "80" }, [], management),
    ).toEqual({ listenPort: "port_invalid" });
    expect(
      draftProblems({ ...valid, targetPort: "65536" }, [], management),
    ).toEqual({ targetPort: "port_invalid" });
    expect(
      draftProblems({ ...valid, targetPort: "8080x" }, [], management),
    ).toEqual({ targetPort: "port_invalid" });
    expect(
      draftProblems({ ...valid, targetPort: "18080" }, [], management),
    ).toEqual({ form: "same_endpoint" });
    expect(
      draftProblems({ ...valid, listenPort: "16666" }, [], management),
    ).toEqual({ form: "management_target" });
    expect(
      draftProblems({ ...valid, targetPort: "16666" }, [], management),
    ).toEqual({ form: "management_target" });
    // A name being edited is its own, not taken.
    expect(
      draftProblems(
        { ...draftOf(parseForwarding(relay)) },
        ["relay"],
        management,
        "relay",
      ),
    ).toEqual({});
  });

  it("checks the limits of the chosen protocol only", () => {
    const tcp = {
      ...valid,
      maxConnections: "65",
      idleSeconds: "301",
      maxSessions: "99",
    };
    expect(draftProblems(tcp, [], management)).toEqual({
      maxConnections: "limit_invalid",
      idleSeconds: "limit_invalid",
    });
    const udp = {
      ...tcp,
      protocol: "udp" as const,
      maxConnections: "1",
      maxSessions: "33",
    };
    expect(draftProblems(udp, [], management)).toEqual({
      idleSeconds: "limit_invalid",
      maxSessions: "limit_invalid",
    });
    expect(
      draftProblems(
        { ...udp, idleSeconds: "", maxSessions: "32", maxConnections: "" },
        [],
        management,
      ),
    ).toEqual({});
  });

  it("becomes the service the server reviews, carrying only what a rule sets", () => {
    expect(payload(valid)).toEqual({
      name: "web",
      kind: "tcp",
      listen: "127.0.0.1:18080",
      target: "127.0.0.1:8080",
      enabled: false,
    });
    expect(
      payload({
        ...valid,
        protocol: "udp",
        targetHost: "::1",
        enabled: true,
        idleSeconds: "45",
        maxSessions: "8",
        maxConnections: "10",
      }),
    ).toEqual({
      name: "web",
      kind: "udp",
      listen: "127.0.0.1:18080",
      target: "[::1]:8080",
      enabled: true,
      udpIdleSeconds: 45,
      udpMaxSessions: 8,
    });
    // A limit cleared in the form goes back to the default, not to zero.
    const stored = parseForwarding({
      ...relay,
      tcpMaxConnections: 16,
      tcpIdleSeconds: 120,
    });
    expect(payload(draftOf(stored), stored)).toEqual({
      ...relay,
      tcpMaxConnections: 16,
      tcpIdleSeconds: 120,
    });
    expect(payload({ ...draftOf(stored), maxConnections: "" }, stored)).toEqual(
      { ...relay, tcpIdleSeconds: 120 },
    );
  });

  it("reads a rule back into the form", () => {
    expect(
      draftOf(parseForwarding({ ...relay, tcpMaxConnections: 16 })),
    ).toEqual({
      name: "relay",
      protocol: "tcp",
      listenHost: "127.0.0.1",
      listenPort: "18110",
      targetHost: "127.0.0.1",
      targetPort: "19110",
      enabled: true,
      maxConnections: "16",
      idleSeconds: "",
      maxSessions: "",
      private: false,
      sources: "",
      networkTarget: "",
    });
    expect(
      draftOf(
        parseForwarding({
          kind: "udp",
          name: "lookup",
          listen: "[::1]:53",
          target: "[::1]:5353",
          enabled: false,
        }),
      ),
    ).toMatchObject({
      protocol: "udp",
      listenHost: "::1",
      listenPort: "53",
      targetPort: "5353",
    });
  });
});

describe("what a change alters", () => {
  it("lists the fields that differ, with limits as the reader sees them", () => {
    const before = parseForwarding({ ...relay, tcpMaxConnections: 16 });
    const after = parseForwarding({
      ...relay,
      enabled: false,
      tcpMaxConnections: 32,
      target: "127.0.0.1:19111",
    });
    expect(changes(before, after)).toEqual([
      { field: "target", before: "127.0.0.1:19110", after: "127.0.0.1:19111" },
      { field: "enabled", before: "on", after: "off" },
      { field: "maxConnections", before: "16", after: "32" },
    ]);
    // A default read back as a default is no change at all.
    expect(changes(parseForwarding(relay), parseForwarding(relay))).toEqual([]);
    expect(changes(null, parseForwarding(relay))).toEqual([
      { field: "name", before: "", after: "relay" },
      { field: "protocol", before: "", after: "tcp" },
      { field: "listen", before: "", after: "127.0.0.1:18110" },
      { field: "target", before: "", after: "127.0.0.1:19110" },
      { field: "enabled", before: "", after: "on" },
      { field: "maxConnections", before: "", after: "64" },
      { field: "idleSeconds", before: "", after: "60" },
    ]);
  });
});
