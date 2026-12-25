import { describe, expect, it } from "vitest";
import type { ServicesState } from "../../../../src/features/services/model";
import {
  changesOfRecords,
  draftOfRecord,
  draftProblems,
  newRecord,
  parseRecord,
  payload,
  records,
  type RecordDraft,
} from "../../../../src/features/network/ddns/model";

const fixtureRecord = {
  kind: "ddns",
  name: "home",
  enabled: true,
  listen: "",
  target: "",
  ddns: {
    provider: "fixture-v1",
    endpoint: "127.0.0.1:19080",
    domain: "home.example.com",
    ipv4: "203.0.113.7",
    ipv6: "",
    ttl: 300,
  },
};

const cloudflareRecord = {
  kind: "ddns",
  name: "remote",
  enabled: true,
  listen: "",
  target: "",
  cloudflareDNS: {
    provider: "cloudflare-v1",
    credentialRef: "home-token",
    zoneId: "a".repeat(32),
    recordId: "b".repeat(32),
    recordName: "remote.example.com",
    recordType: "A",
    content: "203.0.113.9",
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
    runtime: {},
  };
}

describe("ddns records", () => {
  it("are the ddns services, with their provider", () => {
    const list = records(
      stateWith(fixtureRecord, cloudflareRecord, {
        kind: "tcp",
        name: "web",
        listen: "127.0.0.1:18080",
        target: "127.0.0.1:8080",
        enabled: false,
      }),
    );
    expect(list.map((record) => record.name)).toEqual(["home", "remote"]);
    expect(list[0]).toMatchObject({
      provider: "fixture",
      enabled: true,
      domain: "home.example.com",
      address: "203.0.113.7",
    });
    expect(list[1]).toMatchObject({
      provider: "cloudflare",
      recordName: "remote.example.com",
      recordType: "A",
      address: "203.0.113.9",
    });
  });

  it("keep the stored service, so what this page does not edit survives", () => {
    const stored = parseRecord(fixtureRecord);
    const edited = payload({ ...draftOfRecord(stored), ttl: "600" }, stored);
    expect(edited).toEqual({
      ...fixtureRecord,
      ddns: { ...fixtureRecord.ddns, ttl: 600 },
    });
    // The exact-shape rule: a ddns record carries nothing else.
    expect(
      payload(
        draftOfRecord(parseRecord(cloudflareRecord)),
        parseRecord(cloudflareRecord),
      ),
    ).toEqual(cloudflareRecord);
  });

  it("refuse a ddns service they cannot read", () => {
    expect(() => parseRecord({ ...fixtureRecord, enabled: "yes" })).toThrow(
      "ddns_invalid",
    );
    expect(() =>
      parseRecord({ kind: "ddns", name: "x", enabled: false }),
    ).toThrow("ddns_invalid");
    expect(() =>
      parseRecord({
        ...cloudflareRecord,
        cloudflareDNS: {
          ...cloudflareRecord.cloudflareDNS,
          recordType: "CNAME",
        },
      }),
    ).toThrow("ddns_invalid");
  });
});

describe("the record form", () => {
  const management = "127.0.0.1:16666";
  const fixtureDraft: RecordDraft = {
    ...newRecord("fixture"),
    name: "home",
    enabled: true,
    endpointPort: "19080",
    domain: "home.example.com",
    ipv4: "203.0.113.7",
    ttl: "300",
  };
  const cloudflareDraft: RecordDraft = {
    ...newRecord("cloudflare"),
    name: "remote",
    enabled: true,
    credentialRef: "home-token",
    zoneId: "a".repeat(32),
    recordId: "b".repeat(32),
    recordName: "remote.example.com",
    recordType: "A",
    content: "203.0.113.9",
  };

  it("starts with the provider chosen and nothing else", () => {
    expect(newRecord("fixture")).toEqual({
      provider: "fixture",
      name: "",
      enabled: false,
      endpointHost: "127.0.0.1",
      endpointPort: "",
      domain: "",
      ipv4: "",
      ipv6: "",
      ttl: "300",
      credentialRef: "",
      zoneId: "",
      recordId: "",
      recordName: "",
      recordType: "A",
      content: "",
    });
  });

  it("checks the fixture fields the server would refuse", () => {
    expect(draftProblems(fixtureDraft, [], management)).toEqual({});
    expect(
      draftProblems({ ...fixtureDraft, name: "home" }, ["home"], management),
    ).toEqual({ name: "name_taken" });
    expect(
      draftProblems({ ...fixtureDraft, endpointPort: "80" }, [], management),
    ).toEqual({ endpointPort: "port_invalid" });
    expect(
      draftProblems({ ...fixtureDraft, endpointPort: "16666" }, [], management),
    ).toEqual({ endpointPort: "management_target" });
    expect(
      draftProblems({ ...fixtureDraft, domain: "one-label" }, [], management),
    ).toEqual({ domain: "domain_invalid" });
    expect(
      draftProblems(
        { ...fixtureDraft, domain: "HOME.example.com" },
        [],
        management,
      ),
    ).toEqual({ domain: "domain_invalid" });
    expect(
      draftProblems({ ...fixtureDraft, ipv4: "203.0.113" }, [], management),
    ).toEqual({ address: "address_invalid" });
    expect(
      draftProblems(
        { ...fixtureDraft, ipv4: "203.0.113.7", ipv6: "::ffff:203.0.113.7" },
        [],
        management,
      ),
    ).toEqual({ address: "address_invalid" });
    // A v6 address may replace the v4 one; the canonical spelling is required.
    expect(
      draftProblems(
        { ...fixtureDraft, ipv4: "", ipv6: "2001:db8::1" },
        [],
        management,
      ),
    ).toEqual({});
    expect(
      draftProblems(
        { ...fixtureDraft, ipv4: "", ipv6: "2001:0DB8::1" },
        [],
        management,
      ),
    ).toEqual({ address: "address_invalid" });
    expect(
      draftProblems({ ...fixtureDraft, ttl: "59" }, [], management),
    ).toEqual({ ttl: "ttl_invalid" });
    expect(
      draftProblems({ ...fixtureDraft, ttl: "86401" }, [], management),
    ).toEqual({ ttl: "ttl_invalid" });
    // Nothing filled at all: no address is the form's own refusal, one field per field.
    const empty = {
      ...newRecord("fixture"),
      name: "x",
      enabled: true,
      endpointPort: "19080",
      domain: "home.example.com",
    };
    expect(draftProblems(empty, [], management)).toEqual({
      address: "address_required",
    });
  });

  it("checks the cloudflare fields the server would refuse", () => {
    expect(draftProblems(cloudflareDraft, [], management)).toEqual({});
    expect(
      draftProblems(
        { ...cloudflareDraft, credentialRef: "1token" },
        [],
        management,
      ),
    ).toEqual({ credentialRef: "credential_invalid" });
    expect(
      draftProblems(
        { ...cloudflareDraft, credentialRef: "t".repeat(33) },
        [],
        management,
      ),
    ).toEqual({ credentialRef: "credential_invalid" });
    expect(
      draftProblems(
        { ...cloudflareDraft, zoneId: "a".repeat(31) },
        [],
        management,
      ),
    ).toEqual({ zoneId: "id_invalid" });
    expect(
      draftProblems(
        { ...cloudflareDraft, zoneId: "g".repeat(32) },
        [],
        management,
      ),
    ).toEqual({ id_invalid: undefined, zoneId: "id_invalid" } as never);
    expect(
      draftProblems(
        { ...cloudflareDraft, recordName: "Remote.example.com" },
        [],
        management,
      ),
    ).toEqual({ recordName: "record_invalid" });
    expect(
      draftProblems(
        { ...cloudflareDraft, recordType: "AAAA", content: "203.0.113.9" },
        [],
        management,
      ),
    ).toEqual({ content: "content_invalid" });
    expect(
      draftProblems(
        { ...cloudflareDraft, recordType: "AAAA", content: "2001:db8::1" },
        [],
        management,
      ),
    ).toEqual({});
    expect(
      draftProblems(
        { ...cloudflareDraft, content: "2001:0db8:0000::1" },
        [],
        management,
      ),
    ).toEqual({ content: "content_invalid" });
  });

  it("reads a record back into its form", () => {
    expect(draftOfRecord(parseRecord(fixtureRecord))).toMatchObject({
      provider: "fixture",
      endpointPort: "19080",
      domain: "home.example.com",
      ipv4: "203.0.113.7",
      ttl: "300",
    });
    expect(draftOfRecord(parseRecord(cloudflareRecord))).toMatchObject({
      provider: "cloudflare",
      credentialRef: "home-token",
      recordType: "A",
      content: "203.0.113.9",
    });
  });
});

describe("what a record change alters", () => {
  it("lists the fields that differ in the reader's words", () => {
    const before = parseRecord(fixtureRecord);
    const after = parseRecord({
      ...fixtureRecord,
      enabled: false,
      ddns: { ...fixtureRecord.ddns, ttl: 600, ipv4: "203.0.113.8" },
    });
    expect(changesOfRecords(before, after)).toEqual([
      { field: "address", before: "203.0.113.7", after: "203.0.113.8" },
      { field: "ttl", before: "300", after: "600" },
      { field: "enabled", before: "on", after: "off" },
    ]);
    expect(
      changesOfRecords(null, parseRecord(fixtureRecord)).map(
        (change) => change.field,
      ),
    ).toEqual([
      "name",
      "provider",
      "endpoint",
      "domain",
      "address",
      "ttl",
      "enabled",
    ]);
  });
});
