import test from "node:test";
import assert from "node:assert/strict";
import {
  backendDNSError,
  backendDNSValidationTarget,
  backendDNSMessage,
} from "../src/backend-dns-model.ts";
import { serviceDraft, servicePayload } from "../src/service-payload.ts";
import { networkDraft, networkValid } from "../src/service-network-model.ts";

test("DNS draft is advisory, detached and raw; network validation does not invent authorized pins", () => {
  const source = {
    name: "web",
    kind: "http" as const,
    listen: "127.0.0.1:18080",
    target: "UPSTREAM.例.TEST.:443",
    enabled: false,
    backendDNS: { resolver: "127.0.0.1:19097", addresses: ["127.0.0.1"] },
  };
  const draft = serviceDraft(source);
  assert.equal(backendDNSError(draft, networkDraft()), null);
  draft.backendDNS!.addresses.push("client-forged");
  assert.deepEqual(source.backendDNS.addresses, ["127.0.0.1"]);
  const payload = servicePayload(draft);
  assert.equal(payload.target, source.target);
  assert.deepEqual(payload.backendDNS, {
    resolver: "127.0.0.1:19097",
    addresses: [],
  });
  const target = backendDNSValidationTarget(draft, networkDraft());
  assert.equal(target, "127.0.0.1:443");
  assert.deepEqual(draft.backendDNS!.addresses, ["127.0.0.1", "client-forged"]);
  const privateNet = networkDraft({
    mode: "private-v1",
    sourceCIDRs: ["10.77.0.0/24"],
    targetCIDR: "10.77.0.0/24",
  });
  assert(
    networkValid(
      privateNet,
      "http",
      "10.77.0.2:18080",
      backendDNSValidationTarget(draft, privateNet),
    ),
  );
  draft.kind = "tcp";
  assert.equal(servicePayload(draft).backendDNS, undefined);
  draft.kind = "http";
  draft.httpAction = "redirect";
  assert.equal(servicePayload(draft).backendDNS, undefined);
});

test("DNS input rejects ambiguous hostname, resolver and overridden TLS identity, and bounds diagnostic messages", () => {
  const base = serviceDraft({
    name: "web",
    kind: "http",
    listen: "127.0.0.1:18080",
    target: "upstream.test:19090",
    enabled: false,
    backendDNS: { resolver: "127.0.0.1:53", addresses: [] },
  });
  for (const target of [
    "127.0.0.1:19090",
    "*.example.test:19090",
    "upstream.test:019090",
    "upstream.test:25",
    "[::1]:443",
    "localhost:443",
  ]) {
    assert.equal(
      backendDNSError({ ...base, target }, networkDraft()),
      "target",
      target,
    );
  }
  for (const resolver of [
    "8.8.8.8:53",
    "localhost:53",
    "127.0.0.2:53",
    "127.0.0.1:80",
    "127.0.0.1:053",
  ]) {
    assert.equal(
      backendDNSError(
        { ...base, backendDNS: { resolver, addresses: [] } },
        networkDraft(),
      ),
      "backend-dns-resolver",
      resolver,
    );
  }
  assert.equal(
    backendDNSError(
      { ...base, upstreamScheme: "https", tlsServerName: "other.test" },
      networkDraft(),
    ),
    "tls-name",
  );
  assert.equal(backendDNSMessage("backend_dns_changed"), "backend_dns_changed");
  assert.equal(
    backendDNSMessage("<unsafe raw packet>"),
    "backend_dns_unavailable",
  );
});

test("loaded CNAME evidence is detached and never sent as draft authority", () => {
  const source = {
    name: "web",
    kind: "http" as const,
    listen: "127.0.0.1:18080",
    target: "upstream.test:443",
    enabled: false,
    backendDNS: {
      resolver: "127.0.0.1:19097",
      addresses: ["127.0.0.1"],
      cnameChain: ["edge.test"],
    },
  };
  const draft = serviceDraft(source);
  draft.backendDNS!.cnameChain!.push("untrusted.test");
  assert.deepEqual(source.backendDNS.cnameChain, ["edge.test"]);
  assert.equal(servicePayload(draft).backendDNS?.cnameChain, undefined);
});

test("IPv6 family and explicit dual preference are sent, while pins and alias evidence are discarded", () => {
  const source = {
    name: "dual",
    kind: "http" as const,
    listen: "127.0.0.1:18080",
    target: "business.test:443",
    enabled: false,
    backendDNS: {
      resolver: "[::1]:19097",
      family: "dual" as const,
      preferIPv6: true,
      addresses: ["127.0.0.1", "::1"],
      cnameChain: ["edge.test"],
    },
  };
  const draft = serviceDraft(source);
  assert.equal(backendDNSError(draft, networkDraft()), null);
  assert.deepEqual(servicePayload(draft).backendDNS, {
    resolver: "[::1]:19097",
    family: "dual",
    preferIPv6: true,
    addresses: [],
  });
  assert.equal(backendDNSValidationTarget(draft, networkDraft()), "[::1]:443");
  draft.backendDNS!.family = "ipv6";
  draft.backendDNS!.preferIPv6 = true;
  assert.equal(backendDNSError(draft, networkDraft()), "backend-dns-family");
  assert.equal(source.backendDNS.family, "dual");
});
