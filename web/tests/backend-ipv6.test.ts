import test from "node:test";
import assert from "node:assert/strict";
import {
  networkDraft,
  networkValidation,
  loopbackEndpointsValid,
  backendResolverValid,
} from "../src/service-network-model.ts";
import { serviceDraft, servicePayload } from "../src/service-payload.ts";
import { backendDNSValidationTarget } from "../src/backend-dns-model.ts";
import { localeKeys, messages } from "../src/locales.ts";

test("native HTTP IPv6 endpoints keep IPv4 frontends and refuse special/mapped/scoped forms", () => {
  assert.equal(
    loopbackEndpointsValid("http", "127.0.0.1:18080", "[::1]:443"),
    true,
  );
  assert.equal(
    loopbackEndpointsValid("tcp", "127.0.0.1:18080", "[::1]:19090"),
    false,
  );
  assert.equal(backendResolverValid("[::1]:53", false), true);
  assert.equal(backendResolverValid("[fd42:77::1]:53", true), true);
  for (const raw of [
    "[fe80::1%lo0]:53",
    "[::ffff:127.0.0.1]:53",
    "[::]:53",
    "[ff02::1]:53",
    "[fc00::1]:53",
    "[2001:db8::1]:53",
    "[0:0:0:0:0:0:0:1]:53",
  ])
    assert.equal(backendResolverValid(raw, true), false, raw);
});
test("dual private target ranges remain detached and preference selects a non-authoritative family placeholder", () => {
  const source = {
    mode: "private-v1" as const,
    sourceCIDRs: ["10.77.0.4/32"],
    targetCIDR: "10.77.0.0/24",
    targetIPv6CIDR: "fd42:77::/64",
  };
  const network = networkDraft(source),
    draft = serviceDraft({
      name: "dual",
      kind: "http",
      listen: "10.77.0.3:18080",
      target: "business.test:443",
      enabled: false,
      backendDNS: {
        resolver: "10.77.0.2:53",
        family: "dual",
        preferIPv6: true,
        addresses: [],
      },
    });
  assert.equal(network.target6, "fd42:77::/64");
  const target = backendDNSValidationTarget(draft, network);
  assert.equal(target, "[fd42:77::]:443");
  assert.equal(
    networkValidation(
      network,
      "http",
      draft.listen,
      target,
      "",
      draft.backendDNS,
    ),
    null,
  );
  assert.equal(
    servicePayload(draft, network).network?.targetIPv6CIDR,
    source.targetIPv6CIDR,
  );
  network.target6 = "fe80::/10";
  assert.equal(
    networkValidation(
      network,
      "http",
      draft.listen,
      backendDNSValidationTarget(draft, network),
      "",
      draft.backendDNS,
    ),
    "network-target6",
  );
  assert.equal(
    networkValidation(
      network,
      "http",
      draft.listen,
      target,
      "",
      draft.backendDNS,
    ),
    "network-target6",
  );
  assert.equal(source.targetIPv6CIDR, "fd42:77::/64");
  assert.equal(networkDraft().target6, "");
});
test("IPv6 family/selection and format explanation have all six message-key locales", () => {
  for (const locale of localeKeys)
    for (const key of [
      "backendDNSFamily",
      "backendDNSIPv6",
      "backendDNSDual",
      "backendDNSPrefer6",
      "backendDNSSelected",
      "backendDNSIPv6Help",
      "networkTarget6",
    ] as const)
      assert.equal(typeof messages[locale][key], "string", locale + " " + key);
});
