import test from "node:test";
import assert from "node:assert/strict";
import type { BackendDNSPolicy, BackendTarget, Spec } from "../src/api.ts";
import { backendPoolError } from "../src/backend-pool-model.ts";
import {
  backendDNSError,
  backendDNSValidationTarget,
} from "../src/backend-dns-model.ts";
import {
  networkDraft,
  networkValidation,
} from "../src/service-network-model.ts";
import { serviceDraft, servicePayload } from "../src/service-payload.ts";

function pool(primary: BackendTarget, ...targets: BackendTarget[]): Spec {
  return {
    ...serviceDraft(),
    ...primary,
    kind: "http",
    backendPool: {
      mode: "priority",
      healthPath: "/health",
      intervalSeconds: 2,
      timeoutMillis: 100,
      targets,
    },
  };
}
function dns(
  target: string,
  family?: BackendDNSPolicy["family"],
): BackendTarget {
  return {
    target,
    backendDNS: { resolver: "127.0.0.1:53", addresses: [], family },
  };
}
function privateDNSPool(
  family: BackendDNSPolicy["family"],
  backupFamily: BackendDNSPolicy["family"],
  targetCIDR: string,
): Spec {
  return {
    ...pool(
      dns("primary.test:19090", family),
      dns("backup.test:19091", backupFamily),
    ),
    listen: "10.77.0.2:18080",
    network: {
      mode: "private-v1",
      sourceCIDRs: ["10.77.0.4/32"],
      targetCIDR,
    },
  };
}
function privateLiteralPool(
  target: string,
  targetCIDR: string,
  backupFamily: BackendDNSPolicy["family"],
): Spec {
  return {
    ...pool({ target }, dns("backup.test:19091", backupFamily)),
    listen: "10.77.0.2:18080",
    network: {
      mode: "private-v1",
      sourceCIDRs: ["10.77.0.4/32"],
      targetCIDR,
    },
  };
}
// The real primary policy path used by App's existing network-field owner.
function primaryNetworkError(
  draft: Spec,
  network = networkDraft(draft.network),
): string | null {
  return networkValidation(
    network,
    draft.kind,
    draft.listen,
    backendDNSValidationTarget(draft, network),
    draft.httpHost,
    draft.backendDNS,
  );
}
const v4 = { target: "127.0.0.1:19090" },
  v6 = { target: "[::1]:19090" },
  backup4 = { target: "127.0.0.1:19091" },
  backup6 = { target: "[::1]:19091" };

// Expectations come from the pool's same-selected-family contract, not a helper
// that repeats its implementation. These call the actual production validator.
test("IPv4 primary rejects a validated IPv6 literal backup", () => {
  assert.equal(backendPoolError(pool(v4, backup6)), "pool-target-0");
});
test("IPv6 primary rejects a validated IPv4 literal backup", () => {
  assert.equal(backendPoolError(pool(v6, backup4)), "pool-target-0");
});
test("same-family literal pools retain both IPv4 and IPv6 support", () => {
  assert.equal(backendPoolError(pool(v4, backup4)), null);
  assert.equal(backendPoolError(pool(v6, backup6)), null);
});
test("family mismatch identifies the second backup after a valid first member", () => {
  assert.equal(
    backendPoolError(pool(v4, backup4, { target: "[::1]:19092" })),
    "pool-target-1",
  );
});
test("fixed IPv4 DNS primary rejects a fixed IPv6 DNS backup at its family control", () => {
  assert.equal(
    backendPoolError(
      pool(dns("primary.test:19090", "ipv4"), dns("backup.test:19091", "ipv6")),
    ),
    "pool-family-0",
  );
});
test("fixed IPv6 DNS primary rejects a fixed IPv4 DNS backup", () => {
  assert.equal(
    backendPoolError(
      pool(dns("primary.test:19090", "ipv6"), dns("backup.test:19091", "ipv4")),
    ),
    "pool-family-0",
  );
});
test("omitted DNS family is validated as IPv4 in primary and backup positions", () => {
  assert.equal(
    backendPoolError(
      pool(dns("primary.test:19090"), dns("backup.test:19091", "ipv6")),
    ),
    "pool-family-0",
  );
  assert.equal(
    backendPoolError(pool(v6, dns("backup.test:19091"))),
    "pool-family-0",
  );
  assert.equal(backendPoolError(pool(v4, dns("backup.test:19091"))), null);
});
test("literal primary maps a conflicting fixed DNS backup to the family control", () => {
  assert.equal(
    backendPoolError(pool(v4, dns("backup.test:19091", "ipv6"))),
    "pool-family-0",
  );
  assert.equal(
    backendPoolError(pool(v6, dns("backup.test:19091", "ipv4"))),
    "pool-family-0",
  );
});
test("fixed DNS primary maps a conflicting literal backup to the target control", () => {
  assert.equal(
    backendPoolError(pool(dns("primary.test:19090", "ipv6"), backup4)),
    "pool-target-0",
  );
  assert.equal(
    backendPoolError(pool(dns("primary.test:19090"), backup6)),
    "pool-target-0",
  );
});
test("matching fixed DNS and literal families remain valid in either position", () => {
  for (const [primary, backup] of [
    [v4, dns("backup.test:19091", "ipv4")],
    [v6, dns("backup.test:19091", "ipv6")],
    [dns("primary.test:19090", "ipv4"), backup4],
    [dns("primary.test:19090", "ipv6"), backup6],
    [dns("primary.test:19090"), dns("backup.test:19091", "ipv4")],
    [dns("primary.test:19090", "ipv6"), dns("backup.test:19091", "ipv6")],
  ] as const)
    assert.equal(backendPoolError(pool(primary, backup)), null);
});

const poisonedPins = [
  [],
  ["127.0.0.1"],
  ["::1"],
  ["127.0.0.1", "::1"],
  ["not-an-address", "8.8.8.8", "::ffff:127.0.0.1"],
];
test("dual DNS primary stays unknown for either preference and every stored pin set", () => {
  for (const preferIPv6 of [false, true])
    for (const addresses of poisonedPins)
      for (const backup of [
        backup4,
        backup6,
        dns("backup.test:19091", "ipv4"),
        dns("backup.test:19091", "ipv6"),
      ]) {
        const primary = dns("primary.test:19090", "dual");
        Object.assign(primary.backendDNS!, {
          preferIPv6,
          addresses: [...addresses],
          cnameChain: ["poisoned.invalid"],
        });
        assert.equal(backendPoolError(pool(primary, backup)), null);
      }
});
test("dual DNS backup stays unknown for either preference and every stored pin set", () => {
  for (const preferIPv6 of [false, true])
    for (const addresses of poisonedPins)
      for (const primary of [
        v4,
        v6,
        dns("primary.test:19090", "ipv4"),
        dns("primary.test:19090", "ipv6"),
      ]) {
        const backup = dns("backup.test:19091", "dual");
        Object.assign(backup.backendDNS!, {
          preferIPv6,
          addresses: [...addresses],
          cnameChain: ["poisoned.invalid"],
        });
        assert.equal(backendPoolError(pool(primary, backup)), null);
      }
});
test("dual-only members with opposing preferences do not invent a selected family", () => {
  const primary = dns("primary.test:19090", "dual"),
    backup = dns("backup.test:19091", "dual");
  primary.backendDNS!.preferIPv6 = true;
  primary.backendDNS!.addresses = ["::1"];
  backup.backendDNS!.preferIPv6 = false;
  backup.backendDNS!.addresses = ["127.0.0.1"];
  assert.equal(backendPoolError(pool(primary, backup)), null);
});
test("unknown primary still rejects contradictory validated known backups", () => {
  for (const preferIPv6 of [false, true]) {
    const primary = dns("primary.test:19090", "dual");
    primary.backendDNS!.preferIPv6 = preferIPv6;
    primary.backendDNS!.addresses = ["127.0.0.1", "::1"];
    assert.equal(
      backendPoolError(pool(primary, backup4, { target: "[::1]:19092" })),
      "pool-target-1",
    );
    assert.equal(
      backendPoolError(pool(primary, backup6, dns("other.test:19092"))),
      "pool-family-1",
    );
    assert.equal(backendPoolError(pool(primary, backup6)), null);
  }
});
test("an unknown intermediate member never clears the known primary family", () => {
  assert.equal(
    backendPoolError(
      pool(v4, dns("backup.test:19091", "dual"), { target: "[::1]:19092" }),
    ),
    "pool-target-1",
  );
});
test("stored pins cannot override a validated fixed DNS family", () => {
  const primary = dns("primary.test:19090", "ipv4"),
    backup = dns("backup.test:19091", "ipv6");
  primary.backendDNS!.addresses = ["::1"];
  backup.backendDNS!.addresses = ["127.0.0.1"];
  assert.equal(backendPoolError(pool(primary, backup)), "pool-family-0");
});

test("pool shape checks still precede any family mismatch", () => {
  const draft = pool(v4, backup6);
  draft.backendPool!.healthPath = "//bad";
  assert.equal(backendPoolError(draft), "pool-path");
  draft.backendPool!.mode = "bad" as NonNullable<Spec["backendPool"]>["mode"];
  assert.equal(backendPoolError(draft), "pool-mode");
  draft.backendPool!.targets = [];
  assert.equal(backendPoolError(draft), "pool-enabled");
});
test("duplicate target takes precedence over conflicting DNS family", () => {
  assert.equal(
    backendPoolError(
      pool(
        dns("primary.test:19090", "ipv4"),
        dns("PRIMARY.test:19090", "ipv6"),
      ),
    ),
    "pool-target-0",
  );
});
test("malformed backup DNS endpoint family and resolver retain their own controls", () => {
  const backup = dns("backup.test:19091", "ipv6"),
    draft = pool(v4, backup);
  backup.backendDNS!.resolver = "not-a-resolver";
  assert.equal(backendPoolError(draft), "pool-resolver-0");
  backup.backendDNS!.family = "bad" as BackendDNSPolicy["family"];
  assert.equal(backendPoolError(draft), "pool-family-0");
  backup.backendDNS!.family = "ipv6";
  backup.target = "bad endpoint";
  assert.equal(backendPoolError(draft), "pool-target-0");
});
test("invalid literal backup TLS identity precedes that member's family mismatch", () => {
  const draft = pool(v4, { ...backup6, tlsServerName: "bad name" });
  draft.upstreamScheme = "https";
  assert.equal(backendPoolError(draft), "pool-tls-0");
});
test("an earlier family conflict precedes malformed fields on a later member", () => {
  assert.equal(
    backendPoolError(pool(v4, backup6, { target: "bad endpoint" })),
    "pool-target-0",
  );
  assert.equal(
    backendPoolError(
      pool(v4, dns("backup.test:19091", "ipv6"), { target: "bad endpoint" }),
    ),
    "pool-family-0",
  );
});
test("malformed primary literals never become a known-family authority", () => {
  for (const target of [
    "bad endpoint",
    "[::not-ip]:19090",
    "[::ffff:127.0.0.1]:19090",
    "127.0.0.01:19090",
    "127.0.0.1:081",
    "8.8.8.8:19090",
    "[2001:db8::1]:19090",
    "127.0.0.1:18080",
  ]) {
    assert.equal(backendPoolError(pool({ target }, backup4)), null, target);
    assert.equal(backendPoolError(pool({ target }, backup6)), null, target);
  }
  const draft = pool({ ...v4, tlsServerName: "bad name" }, backup6);
  draft.upstreamScheme = "https";
  assert.equal(backendPoolError(draft), null);
});
test("malformed primary DNS fields are not relabeled as backup family errors", () => {
  const cases: [BackendTarget, string][] = [
    [
      dns("primary.test:19090", "bad" as BackendDNSPolicy["family"]),
      "backend-dns-family",
    ],
    [
      {
        ...dns("primary.test:19090", "ipv6"),
        backendDNS: { resolver: "bad", addresses: [], family: "ipv6" },
      },
      "backend-dns-resolver",
    ],
    [dns("bad endpoint", "ipv6"), "target"],
    [
      { ...dns("primary.test:19090", "ipv6"), tlsServerName: "hidden.test" },
      "tls-name",
    ],
    [
      {
        ...dns("primary.test:19090", "ipv6"),
        backendDNS: {
          resolver: "127.0.0.1:53",
          addresses: [],
          family: "ipv6",
          preferIPv6: true,
        },
      },
      "backend-dns-family",
    ],
  ];
  for (const [primary, field] of cases) {
    const draft = pool(primary, backup4);
    draft.upstreamScheme = "https";
    assert.equal(backendDNSError(draft, networkDraft()), field);
    assert.equal(backendPoolError(draft), null, field);
  }
});
test("private literal primary only contributes a family after its inherited CIDR validates", () => {
  const draft = pool(
    { target: "10.77.0.3:19090" },
    dns("backup.test:19091", "ipv6"),
  );
  draft.listen = "10.77.0.2:18080";
  draft.network = {
    mode: "private-v1",
    sourceCIDRs: ["10.77.0.4/32"],
    targetCIDR: "10.78.0.0/24",
  };
  assert.equal(primaryNetworkError(draft), "network-target");
  assert.equal(backendPoolError(draft), null);
  draft.network.targetCIDR = "10.77.0.0/24";
  assert.equal(primaryNetworkError(draft), null);
  assert.equal(backendPoolError(draft), "pool-family-0");
});
test("IPv4 literal primary keeps invalid source policy with the primary form", () => {
  const draft = privateLiteralPool("10.77.0.3:19090", "10.77.0.0/24", "ipv6"),
    network = networkDraft(draft.network);
  network.sources = "bad";
  assert.equal(primaryNetworkError(draft, network), "network-sources");
  assert.equal(backendPoolError(draft, network), null);
});
test("IPv6 literal primary keeps invalid source policy with the primary form", () => {
  const draft = privateLiteralPool(
      "[fd42:77::3]:19090",
      "fd42:77::/64",
      "ipv4",
    ),
    network = networkDraft(draft.network);
  network.sources = "bad";
  assert.equal(primaryNetworkError(draft, network), "network-sources");
  assert.equal(backendPoolError(draft, network), null);
});
test("literal primary listener errors do not become secondary family errors", () => {
  for (const template of [
    privateLiteralPool("10.77.0.3:19090", "10.77.0.0/24", "ipv6"),
    privateLiteralPool("[fd42:77::3]:19090", "fd42:77::/64", "ipv4"),
  ])
    for (const listen of ["bad", "127.0.0.1:18080", "10.77.0.2:080"]) {
      const draft = { ...template, listen };
      assert.equal(primaryNetworkError(draft), "listen", listen);
      assert.equal(backendPoolError(draft), null, listen);
    }
});
test("literal primary authority errors do not become secondary family errors", () => {
  for (const draft of [
    privateLiteralPool("10.77.0.3:19090", "10.77.0.0/24", "ipv6"),
    privateLiteralPool("[fd42:77::3]:19090", "fd42:77::/64", "ipv4"),
  ])
    for (const authority of ["bad", "10.77.0.9:18081", "8.8.8.8:18080"]) {
      const network = networkDraft(draft.network);
      network.authority = authority;
      assert.equal(primaryNetworkError(draft, network), "network-authority");
      assert.equal(backendPoolError(draft, network), null);
    }
});
test("valid literal primary policy still detects conflicting fixed DNS families", () => {
  for (const [draft, matchingFamily] of [
    [privateLiteralPool("10.77.0.3:19090", "10.77.0.0/24", "ipv6"), "ipv4"],
    [privateLiteralPool("[fd42:77::3]:19090", "fd42:77::/64", "ipv4"), "ipv6"],
  ] as const) {
    assert.equal(primaryNetworkError(draft), null);
    assert.equal(backendPoolError(draft), "pool-family-0");
    draft.backendPool!.targets[0]!.backendDNS!.family = matchingFamily;
    assert.equal(backendPoolError(draft), null);
  }
});
test("literal primary guard uses the independent network draft without mutation", () => {
  const draft = privateLiteralPool("10.77.0.3:19090", "10.77.0.0/24", "ipv6"),
    network = networkDraft(draft.network);
  network.sources = "bad";
  const beforeDraft = structuredClone(draft),
    beforeNetwork = structuredClone(network),
    payload = servicePayload(draft, network);
  assert.equal(primaryNetworkError(draft, network), "network-sources");
  assert.equal(backendPoolError(draft, network), null);
  assert.equal(backendPoolError(draft), "pool-family-0");
  assert.deepEqual(draft, beforeDraft);
  assert.deepEqual(network, beforeNetwork);
  assert.deepEqual(servicePayload(draft, network), payload);
});
test("invalid literal primary does not suppress backup errors or known contradictions", () => {
  const draft = privateLiteralPool("10.77.0.3:19090", "10.77.0.0/24", "ipv6"),
    network = networkDraft(draft.network);
  network.sources = "bad";
  draft.backendPool!.targets.push(dns("other.test:19092", "ipv4"));
  assert.equal(primaryNetworkError(draft, network), "network-sources");
  assert.equal(backendPoolError(draft, network), "pool-family-1");
  draft.backendPool!.targets[0]!.backendDNS!.resolver = "bad";
  assert.equal(backendPoolError(draft, network), "pool-resolver-0");
  draft.backendPool!.healthPath = "//bad";
  assert.equal(backendPoolError(draft, network), "pool-path");
});
test("literal and fixed DNS primaries retain the same existing policy field ownership", () => {
  for (const [template, badCIDRField] of [
    [
      privateLiteralPool("10.77.0.3:19090", "10.77.0.0/24", "ipv6"),
      "network-target",
    ],
    [
      privateLiteralPool("[fd42:77::3]:19090", "fd42:77::/64", "ipv4"),
      "network-target",
    ],
    [privateDNSPool("ipv4", "ipv6", "10.77.0.0/24"), "target"],
    [privateDNSPool("ipv6", "ipv4", "fd42:77::/64"), "network-target"],
  ] as const) {
    const draft = structuredClone(template),
      network = networkDraft(draft.network);
    assert.equal(primaryNetworkError(draft, network), null);
    assert.equal(backendPoolError(draft, network), "pool-family-0");
    network.sources = "bad";
    assert.equal(primaryNetworkError(draft, network), "network-sources");
    assert.equal(backendPoolError(draft, network), null);
    network.sources = "10.77.0.4/32";
    draft.listen = "bad";
    assert.equal(primaryNetworkError(draft, network), "listen");
    assert.equal(backendPoolError(draft, network), null);
    draft.listen = "10.77.0.2:18080";
    network.authority = "bad";
    assert.equal(primaryNetworkError(draft, network), "network-authority");
    assert.equal(backendPoolError(draft, network), null);
    network.authority = "";
    network.target = "bad";
    assert.equal(primaryNetworkError(draft, network), badCIDRField);
    assert.equal(backendPoolError(draft, network), null);
  }
});
test("disabled networking keeps inactive primary policy fields from hiding literal family conflicts", () => {
  const draft = pool(v4, backup6),
    network = networkDraft();
  network.sources = "bad";
  network.target = "bad";
  network.authority = "bad";
  assert.equal(backendPoolError(draft, network), "pool-target-0");
});
test("fixed IPv6 DNS primary keeps its incompatible IPv4 CIDR error with the primary form", () => {
  const draft = privateDNSPool("ipv6", "ipv4", "10.77.0.0/24");
  assert.equal(primaryNetworkError(draft), "network-target");
  assert.equal(backendPoolError(draft), null);
});
test("malformed IPv6 primary DNS CIDRs do not become backup family errors", () => {
  for (const cidr of [
    "",
    "bad",
    "fd42:77::1/64",
    "fd42:77::/064",
    "fd42:77::/129",
    "2001:db8::/64",
  ]) {
    const draft = privateDNSPool("ipv6", "ipv4", cidr);
    assert.equal(primaryNetworkError(draft), "network-target", cidr);
    assert.equal(backendPoolError(draft), null, cidr);
  }
});
test("invalid IPv4 primary DNS CIDRs preserve their existing primary field", () => {
  for (const [cidr, field] of [
    ["", "network-target"],
    ["bad", "target"],
    ["8.8.8.8/32", "target"],
    ["10.77.0.1/24", "network-target"],
    ["10.77.0.0/024", "network-target"],
    ["10.77.0.0/33", "network-target"],
  ] as const) {
    const draft = privateDNSPool("ipv4", "ipv6", cidr);
    assert.equal(primaryNetworkError(draft), field, cidr);
    assert.equal(backendPoolError(draft), null, cidr);
  }
});
test("valid primary DNS policy still rejects incompatible fixed backup families", () => {
  for (const [family, backupFamily, cidr] of [
    ["ipv6", "ipv4", "fd42:77::/64"],
    ["ipv6", "ipv4", "::1/128"],
    ["ipv6", "ipv4", "fd42:77::5/128"],
    ["ipv4", "ipv6", "10.77.0.0/24"],
    [undefined, "ipv6", "10.77.0.0/24"],
  ] as const) {
    const draft = privateDNSPool(family, backupFamily, cidr);
    assert.equal(primaryNetworkError(draft), null, cidr);
    assert.equal(backendPoolError(draft), "pool-family-0", cidr);
    draft.backendPool!.targets[0]!.backendDNS!.family = family;
    assert.equal(backendPoolError(draft), null, cidr);
  }
});
test("primary DNS policy guard uses the independent network draft without mutation", () => {
  const draft = privateDNSPool("ipv6", "ipv4", "fd42:77::/64"),
    network = networkDraft(draft.network);
  network.target = "10.77.0.0/24";
  const beforeDraft = structuredClone(draft),
    beforeNetwork = structuredClone(network),
    payload = servicePayload(draft, network);
  assert.equal(primaryNetworkError(draft, network), "network-target");
  assert.equal(backendPoolError(draft, network), null);
  assert.equal(backendPoolError(draft), "pool-family-0");
  assert.deepEqual(draft, beforeDraft);
  assert.deepEqual(network, beforeNetwork);
  assert.deepEqual(servicePayload(draft, network), payload);
});
test("other existing primary DNS policy errors do not become secondary family errors", () => {
  const draft = privateDNSPool("ipv6", "ipv4", "fd42:77::/64"),
    network = networkDraft(draft.network);
  network.sources = "bad";
  assert.equal(primaryNetworkError(draft, network), "network-sources");
  assert.equal(backendPoolError(draft, network), null);
  network.sources = "10.77.0.4/32";
  draft.listen = "bad";
  assert.equal(primaryNetworkError(draft, network), "listen");
  assert.equal(backendPoolError(draft, network), null);
  draft.listen = "10.77.0.2:18080";
  network.authority = "10.77.0.9:18081";
  assert.equal(primaryNetworkError(draft, network), "network-authority");
  assert.equal(backendPoolError(draft, network), null);
});
test("invalid primary DNS policy does not suppress existing backup errors or known contradictions", () => {
  const draft = privateDNSPool("ipv6", "ipv4", "10.77.0.0/24");
  draft.backendPool!.targets.push(dns("other.test:19092", "ipv6"));
  assert.equal(primaryNetworkError(draft), "network-target");
  assert.equal(backendPoolError(draft), "pool-family-1");
  draft.backendPool!.targets[0]!.backendDNS!.resolver = "bad";
  assert.equal(backendPoolError(draft), "pool-resolver-0");
});
test("disabled network ignores stale CIDRs without hiding fixed DNS family conflicts", () => {
  const draft = pool(
      dns("primary.test:19090", "ipv6"),
      dns("backup.test:19091", "ipv4"),
    ),
    network = networkDraft();
  network.target = "bad";
  assert.equal(backendPoolError(draft, network), "pool-family-0");
});
test("literal backup CIDR validation still precedes family validation and uses the separate draft", () => {
  const draft = pool(
    { target: "[fd42:77::3]:19090" },
    { target: "[fd42:78::5]:19091" },
  );
  draft.network = {
    mode: "private-v1",
    sourceCIDRs: ["10.77.0.4/32"],
    targetCIDR: "fd42:77::/64",
  };
  assert.equal(backendPoolError(draft), "pool-target-0");
  const network = networkDraft(draft.network);
  network.target = "fd42:78::/64";
  assert.equal(backendPoolError(draft, network), null);
});
test("family validation never mutates drafts network state or payload pin stripping", () => {
  const primary = dns("primary.test:19090", "dual"),
    backup = dns("backup.test:19091", "ipv6");
  primary.backendDNS!.preferIPv6 = true;
  primary.backendDNS!.addresses = ["127.0.0.1"];
  primary.backendDNS!.cnameChain = ["primary-alias.test"];
  backup.backendDNS!.addresses = ["127.0.0.1"];
  backup.backendDNS!.cnameChain = ["backup-alias.test"];
  const draft = pool(primary, backup),
    network = networkDraft(),
    beforeDraft = structuredClone(draft),
    beforeNetwork = structuredClone(network),
    payload = servicePayload(draft, network);
  assert.equal(backendPoolError(draft, network), null);
  assert.deepEqual(draft, beforeDraft);
  assert.deepEqual(network, beforeNetwork);
  assert.deepEqual(servicePayload(draft, network), payload);
  assert.deepEqual(payload.backendDNS!.addresses, []);
  assert.equal(payload.backendDNS!.cnameChain, undefined);
  assert.deepEqual(payload.backendPool!.targets[0]!.backendDNS!.addresses, []);
  assert.equal(
    payload.backendPool!.targets[0]!.backendDNS!.cnameChain,
    undefined,
  );
});
test("inactive pools remain ignored without interpreting their target families", () => {
  const draft = pool(v4, backup6);
  assert.equal(backendPoolError({ ...draft, kind: "tcp" }), null);
  assert.equal(backendPoolError({ ...draft, httpAction: "redirect" }), null);
  assert.equal(backendPoolError({ ...draft, backendPool: undefined }), null);
});
