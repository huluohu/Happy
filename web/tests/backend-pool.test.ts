import test from "node:test";
import assert from "node:assert/strict";
import {
  serviceDraft,
  servicePayload,
  replaceServiceDraft,
} from "../src/service-payload.ts";

function source() {
  return {
    ...serviceDraft(),
    kind: "http" as const,
    backendPool: {
      mode: "priority" as const,
      healthPath: "/health",
      intervalSeconds: 2,
      timeoutMillis: 100,
      targets: [
        {
          target: "backup.test:19091",
          backendDNS: {
            resolver: "127.0.0.1:19053",
            addresses: ["127.0.0.1"],
            cnameChain: ["alias.test"],
          },
        },
      ],
    },
  };
}
test("pool editor is detached and cross-service replacement removes every secondary", () => {
  const s = source();
  const draft = serviceDraft(s) as ReturnType<typeof source>;
  draft.backendPool.targets[0]!.backendDNS!.addresses.push("127.0.0.2");
  draft.backendPool.targets[0]!.target = "changed.test:19091";
  assert.equal(s.backendPool.targets[0]!.target, "backup.test:19091");
  assert.deepEqual(s.backendPool.targets[0]!.backendDNS!.addresses, [
    "127.0.0.1",
  ]);
  replaceServiceDraft(draft, serviceDraft());
  assert.equal(draft.backendPool, undefined);
});
test("pool payload never sends observed pins/aliases or hidden protocol policy", () => {
  const draft = source();
  const payload = servicePayload(draft) as ReturnType<typeof source>;
  assert.deepEqual(payload.backendPool.targets[0]!.backendDNS!.addresses, []);
  assert.equal(
    payload.backendPool.targets[0]!.backendDNS!.cnameChain,
    undefined,
  );
  assert.deepEqual(draft.backendPool.targets[0]!.backendDNS!.addresses, [
    "127.0.0.1",
  ]);
  assert.equal(
    (servicePayload({ ...draft, kind: "tcp" }) as ReturnType<typeof source>)
      .backendPool,
    undefined,
  );
  assert.equal(
    (
      servicePayload({ ...draft, httpAction: "redirect" }) as ReturnType<
        typeof source
      >
    ).backendPool,
    undefined,
  );
});

import * as poolModel from "../src/backend-pool-model.ts";
const backendPoolError = (draft: Parameters<typeof serviceDraft>[0]) => {
  assert.equal(
    typeof poolModel.backendPoolError,
    "function",
    "pool policy validator is missing",
  );
  return poolModel.backendPoolError(draft!);
};
import { readFileSync } from "node:fs";
import { messages } from "../src/locales.ts";
test("pool policy validates exact bounds and focuses the first invalid field", () => {
  const draft = source();
  assert.equal(backendPoolError(draft), null);
  for (const value of [1, 61, 2.5]) {
    assert.equal(
      backendPoolError({
        ...draft,
        backendPool: { ...draft.backendPool, intervalSeconds: value },
      }),
      "pool-interval",
    );
  }
  for (const value of [99, 1001, 100.5]) {
    assert.equal(
      backendPoolError({
        ...draft,
        backendPool: { ...draft.backendPool, timeoutMillis: value },
      }),
      "pool-timeout",
    );
  }
  for (const path of [
    "",
    "//host",
    "/a?b",
    "/a%20",
    "/a#b",
    "/{a}",
    "/../a",
    "/a\\b",
    "/" + "a".repeat(256),
  ]) {
    assert.equal(
      backendPoolError({
        ...draft,
        backendPool: { ...draft.backendPool, healthPath: path },
      }),
      "pool-path",
    );
  }
  assert.equal(
    backendPoolError({
      ...draft,
      backendPool: { ...draft.backendPool, targets: [] },
    }),
    "pool-enabled",
  );
  assert.equal(
    backendPoolError({
      ...draft,
      backendPool: {
        ...draft.backendPool,
        targets: [{ target: draft.target }],
      },
    }),
    "pool-target-0",
  );
});
test("copy mode keeps secondary state detached and strips hidden TLS policy", () => {
  const draft = source();
  const copy = serviceDraft(draft, "copy");
  assert.equal(copy.enabled, false);
  copy.backendPool!.targets[0]!.backendDNS!.cnameChain!.push("other.test");
  assert.deepEqual(draft.backendPool.targets[0]!.backendDNS!.cnameChain, [
    "alias.test",
  ]);
  const payload = servicePayload({
    ...draft,
    backendPool: {
      ...draft.backendPool,
      targets: [
        { ...draft.backendPool.targets[0]!, tlsServerName: "hidden.test" },
      ],
    },
  });
  assert.equal(payload.backendPool!.targets[0]!.tlsServerName, undefined);
});
test("pool form and review use translated controls without theme-specific styles", () => {
  const app = readFileSync(new URL("../src/App.vue", import.meta.url), "utf8");
  const review = readFileSync(
    new URL("../src/ConfigurationReview.vue", import.meta.url),
    "utf8",
  );
  assert.ok(app.includes("BackendPoolForm"));
  assert.ok(review.includes("BackendPoolReview"));
  for (const locale of Object.values(messages)) {
    assert.ok(locale.poolEnable);
    assert.ok(locale.poolHealthHelp);
  }
});

test("pool DNS identity strips an invisible TLS override from outbound HTTPS", () => {
  const draft = source();
  draft.upstreamScheme = "https";
  draft.backendPool.targets[0]!.tlsServerName =
    "obsolete-literal-identity.test";
  const payload = servicePayload(draft);
  assert.equal(payload.backendPool!.targets[0]!.tlsServerName, undefined);
  assert.equal(
    draft.backendPool.targets[0]!.tlsServerName,
    "obsolete-literal-identity.test",
  );
});

test("pool secondary errors map malformed endpoint resolver family and TLS identity to actual controls", () => {
  const draft = source();
  const member = draft.backendPool.targets[0]!;
  member.target = "not-an-endpoint";
  assert.equal(backendPoolError(draft), "pool-target-0");
  member.target = "backup.test:19091";
  member.backendDNS!.resolver = "not-a-resolver";
  assert.equal(backendPoolError(draft), "pool-resolver-0");
  member.backendDNS!.resolver = "127.0.0.1:19053";
  member.backendDNS!.family = "invalid";
  assert.equal(backendPoolError(draft), "pool-family-0");
  delete member.backendDNS!.family;
  member.backendDNS = undefined;
  member.target = "127.0.0.1:19091";
  draft.upstreamScheme = "https";
  for (const name of [
    "bad name",
    "bad/name",
    "bad.test:443",
    "-bad.test",
    "a".repeat(254),
  ]) {
    member.tlsServerName = name;
    assert.equal(backendPoolError(draft), "pool-tls-0", name);
  }
  for (const name of ["", "good.test", "127.0.0.1", "::1", "2001:db8::1"]) {
    member.tlsServerName = name;
    assert.equal(backendPoolError(draft), null, name);
  }
  member.target = "[::1]:19091";
  draft.target = "[::1]:19090";
  assert.equal(backendPoolError(draft), null);
});

test("pool TLS identity validator follows Go IP syntax and status labels cover all six locales", () => {
  for (const name of [
    "2001:0db8:0:0:0:0:0:1",
    "::ffff:127.0.0.1",
    "2001:DB8::1",
  ])
    assert.equal(poolModel.backendTLSNameValid(name), true, name);
  for (const name of ["[::1]", "::not-ip", "fe80::1%en0", "a..b", "a."])
    assert.equal(poolModel.backendTLSNameValid(name), false, name);
  for (const locale of Object.values(messages)) {
    for (const [mode, key] of [
      ["primary", "poolPrimary"],
      ["priority", "poolPriority"],
      ["round-robin", "poolRoundRobin"],
    ])
      assert.equal(locale[poolModel.poolModeMessage(mode!)], locale[key!]);
    for (const [code, key] of [
      ["healthy", "poolHealthy"],
      ["unhealthy", "poolUnhealthy"],
      ["pending", "poolPending"],
      ["stale", "poolStale"],
      ["revoked", "poolRevoked"],
      ["security-revoked", "poolRevoked"],
      ["available", "poolAvailable"],
      ["unavailable", "poolUnavailable"],
      ["stopped", "poolStopped"],
      ["future-code", "poolUnknown"],
    ]) {
      assert.equal(locale[poolModel.poolHealthMessage(code!)], locale[key!]);
      assert.ok(locale[key!]);
    }
  }
});

import { networkDraft } from "../src/service-network-model.ts";
import type { Spec } from "../src/api.ts";

function literalPool(...targets: string[]): Spec {
  return {
    ...serviceDraft(),
    kind: "http",
    listen: "10.77.0.2:18080",
    target: "10.77.0.3:19090",
    network: {
      mode: "private-v1",
      sourceCIDRs: ["10.77.0.4/32"],
      targetCIDR: "10.77.0.0/24",
    },
    backendPool: {
      mode: "priority",
      healthPath: "/health",
      intervalSeconds: 2,
      timeoutMillis: 100,
      targets: targets.map((target) => ({ target })),
    },
  };
}

test("literal backup outside the inherited target CIDR identifies its own field", () => {
  assert.equal(
    poolModel.backendPoolError(literalPool("10.78.0.3:19091")),
    "pool-target-0",
  );
  assert.equal(
    poolModel.backendPoolError(literalPool("10.77.0.5:19091")),
    null,
  );
});

test("literal backup CIDR containment includes both bounds and exact host prefixes", () => {
  const draft = literalPool("10.77.0.5:19091");
  const network = networkDraft(draft.network);
  for (const [cidr, target, want] of [
    ["10.77.0.0/24", "10.77.0.0:19091", null],
    ["10.77.0.0/24", "10.77.0.255:19091", null],
    ["10.77.0.0/24", "10.76.255.255:19091", "pool-target-0"],
    ["10.77.0.0/24", "10.77.1.0:19091", "pool-target-0"],
    ["10.77.0.5/32", "10.77.0.5:19091", null],
    ["10.77.0.5/32", "10.77.0.4:19091", "pool-target-0"],
    ["10.77.0.5/32", "10.77.0.6:19091", "pool-target-0"],
  ] as const) {
    network.target = cidr;
    draft.backendPool!.targets[0]!.target = target;
    assert.equal(
      poolModel.backendPoolError(draft, network),
      want,
      `${cidr} ${target}`,
    );
  }
});

test("backup CIDR errors preserve member order and earlier shape duplicate and TLS errors", () => {
  const draft = literalPool(
    "10.77.0.5:19091",
    "10.78.0.6:19092",
    "10.79.0.7:19093",
  );
  assert.equal(poolModel.backendPoolError(draft), "pool-target-1");
  draft.backendPool!.targets[1]!.target = "10.77.0.6:19092";
  assert.equal(poolModel.backendPoolError(draft), "pool-target-2");
  draft.backendPool!.targets[0]!.target = draft.target;
  assert.equal(poolModel.backendPoolError(draft), "pool-target-0");
  draft.backendPool!.targets[0]!.target = "10.77.0.5:19091";
  draft.upstreamScheme = "https";
  draft.backendPool!.targets[0]!.tlsServerName = "bad name";
  assert.equal(poolModel.backendPoolError(draft), "pool-tls-0");
  draft.backendPool!.healthPath = "//bad";
  assert.equal(poolModel.backendPoolError(draft), "pool-path");
});

test("literal backups use the independent network draft without mutating inputs or payload", () => {
  const draft = literalPool("10.78.0.5:19091");
  const network = networkDraft(draft.network);
  network.target = "10.78.0.0/24";
  const beforeDraft = structuredClone(draft),
    beforeNetwork = structuredClone(network);
  const payload = servicePayload(draft, network);
  assert.equal(poolModel.backendPoolError(draft, network), null);
  assert.equal(poolModel.backendPoolError(draft), "pool-target-0");
  assert.deepEqual(draft, beforeDraft);
  assert.deepEqual(network, beforeNetwork);
  assert.deepEqual(servicePayload(draft, network), payload);
});

test("literal backup CIDR checks do not report unrelated source listener or authority errors", () => {
  const draft = literalPool("10.77.0.5:19091");
  const network = networkDraft(draft.network);
  draft.listen = "not-a-listener";
  network.sources = "not-a-source";
  network.authority = "not-an-authority";
  assert.equal(poolModel.backendPoolError(draft, network), null);
  draft.backendPool!.targets[0]!.target = "10.78.0.5:19091";
  assert.equal(poolModel.backendPoolError(draft, network), "pool-target-0");
});

test("literal backups reject noncanonical unsafe and wrong-family target prefixes", () => {
  const draft = literalPool("10.77.0.5:19091");
  const network = networkDraft(draft.network);
  for (const cidr of [
    "",
    "bad",
    "10.77.0.1/24",
    "10.77.0.0/024",
    "10.77.0.0/33",
    "0.0.0.0/0",
    "8.8.8.8/32",
    "fd42:77::/64",
  ]) {
    network.target = cidr;
    assert.equal(
      poolModel.backendPoolError(draft, network),
      "pool-target-0",
      cidr,
    );
  }
});

test("literal backup IPv6 containment uses its own TargetCIDR including ULA bounds and host prefix", () => {
  const draft = literalPool("[fd42:77::5]:19091");
  draft.target = "[fd42:77::3]:19090";
  const network = networkDraft(draft.network);
  for (const [cidr, target, want] of [
    ["fd42:77::/64", "[fd42:77::]:19091", null],
    ["fd42:77::/64", "[fd42:77::ffff:ffff:ffff:ffff]:19091", null],
    [
      "fd42:77::/64",
      "[fd42:76:ffff:ffff:ffff:ffff:ffff:ffff]:19091",
      "pool-target-0",
    ],
    ["fd42:77::/64", "[fd42:77:0:1::]:19091", "pool-target-0"],
    ["fd42:77::/64", "[fd42:78::5]:19091", "pool-target-0"],
    ["fd42:77::5/128", "[fd42:77::5]:19091", null],
    ["fd42:77::5/128", "[fd42:77::6]:19091", "pool-target-0"],
    ["fd42:77::1/64", "[fd42:77::5]:19091", "pool-target-0"],
    ["fd42:77::/064", "[fd42:77::5]:19091", "pool-target-0"],
    ["10.77.0.0/24", "[fd42:77::5]:19091", "pool-target-0"],
    ["::1/128", "[::1]:443", null],
    ["::1/128", "[fd42:77::5]:19091", "pool-target-0"],
  ] as const) {
    network.target = cidr;
    draft.backendPool!.targets[0]!.target = target;
    assert.equal(
      poolModel.backendPoolError(draft, network),
      want,
      `${cidr} ${target}`,
    );
  }
});

test("literal backups cannot inherit a dual DNS member's extra IPv6 policy", () => {
  const draft = literalPool("10.77.0.5:19091");
  draft.target = "primary.test:19090";
  draft.backendDNS = {
    family: "dual",
    resolver: "127.0.0.1:53",
    addresses: [],
  };
  const network = networkDraft(draft.network);
  network.target6 = "fd42:77::/64";
  for (const target of ["10.77.0.5:19091", "[fd42:77::5]:19091"]) {
    draft.backendPool!.targets[0]!.target = target;
    assert.equal(
      poolModel.backendPoolError(draft, network),
      "pool-target-0",
      target,
    );
  }
  // A hidden stale target6 is not sent when the primary is not dual DNS.
  delete draft.backendDNS;
  draft.target = "10.77.0.3:19090";
  draft.backendPool!.targets[0]!.target = "10.77.0.5:19091";
  assert.equal(
    servicePayload(draft, network).network!.targetIPv6CIDR,
    undefined,
  );
  assert.equal(poolModel.backendPoolError(draft, network), null);
});

test("disabled network keeps loopback-only literal backups and standard HTTP ports", () => {
  const draft = literalPool("127.0.0.1:443");
  draft.listen = "127.0.0.1:18080";
  draft.target = "127.0.0.1:19090";
  const network = networkDraft();
  network.target = "invalid-unused-prefix";
  network.target6 = "invalid-unused-prefix";
  for (const target of [
    "127.0.0.1:80",
    "127.0.0.1:443",
    "[::1]:80",
    "[::1]:443",
  ]) {
    draft.target = target.startsWith("[") ? "[::1]:19090" : "127.0.0.1:19090";
    draft.backendPool!.targets[0]!.target = target;
    assert.equal(poolModel.backendPoolError(draft, network), null, target);
  }
  for (const target of [
    "10.77.0.5:19091",
    "[fd42:77::5]:19091",
    draft.listen,
  ]) {
    draft.target = target.startsWith("[") ? "[::1]:19090" : "127.0.0.1:19090";
    draft.backendPool!.targets[0]!.target = target;
    assert.equal(
      poolModel.backendPoolError(draft, network),
      "pool-target-0",
      target,
    );
  }
});

test("CIDR containment does not broaden literal ports address profiles or DNS behavior", () => {
  const draft = literalPool("10.77.0.5:80");
  const network = networkDraft(draft.network);
  for (const target of ["10.77.0.5:80", "10.77.0.5:443", "10.77.0.5:65535"]) {
    draft.backendPool!.targets[0]!.target = target;
    assert.equal(poolModel.backendPoolError(draft, network), null, target);
  }
  for (const target of [
    "10.77.0.5:81",
    "10.77.0.5:080",
    "10.77.0.5:0",
    "10.77.0.5:65536",
    "8.8.8.8:443",
    "169.254.1.1:19091",
    "[fe80::1]:19091",
    "[fc00::1]:19091",
    "[2001:db8::1]:19091",
    "[::ffff:10.77.0.5]:19091",
  ]) {
    draft.backendPool!.targets[0]!.target = target;
    assert.equal(
      poolModel.backendPoolError(draft, network),
      "pool-target-0",
      target,
    );
  }
  const dnsDraft = source();
  const before = structuredClone(dnsDraft);
  assert.equal(poolModel.backendPoolError(dnsDraft, network), null);
  assert.deepEqual(dnsDraft, before);
});
