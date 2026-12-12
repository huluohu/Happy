import test from "node:test";
import assert from "node:assert/strict";
import { flush, harness, type N } from "./auth-static-harness.ts";

const text = (n: N): string => (n.text ?? "") + n.children.map(text).join("");
const tcp = {
  name: "synthetic-forward",
  listen: "127.0.0.1:18080",
  target: "[::1]:18081",
  enabled: true,
};
const udp = {
  ...tcp,
  kind: "udp",
  listen: "127.0.0.1:18180",
  target: "127.0.0.1:18181",
  enabled: false,
};

for (const [name, before, after] of [
  ["legacy TCP", tcp, { ...tcp, kind: "tcp", target: "[::1]:18082" }],
  ["new UDP", null, udp],
  ["HTTP excluded", null, { ...udp, kind: "http" }],
] as const) {
  test(`forwarding approval shows exact configured endpoints: ${name}`, async (t) => {
    const h = harness(async () => {
      assert.fail("displaying an existing plan must not call any API");
    });
    const v = h.mount("ConfigurationReview.vue", {
      locale: "en",
      busy: false,
      uncertain: false,
      plan: {
        id: "fixture",
        operation: "upsert",
        version: 4,
        expires: "2030-01-01T00:00:00Z",
        before,
        after,
      },
    });
    t.after(() => v.app.unmount());
    await flush();
    if (name === "HTTP excluded") {
      assert.ok(
        !h.nodes().some((n) => n.props.id === "review-forwarding-after"),
      );
      return;
    }
    const prior = text(h.id("review-forwarding-before"));
    const planned = text(h.id("review-forwarding-after"));
    if (name === "legacy TCP") {
      assert.match(
        prior,
        /TCP.*127\.0\.0\.1:18080.*\[::1\]:18081.*Configured enabled/,
      );
      assert.match(
        planned,
        /TCP.*127\.0\.0\.1:18080.*\[::1\]:18082.*Configured enabled/,
      );
    } else {
      assert.equal(prior.trim(), "None");
      assert.match(
        planned,
        /UDP.*127\.0\.0\.1:18180.*127\.0\.0\.1:18181.*Configured disabled/,
      );
    }
  });
}

const localRule = {
  name: "owned",
  kind: "http",
  listen: "10.77.1.1:18443",
  enabled: true,
  target: "app.test:18080",
  backendDNS: {
    resolver: "127.0.0.1:19053",
    family: "dual",
    addresses: ["10.77.2.2", "fd12::2"],
  },
  network: {
    mode: "private-v1",
    sourceCIDRs: ["10.77.0.0/25", "10.77.0.128/26"],
    targetCIDR: "10.77.2.0/24",
    targetIPv6CIDR: "fd12::/64",
    httpAuthority: "10.77.1.5:18443",
  },
};
test("HTTP review compares exact listener, approved sources, effective Host and both target ranges without a probe", async (t) => {
  const h = harness(async () => assert.fail("no network I/O"));
  const after = {
    ...localRule,
    httpHost: "app.test:18443",
    network: {
      ...localRule.network,
      httpAuthority: undefined,
      sourceCIDRs: ["10.77.0.0/24", "10.77.0.0/26"],
    },
  };
  const v = h.mount("ConfigurationReview.vue", {
    locale: "en",
    busy: false,
    uncertain: false,
    plan: {
      version: 7,
      expires: "2099-01-01T00:00:00Z",
      before: localRule,
      after,
    },
  });
  t.after(() => v.app.unmount());
  await flush();
  const old = text(h.id("review-network-before")),
    next = text(h.id("review-network-after"));
  assert.ok(old.includes("10.77.1.5:18443") && old.includes("10.77.0.128/26"));
  for (const value of [
    "10.77.1.1:18443",
    "app.test:18443",
    "10.77.0.0/24",
    "10.77.0.0/26",
    "10.77.2.0/24",
    "fd12::/64",
  ])
    assert.ok(next.includes(value), value);
  assert.ok(!next.includes("10.77.1.5:18443"));
  assert.equal(text(h.id("review-source-added")).trim(), "64");
});

test("UDP source scope union counts no duplicate addresses or disabled openings", async (t) => {
  const h = harness(async () => assert.fail("no network I/O"));
  const route = {
    ...udp,
    listen: "10.77.1.1:18080",
    enabled: true,
    network: {
      mode: "private-v1",
      sourceCIDRs: ["10.77.0.0/25", "10.77.0.128/25"],
      targetCIDR: "127.0.0.1/32",
    },
  };
  const after = {
    ...route,
    network: { ...route.network, sourceCIDRs: ["10.77.0.0/24"] },
  };
  const v = h.mount("ConfigurationReview.vue", {
    locale: "en",
    busy: false,
    uncertain: false,
    plan: { version: 7, expires: "2099-01-01T00:00:00Z", before: route, after },
  });
  t.after(() => v.app.unmount());
  await flush();
  const warning = () =>
    h.nodes().some((n) => n.props.id === "review-source-added");
  assert.equal(warning(), false);
  v.props.plan.after.listen = "10.77.1.1:18081";
  await flush();
  assert.equal(text(h.id("review-source-added")).trim(), "256");
  v.props.plan.after.enabled = false;
  await flush();
  assert.equal(warning(), false);
  assert.ok(text(h.id("review-network-after")).includes("Configured disabled"));
  v.props.plan.before = null;
  v.props.plan.after.enabled = true;
  v.props.plan.after.network.sourceCIDRs = ["10.0.0.0/8", "10.77.1.1/32"];
  await flush();
  assert.equal(text(h.id("review-source-added")).trim(), "16777216");
  v.props.plan.after.network.sourceCIDRs = ["0.0.0.0/0"];
  await flush();
  assert.equal(warning(), false);
});
