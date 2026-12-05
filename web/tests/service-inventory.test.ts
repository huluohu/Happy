import test from "node:test";
import assert from "node:assert/strict";
import {
  serviceInventory,
  serviceConfiguration,
} from "../src/service-inventory.ts";
import { serviceDraft } from "../src/service-payload.ts";
import { textBodyDisclosure, textDraft } from "../src/http-text-model.ts";
import type { Spec } from "../src/api.ts";
const spec = (name: string, extra: Partial<Spec> = {}): Spec => ({
  name,
  listen: "127.0.0.1:18080",
  target: "127.0.0.1:19090",
  enabled: false,
  ...extra,
});
test("inventory contains only actual transport/site services and treats legacy kind as TCP", () => {
  const rows = [
    spec("legacy"),
    spec("web", { kind: "http" }),
    spec("site", { kind: "static" }),
    spec("udp", { kind: "udp" }),
    spec("database", { kind: "ipdb" }),
    spec("wake", { kind: "wol" }),
    spec("rpc", {
      kind: "grpc",
      grpc: {
        version: "loopback-h2-v1",
        maxRPCSeconds: 60,
        maxConcurrentRPCs: 8,
        serverName: "localhost",
      },
    }),
  ];
  assert.deepEqual(
    serviceInventory(
      rows,
      { query: "", kind: "all", enabled: "all" },
      1,
    ).rows.map((s) => s.name),
    ["legacy", "web", "site", "udp"],
  );
  assert.deepEqual(
    serviceInventory(
      rows,
      { query: "", kind: "tcp", enabled: "all" },
      1,
    ).rows.map((s) => s.name),
    ["legacy"],
  );
});
test("local filtering composes literal query, kind and desired state without searching body or credentials", () => {
  const rows = [
    spec("WEB-A", {
      kind: "http",
      enabled: true,
      httpHost: "app.test:18080",
      httpText: { version: "constant-v1", status: 200, body: "needle-secret" },
    }),
    spec("web-b", { kind: "http" }),
    spec("other", { kind: "udp", enabled: true }),
  ];
  assert.deepEqual(
    serviceInventory(
      rows,
      { query: "APP.TEST", kind: "http", enabled: "enabled" },
      1,
    ).rows.map((s) => s.name),
    ["WEB-A"],
  );
  assert.equal(
    serviceInventory(
      rows,
      { query: "needle-secret", kind: "all", enabled: "all" },
      1,
    ).total,
    0,
  );
  assert.equal(
    serviceInventory(rows, { query: "[", kind: "all", enabled: "all" }, 1)
      .total,
    0,
  );
  assert.deepEqual(
    serviceInventory(
      rows,
      { query: "web", kind: "http", enabled: "disabled" },
      1,
    ).rows.map((s) => s.name),
    ["web-b"],
  );
});
test("inventory pages ten loaded rows, clamps after filters and never mutates loaded order", () => {
  const rows = Array.from({ length: 23 }, (_, i) => spec(`svc-${i}`));
  const original = JSON.stringify(rows);
  const last = serviceInventory(
    rows,
    { query: "", kind: "all", enabled: "all" },
    999,
  );
  assert.equal(last.page, 3);
  assert.equal(last.start, 21);
  assert.equal(last.end, 23);
  assert.equal(last.total, 23);
  assert.equal(last.rows.length, 3);
  assert.equal(
    serviceInventory(rows, { query: "missing", kind: "all", enabled: "all" }, 3)
      .page,
    1,
  );
  assert.equal(JSON.stringify(rows), original);
});
test("published transport/site inspection retains known policies but strips unknown fields at all depths", () => {
  const source = spec("private", {
    kind: "http",
    httpAuth: {
      version: "rebuild-v1",
      mode: "basic",
      excludedPaths: ["/public"],
    },
    network: {
      mode: "private-v1",
      sourceCIDRs: ["10.0.0.0/24"],
      targetCIDR: "10.0.0.0/24",
    },
    backendPool: {
      mode: "primary",
      healthPath: "/health",
      intervalSeconds: 10,
      timeoutMillis: 500,
      targets: [{ target: "127.0.0.1:19090" }],
    },
  });
  const polluted = JSON.parse(JSON.stringify(source));
  polluted.password = "never";
  polluted.httpAuth.password = "never";
  polluted.backendPool.targets[0].token = "never";
  const text = serviceConfiguration(polluted);
  assert.deepEqual(JSON.parse(text), source);
  assert.ok(!text.includes("never"));
});
test("fresh and copied service drafts are stopped until separately previewed and approved", () => {
  assert.equal(serviceDraft().enabled, false);
  const source = spec("running", { enabled: true });
  const copy = serviceDraft(source, "copy");
  assert.equal(copy.enabled, false);
  assert.equal(copy.name, "");
  assert.equal(source.enabled, true);
});

test("published configuration visibly escapes the existing control boundary without changing parsed values or source", () => {
  const controls = [
    ...Array.from({ length: 33 }, (_, index) => 0x7f + index),
    0x061c,
    0x200e,
    0x200f,
    ...Array.from({ length: 5 }, (_, index) => 0x202a + index),
    ...Array.from({ length: 4 }, (_, index) => 0x2066 + index),
    0,
    13,
    0xd800,
  ];
  const policy = {
    version: "constant-v1" as const,
    status: 200,
    body:
      "raw" +
      controls.map((point) => String.fromCodePoint(point)).join("") +
      "\n\t字 🧩 é",
  };
  const source = spec("malformed-text", {
    kind: "http",
    httpAction: "text",
    httpText: policy,
    httpAuth: { version: "rebuild-v1", mode: "basic" },
  });
  const polluted = JSON.parse(JSON.stringify(source));
  polluted.password = "root-secret";
  polluted.httpAuth.password = "nested-secret";
  const before = JSON.stringify(polluted);
  const display = serviceConfiguration(polluted);
  for (const point of controls) {
    assert.ok(
      !display.includes(String.fromCodePoint(point)),
      `No raw U+${point.toString(16)}`,
    );
    const hex = point.toString(16).padStart(4, "0");
    // JSON.stringify already gives C0 controls their standard short escapes.
    if (point >= 0x7f)
      assert.ok(display.includes("\\u" + hex), `Visible U+${hex}`);
  }
  assert.ok(display.includes(textBodyDisclosure(textDraft(policy, true))));
  assert.deepEqual(JSON.parse(display), source);
  assert.equal(JSON.stringify(polluted), before);
  assert.equal(polluted.httpText.body, policy.body);
  assert.ok(!display.includes("root-secret"));
  assert.ok(!display.includes("nested-secret"));
});
