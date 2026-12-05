import test from "node:test";
import assert from "node:assert/strict";
import { forwardingObservation } from "../src/forwarding-diagnostics.ts";
const tcp = {
  accepted: 4,
  connected: 3,
  active: 1,
  bytesToTarget: 24,
  bytesToClient: 48,
  dialFailures: 1,
  transferFailures: 0,
  sourceRejected: 2,
  localRejected: 3,
  globalRejected: 5,
};
const udp = {
  received: 19,
  forwarded: 7,
  replied: 6,
  active: 2,
  bytesToTarget: 49,
  bytesToClient: 42,
  sourceRejected: 1,
  oversized: 2,
  sessionRejected: 3,
  globalRejected: 4,
  dialFailures: 1,
  writeFailures: 1,
  readFailures: 2,
  replyFailures: 3,
  replyOversized: 4,
};
const entry = (protocol: "tcp" | "udp") => ({
  version: 1,
  protocol,
  instance: "c".repeat(48),
  startedAt: "2026-11-16T10:00:00.123456789Z",
  sampledAt: "2026-11-16T10:02:00Z",
  code: "traffic_observed",
  at: "2026-11-16T10:01:59Z",
  [protocol]: { ...(protocol === "tcp" ? tcp : udp) },
});
test("projects only current service/protocol/instance counters, detached from source", () => {
  for (const protocol of ["tcp", "udp"] as const) {
    const raw = entry(protocol);
    const data = {
      service: raw,
      other: { ...entry(protocol), instance: "private" },
    };
    const view = forwardingObservation(
      { name: "service", kind: protocol },
      data,
    );
    assert.equal(view.state, "observed");
    if (view.state !== "observed") return;
    assert.equal(view.instance, "c".repeat(48));
    assert.equal(view.protocol, protocol);
    assert.equal(view.code, "traffic_observed");
    assert.equal(view.startedAt, "2026-11-16T10:00:00.123456789Z");
    assert.deepEqual(view.counters, protocol === "tcp" ? tcp : udp);
    (raw[protocol] as Record<string, number>).active = 9;
    assert.equal(view.counters.active, protocol === "tcp" ? 1 : 2);
    assert.ok(!JSON.stringify(view).includes("private"));
  }
});
test("distinguishes unavailable optional contract, absent current instance and no traffic", () => {
  const service = { name: "service" };
  for (const value of [undefined, null, [], "bad"]) {
    assert.deepEqual(forwardingObservation(service, value), {
      state: "unavailable",
    });
  }
  assert.deepEqual(forwardingObservation(service, {}), {
    state: "no_instance",
  });
  const raw = {
    ...entry("tcp"),
    code: "no_traffic",
    at: undefined,
    tcp: Object.fromEntries(Object.keys(tcp).map((key) => [key, 0])),
  };
  const view = forwardingObservation(service, { service: raw });
  assert.equal(view.state, "no_traffic");
  if (view.state === "no_traffic") assert.equal(view.counters.accepted, 0);
});
test("refuses unknown version/protocol/branch/instance/time and every missing or unsafe counter", () => {
  const service = { name: "service", kind: "tcp" as const };
  const bad: unknown[] = [
    null,
    [],
    {},
    { ...entry("tcp"), version: 2 },
    entry("udp"),
    { ...entry("tcp"), protocol: "http" },
    { ...entry("tcp"), udp },
    { ...entry("tcp"), instance: "" },
    { ...entry("tcp"), instance: "raw\u202e endpoint" },
    { ...entry("tcp"), startedAt: "2026-02-30T10:00:00Z" },
    { ...entry("tcp"), sampledAt: "2026-11-16T09:00:00Z" },
    { ...entry("tcp"), at: "tomorrow" },
    { ...entry("tcp"), at: "2026-11-17T10:00:00Z" },
  ];
  for (const key of Object.keys(tcp)) {
    const missing = { ...tcp } as Record<string, unknown>;
    delete missing[key];
    bad.push({ ...entry("tcp"), tcp: missing });
    for (const value of [
      -1,
      NaN,
      Infinity,
      0.5,
      9007199254740992,
      "1",
      undefined,
    ]) {
      bad.push({ ...entry("tcp"), tcp: { ...tcp, [key]: value } });
    }
  }
  for (const raw of bad)
    assert.deepEqual(forwardingObservation(service, { service: raw }), {
      state: "unavailable",
    });
  assert.deepEqual(
    forwardingObservation(
      { name: "service", kind: "http" },
      { service: entry("tcp") },
    ),
    { state: "unavailable" },
  );
});
test("finite reason allowlist and allowlisted projection never expose extra fields or raw unknown errors", () => {
  const raw = {
    ...entry("udp"),
    code: "untrusted\u202e raw error",
    remote: "secret endpoint",
    udp: { ...udp, extra: "payload" },
  };
  const view = forwardingObservation(
    { name: "service", kind: "udp" },
    { service: raw },
  );
  assert.equal(view.state, "observed");
  if (view.state !== "observed") return;
  assert.equal(view.code, "unknown");
  assert.deepEqual(view.counters, udp);
  assert.ok(!JSON.stringify(view).includes("untrusted"));
  assert.ok(!JSON.stringify(view).includes("endpoint"));
  for (const code of [
    "no_traffic",
    "traffic_observed",
    "source_rejected",
    "local_budget_rejected",
    "global_budget_rejected",
    "dial_failed",
    "transfer_failed",
    "datagram_oversized",
    "session_budget_rejected",
    "upstream_write_failed",
    "upstream_read_failed",
    "client_write_failed",
    "reply_oversized",
    "listener_failed",
  ]) {
    const raw: Record<string, unknown> = { ...entry("udp"), code };
    if (code === "no_traffic") {
      delete raw.at;
      raw.udp = Object.fromEntries(Object.keys(udp).map((key) => [key, 0]));
    }
    const result = forwardingObservation(
      { name: "service", kind: "udp" },
      { service: raw },
    );
    if (result.state === "observed" || result.state === "no_traffic")
      assert.equal(result.code, code);
    else assert.fail(code);
  }
});
test("supports saturated safe counters and UTC nanoseconds, never carries a former instance into absent data", () => {
  const raw = {
    ...entry("udp"),
    udp: { ...udp, received: Number.MAX_SAFE_INTEGER },
  };
  const view = forwardingObservation(
    { name: "service", kind: "udp" },
    { service: raw },
  );
  if (view.state !== "observed") assert.fail("valid sample");
  assert.equal(view.counters.received, 9007199254740991);
  assert.deepEqual(
    forwardingObservation({ name: "service", kind: "udp" }, {}),
    { state: "no_instance" },
  );
  assert.deepEqual(
    forwardingObservation({ name: "other", kind: "udp" }, { service: raw }),
    { state: "no_instance" },
  );
});
test("no-traffic is only initial zero evidence; observed events require their bounded timestamp", () => {
  const service = { name: "service", kind: "tcp" as const };
  for (const raw of [
    { ...entry("tcp"), code: "no_traffic", at: undefined },
    { ...entry("tcp"), at: undefined },
    { ...entry("tcp"), code: "unknown_future", at: undefined },
  ]) {
    assert.deepEqual(forwardingObservation(service, { service: raw }), {
      state: "unavailable",
    });
  }
});
